package server

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/certs"
	"github.com/azrtydxb/Kuvryn-Guard/internal/decrypt"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func (s *Server) certificate(name string) (api.CertificateStatus, error) {
	for _, x := range s.certs.Status(s.engine.Effective()) {
		if x.Name == name {
			return x, nil
		}
	}
	return api.CertificateStatus{}, certs.ErrNotFound
}

func (s *Server) RevokeCertificate(ctx context.Context, r api.RevokeCertificateRequestObject) (api.RevokeCertificateResponseObject, error) {
	from(ctx).detail = r.Name
	switch err := s.certs.Revoke(ctx, r.Name); {
	case errors.Is(err, certs.ErrNotFound):
		return nil, err
	case err != nil:
		return nil, fail(http.StatusConflict, "%s", sentence(err.Error()))
	}
	x, err := s.certificate(r.Name)
	return api.RevokeCertificate202JSONResponse(x), err
}

func (s *Server) GetSigningRequest(_ context.Context, r api.GetSigningRequestRequestObject) (api.GetSigningRequestResponseObject, error) {
	x, ok := model.CertificateNamed(s.engine.RawDraft(), r.Name)
	if !ok || x.Challenge != model.FromRequest {
		return nil, fail(http.StatusNotFound, "There is no certificate %q with a signing request in the draft", r.Name)
	}
	b, err := model.SigningRequest(x)
	if err != nil {
		return nil, fail(http.StatusConflict, "%s", sentence(err.Error()))
	}
	h := api.GetSigningRequest200ResponseHeaders{ContentDisposition: model.Ptr(fmt.Sprintf(`attachment; filename="%s.csr"`, x.Name))}
	return api.GetSigningRequest200ApplicationxPemFileResponse{Body: bytes.NewReader(b), Headers: h, ContentLength: int64(len(b))}, nil
}

// GetMadeCertificates lists what the services use that have no certificate of the
// configuration.
func (s *Server) GetMadeCertificates(context.Context, api.GetMadeCertificatesRequestObject) (api.GetMadeCertificatesResponseObject, error) {
	c := s.engine.Effective()
	out := api.GetMadeCertificates200JSONResponse{}
	add := func(use api.MadeCertificateUse, file string) {
		b, err := os.ReadFile(filepath.Join(s.Dir, file))
		if err != nil {
			return
		}
		if p, _ := pem.Decode(b); p != nil {
			if x, err := x509.ParseCertificate(p.Bytes); err == nil {
				name := x.Subject.CommonName
				made := api.MadeCertificate{Use: use, Name: name, Expires: x.NotAfter}
				if use == "web" {
					// Only this block: the file can have the key too.
					made.Chain = model.Ptr(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.Bytes})))
					if len(x.DNSNames) > 0 {
						made.Host = &x.DNSNames[0]
					}
				}
				out = append(out, made)
			}
		}
	}
	if s.certs.Web() == nil {
		add("web", "web.pem")
	}
	vpn := false
	for _, i := range c.Interfaces {
		vpn = vpn || i.Type == api.InterfaceTypeIpsec && model.ForUsers(i) && s.certs.Issued(model.Str(model.Ipsec(i).Certificate)) == nil
	}
	radius := model.RadiusOn(c) && s.certs.Issued(model.Str(model.RadiusSettings(c).Certificate)) == nil
	if vpn || radius {
		add("vpn-authority", "vpn-ca.pem")
	}
	if vpn {
		add("vpn", "vpn-server.pem")
	}
	if radius {
		add("radius", "radius-server.pem")
	}
	if model.Decrypts(c) && model.Inspection(c) == nil {
		add("inspection", filepath.Join("decryption", decrypt.AuthorityFile))
	}
	return out, nil
}

func (s *Server) ReadCertificateFile(_ context.Context, r api.ReadCertificateFileRequestObject) (api.ReadCertificateFileResponseObject, error) {
	p, err := model.ReadPair(r.Body.File, model.Str(r.Body.Password))
	if err == nil {
		var chain, key string
		if chain, key, err = model.SplitPEM(p); err == nil {
			names := append([]string{}, model.LeafNames(p.Leaf)...)
			return api.ReadCertificateFile200JSONResponse{Chain: chain, Key: key, Names: names, Expires: p.Leaf.NotAfter}, nil
		}
	}
	return nil, fail(http.StatusBadRequest, "%s", sentence(err.Error()))
}

func (s *Server) GetAuthorities(context.Context, api.GetAuthoritiesRequestObject) (api.GetAuthoritiesResponseObject, error) {
	out := api.GetAuthorities200JSONResponse{}
	for _, a := range model.List(s.engine.RawDraft().Authorities) {
		if a.Type != "own" {
			continue
		}
		p, err := model.Authority(a)
		if err != nil {
			continue // a problem of the draft
		}
		x := api.AuthorityStatus{Name: a.Name, Subject: p.Leaf.Subject.CommonName, Fingerprint: decrypt.Fingerprint(p.Leaf), Expires: p.Leaf.NotAfter}
		if !bytes.Equal(p.Leaf.RawIssuer, p.Leaf.RawSubject) {
			x.Issuer = model.Ptr(p.Leaf.Issuer.CommonName)
		}
		out = append(out, x)
	}
	return out, nil
}

func (s *Server) DownloadAuthority(_ context.Context, r api.DownloadAuthorityRequestObject) (api.DownloadAuthorityResponseObject, error) {
	a, ok := model.AuthorityNamed(s.engine.RawDraft(), r.Name)
	if !ok || a.Type != "own" {
		return nil, fail(http.StatusNotFound, "There is no own authority %q in the draft", r.Name)
	}
	p, err := model.Authority(a)
	if err != nil {
		return nil, fail(http.StatusConflict, "%s", sentence(err.Error()))
	}
	// Devices trust the one at the top, when it is known here.
	der := p.Certificate[len(p.Certificate)-1]
	top, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	h := api.DownloadAuthority200ResponseHeaders{ContentDisposition: model.Ptr(fmt.Sprintf(`attachment; filename="%s.%s"`, a.Name, r.Format))}
	switch r.Format {
	case "pem":
		b := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		return api.DownloadAuthority200ApplicationxPemFileResponse{Body: bytes.NewReader(b), Headers: h, ContentLength: int64(len(b))}, nil
	case "mobileconfig":
		b := []byte(profile(top.Subject.CommonName, "Lets this device trust the certificates of your network.", der))
		return api.DownloadAuthority200ApplicationxAppleAspenConfigResponse{Body: bytes.NewReader(b), Headers: h, ContentLength: int64(len(b))}, nil
	case "crt":
		return api.DownloadAuthority200ApplicationxX509CaCertResponse{Body: bytes.NewReader(der), Headers: h, ContentLength: int64(len(der))}, nil
	}
	return nil, fail(http.StatusBadRequest, "Choose crt, pem or mobileconfig")
}

// MakeClientCertificate makes a certificate for a device that visits a website.
func (s *Server) MakeClientCertificate(_ context.Context, r api.MakeClientCertificateRequestObject) (api.MakeClientCertificateResponseObject, error) {
	a, ok := model.AuthorityNamed(s.engine.RawDraft(), r.Name)
	if !ok || a.Type != "own" {
		return nil, fail(http.StatusNotFound, "There is no own authority %q in the draft", r.Name)
	}
	name, days := strings.TrimSpace(r.Body.Name), 397
	if r.Body.Days != nil {
		days = *r.Body.Days
	}
	switch {
	case name == "" || len(name) > 64 || strings.ContainsFunc(name, unicode.IsControl):
		return nil, fail(http.StatusBadRequest, "Enter a name of at most 64 characters")
	case len(r.Body.Password) < 8 || len(r.Body.Password) > 100:
		return nil, fail(http.StatusBadRequest, "Enter a password of 8 characters or more")
	case days < 1 || days > 3650:
		return nil, fail(http.StatusBadRequest, "A certificate is valid for 1 to 3650 days")
	}
	p, err := model.Authority(a)
	if err != nil {
		return nil, fail(http.StatusConflict, "%s", sentence(err.Error()))
	}
	b, err := model.ClientCertificate(p, name, r.Body.Password, days)
	if err != nil {
		return nil, fail(http.StatusConflict, "%s", sentence(err.Error()))
	}
	return api.MakeClientCertificate200ApplicationxPkcs12Response{Body: bytes.NewReader(b), ContentLength: int64(len(b))}, nil
}
