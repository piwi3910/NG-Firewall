package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/decrypt"
)

func (s *Server) GetDecryptionStatus(ctx context.Context, _ api.GetDecryptionStatusRequestObject) (api.GetDecryptionStatusResponseObject, error) {
	return api.GetDecryptionStatus200JSONResponse(s.Decryption.Status(ctx)), nil
}

func (s *Server) ForgetRefusals(ctx context.Context, _ api.ForgetRefusalsRequestObject) (api.ForgetRefusalsResponseObject, error) {
	if err := s.Decryption.Forget(ctx); err != nil {
		return nil, fail(http.StatusServiceUnavailable, "%s", sentence(err.Error()))
	}
	return api.ForgetRefusals204Response{}, nil
}

func (s *Server) authority() (api.DecryptionAuthority, []byte, error) {
	a, der, err := s.Decryption.Authority()
	if errors.Is(err, decrypt.ErrNoAuthority) {
		err = fail(http.StatusNotFound, "%s", sentence(err.Error()))
	}
	return a, der, err
}

func (s *Server) GetDecryptionAuthority(context.Context, api.GetDecryptionAuthorityRequestObject) (api.GetDecryptionAuthorityResponseObject, error) {
	a, _, err := s.authority()
	return api.GetDecryptionAuthority200JSONResponse(a), err
}

// MakeDecryptionAuthority makes the authority before a policy needs it.
func (s *Server) MakeDecryptionAuthority(context.Context, api.MakeDecryptionAuthorityRequestObject) (api.MakeDecryptionAuthorityResponseObject, error) {
	if err := s.Decryption.Make(s.engine.View().System.Hostname); err != nil {
		return nil, err
	}
	a, _, err := s.authority()
	return api.MakeDecryptionAuthority200JSONResponse(a), err
}

func (s *Server) DownloadDecryptionAuthority(_ context.Context, r api.DownloadDecryptionAuthorityRequestObject) (api.DownloadDecryptionAuthorityResponseObject, error) {
	a, der, err := s.authority()
	if err != nil {
		return nil, err
	}
	name := fmt.Sprintf(`attachment; filename="kuvryn-guard.%s"`, r.Format)
	h := api.DownloadDecryptionAuthority200ResponseHeaders{ContentDisposition: &name}
	switch r.Format {
	case api.DownloadDecryptionAuthorityParamsFormatPem:
		b := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		return api.DownloadDecryptionAuthority200ApplicationxPemFileResponse{Body: bytes.NewReader(b), Headers: h, ContentLength: int64(len(b))}, nil
	case api.DownloadDecryptionAuthorityParamsFormatMobileconfig:
		b := []byte(profile(a.Name, "Lets the firewall of your network look for attacks in encrypted traffic.", der))
		return api.DownloadDecryptionAuthority200ApplicationxAppleAspenConfigResponse{Body: bytes.NewReader(b), Headers: h, ContentLength: int64(len(b))}, nil
	case api.DownloadDecryptionAuthorityParamsFormatCrt:
		return api.DownloadDecryptionAuthority200ApplicationxX509CaCertResponse{Body: bytes.NewReader(der), Headers: h, ContentLength: int64(len(der))}, nil
	}
	return nil, fail(http.StatusBadRequest, "Choose crt, pem or mobileconfig")
}

// profile is a configuration profile for Apple devices with one certificate.
// Its identifiers follow from the certificate, so installing it again replaces
// it.
func profile(name, about string, der []byte) string {
	sum := sha256.Sum256(der)
	id := func(b []byte) string { return fmt.Sprintf("%X-%X-%X-%X-%X", b[:4], b[4:6], b[6:8], b[8:10], b[10:16]) }
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>PayloadType</key><string>Configuration</string>
	<key>PayloadVersion</key><integer>1</integer>
	<key>PayloadIdentifier</key><string>kuvryn-guard.%[1]x</string>
	<key>PayloadUUID</key><string>%[2]s</string>
	<key>PayloadDisplayName</key><string>%[4]s</string>
	<key>PayloadDescription</key><string>%[6]s</string>
	<key>PayloadContent</key>
	<array>
		<dict>
			<key>PayloadType</key><string>com.apple.security.root</string>
			<key>PayloadVersion</key><integer>1</integer>
			<key>PayloadIdentifier</key><string>kuvryn-guard.%[1]x.certificate</string>
			<key>PayloadUUID</key><string>%[3]s</string>
			<key>PayloadDisplayName</key><string>%[4]s</string>
			<key>PayloadCertificateFileName</key><string>kuvryn-guard.crt</string>
			<key>PayloadContent</key><data>%[5]s</data>
		</dict>
	</array>
</dict>
</plist>
`, sum[:4], id(sum[:16]), id(sum[16:]), text(name), base64.StdEncoding.EncodeToString(der), about)
}

// text is s for use in XML. The name of an uploaded authority can have any character.
func text(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}
