package certs

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/go-acme/lego/v5/acme"
	acmeapi "github.com/go-acme/lego/v5/acme/api"
	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/go-acme/lego/v5/certificate"
	"github.com/go-acme/lego/v5/challenge/http01"
	"github.com/go-acme/lego/v5/lego"
	legolog "github.com/go-acme/lego/v5/log"
	"github.com/go-acme/lego/v5/registration"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

// ACME gets certificates from an authority. It keeps an account per authority
// in Dir.
type ACME struct {
	Dir string
	// TLS answers the authority for the challenge tls-alpn.
	TLS *TLSChallenge
	// DNSProof is the program that adds DNS records.
	DNSProof string
}

type user struct {
	email   string
	account *acme.ExtendedAccount
	key     crypto.Signer
}

func (u *user) GetEmail() string                       { return u.email }
func (u *user) GetRegistration() *acme.ExtendedAccount { return u.account }
func (u *user) GetPrivateKey() crypto.Signer           { return u.key }

type account struct {
	Directory string                `json:"directory"`
	Email     string                `json:"email,omitempty"`
	Account   *acme.ExtendedAccount `json:"account"`
	Key       string                `json:"key"`
	// ExternalKeyID is the account at the authority that this one belongs to.
	ExternalKeyID string `json:"externalKeyId,omitempty"`
}

func (a ACME) client(ctx context.Context, r Request) (*lego.Client, error) {
	legolog.SetDefault(slog.Default())
	id := r.directory()
	if r.Authority != "" {
		id += "\n" + r.Authority // two can have the same address and another account
	}
	h := sha256.Sum256([]byte(id))
	path := filepath.Join(a.Dir, "account-"+hex.EncodeToString(h[:8])+".json")
	u := &user{email: model.Str(r.Acme.Email)}
	var saved account
	err := store.ReadJSON(path, &saved)
	switch {
	case err == nil:
		if u.key, err = certcrypto.ParsePEMPrivateKey([]byte(saved.Key)); err != nil {
			return nil, fmt.Errorf("reading the account key: %w", err)
		}
		u.account = saved.Account
		if id := model.Str(r.Acme.ExternalKeyId); id != "" && id != saved.ExternalKeyID {
			// An authority ties an account to one key ID for good.
			u.account = nil
			if u.key, err = certcrypto.GeneratePrivateKey(certcrypto.EC256); err != nil {
				return nil, err
			}
		}
	case errors.Is(err, fs.ErrNotExist):
		if u.key, err = certcrypto.GeneratePrivateKey(certcrypto.EC256); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("reading the account: %w", err)
	}
	conf := lego.NewConfig(u)
	conf.CADirURL = r.directory()
	conf.UserAgent = "kuvryn-guard"
	c, err := lego.NewClient(conf)
	if err != nil {
		return nil, fmt.Errorf("the certificate authority does not answer: %w", err)
	}
	opts := registration.RegisterOptions{TermsOfServiceAgreed: model.Bool(r.Acme.AcceptTerms)}
	switch {
	case u.account == nil:
		if id := model.Str(r.Acme.ExternalKeyId); id != "" {
			u.account, err = c.Registration.RegisterWithExternalAccountBinding(ctx, registration.RegisterEABOptions{TermsOfServiceAgreed: opts.TermsOfServiceAgreed, Kid: id, HmacEncoded: strings.TrimRight(model.Str(r.Acme.ExternalKey), "=")})
		} else {
			u.account, err = c.Registration.Register(ctx, opts)
		}
		if err != nil {
			return nil, fmt.Errorf("making an account: %w", err)
		}
	case saved.Email != u.email:
		if u.account, err = c.Registration.UpdateRegistration(ctx, opts); err != nil {
			return nil, fmt.Errorf("changing the email address of the account: %w", err)
		}
	default:
		return c, nil
	}
	if err := os.MkdirAll(a.Dir, 0o700); err != nil {
		return nil, err
	}
	key := string(certcrypto.PEMEncode(u.key))
	return c, store.WriteJSON(path, account{r.directory(), u.email, u.account, key, model.Str(r.Acme.ExternalKeyId)})
}

// Obtain implements Issuer.
func (a ACME) Obtain(ctx context.Context, r Request) ([]byte, error) {
	c, err := a.client(ctx, r)
	if err != nil {
		return nil, err
	}
	switch r.Cert.Challenge {
	case "dns":
		if r.Account == nil {
			return nil, errors.New("there is no DNS account")
		}
		p, err := a.dnsProvider(ctx, *r.Account)
		if err != nil {
			return nil, fmt.Errorf("DNS account %s: %w", r.Account.Name, err)
		}
		defer p.Close()
		if p.info.Sequential > 0 {
			err = c.Challenge.SetDNS01Provider(inTurn{p})
		} else {
			err = c.Challenge.SetDNS01Provider(p)
		}
		if err != nil {
			return nil, err
		}
	case "tls-alpn":
		err = c.Challenge.SetTLSALPN01Provider(a.TLS)
	default:
		err = c.Challenge.SetHTTP01Provider(http01.NewProviderServer("", strconv.Itoa(model.ChallengePort)))
	}
	if err != nil {
		return nil, err
	}
	req := certificate.ObtainRequest{Domains: r.Cert.Domains, KeyType: keyType(r.Cert.KeyType), Bundle: true,
		Profile: model.Str(r.Cert.Profile), PreferredChain: model.Str(r.Cert.PreferredChain)}
	if r.Old != nil {
		if id, err := acmeapi.MakeARICertID(r.Old); err == nil {
			// Authorities do not count a replacement towards their limits.
			req.ReplacesCertID = id
		}
	}
	res, err := c.Certificate.Obtain(ctx, req)
	var problem *acme.AlreadyReplacedError
	if errors.As(err, &problem) {
		req.ReplacesCertID = ""
		res, err = c.Certificate.Obtain(ctx, req)
	}
	if err != nil {
		return nil, err
	}
	return append(append(res.Certificate, '\n'), res.PrivateKey...), nil
}

// RenewNow implements Issuer.
func (a ACME) RenewNow(ctx context.Context, r Request, leaf *x509.Certificate) bool {
	c, err := a.client(ctx, r)
	if err != nil {
		return false
	}
	info, err := c.Certificate.GetRenewalInfo(ctx, leaf)
	return err == nil && info.ShouldRenewAt(time.Now(), 6*time.Hour) != nil
}

func keyType(t *api.KeyType) certcrypto.KeyType {
	if t != nil {
		switch *t {
		case "ec384":
			return certcrypto.EC384
		case "rsa2048":
			return certcrypto.RSA2048
		case "rsa4096":
			return certcrypto.RSA4096
		}
	}
	return certcrypto.EC256
}

// Revoke implements Issuer.
func (a ACME) Revoke(ctx context.Context, r Request, chain []byte) error {
	c, err := a.client(ctx, r)
	if err != nil {
		return err
	}
	// The key may be known to others, which is the usual reason.
	reason := acme.CRLReasonKeyCompromise
	if err := c.Certificate.RevokeWithReason(ctx, chain, &reason); err != nil {
		return fmt.Errorf("the authority did not revoke it: %w", err)
	}
	return nil
}
