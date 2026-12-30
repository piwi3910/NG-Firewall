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
	"net"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/go-acme/lego/v5/acme"
	acmeapi "github.com/go-acme/lego/v5/acme/api"
	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/go-acme/lego/v5/certificate"
	"github.com/go-acme/lego/v5/challenge"
	"github.com/go-acme/lego/v5/challenge/http01"
	"github.com/go-acme/lego/v5/lego"
	legolog "github.com/go-acme/lego/v5/log"
	"github.com/go-acme/lego/v5/providers/dns/cloudflare"
	"github.com/go-acme/lego/v5/providers/dns/digitalocean"
	"github.com/go-acme/lego/v5/providers/dns/dnsupdate"
	"github.com/go-acme/lego/v5/providers/dns/duckdns"
	"github.com/go-acme/lego/v5/providers/dns/gandiv5"
	"github.com/go-acme/lego/v5/providers/dns/hetzner"
	"github.com/go-acme/lego/v5/registration"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/model"
	"github.com/piwi3910/NG-Firewall/internal/store"
)

// ACME gets certificates from an authority. It keeps an account per authority
// in Dir.
type ACME struct{ Dir string }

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
}

func (a ACME) client(ctx context.Context, r Request) (*lego.Client, error) {
	legolog.SetDefault(slog.Default())
	h := sha256.Sum256([]byte(r.directory()))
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
	case errors.Is(err, fs.ErrNotExist):
		if u.key, err = certcrypto.GeneratePrivateKey(certcrypto.EC256); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("reading the account: %w", err)
	}
	conf := lego.NewConfig(u)
	conf.CADirURL = r.directory()
	conf.UserAgent = "ng-firewall"
	c, err := lego.NewClient(conf)
	if err != nil {
		return nil, fmt.Errorf("the certificate authority does not answer: %w", err)
	}
	opts := registration.RegisterOptions{TermsOfServiceAgreed: model.Bool(r.Acme.AcceptTerms)}
	switch {
	case u.account == nil:
		if u.account, err = c.Registration.Register(ctx, opts); err != nil {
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
	return c, store.WriteJSON(path, account{r.directory(), u.email, u.account, key})
}

// Obtain implements Issuer.
func (a ACME) Obtain(ctx context.Context, r Request) ([]byte, error) {
	c, err := a.client(ctx, r)
	if err != nil {
		return nil, err
	}
	if r.Cert.Challenge == "dns" {
		if r.Account == nil {
			return nil, errors.New("there is no DNS account")
		}
		p, err := dnsProvider(*r.Account)
		if err != nil {
			return nil, fmt.Errorf("DNS account %s: %w", r.Account.Name, err)
		}
		err = c.Challenge.SetDNS01Provider(p)
		if err != nil {
			return nil, err
		}
	} else if err := c.Challenge.SetHTTP01Provider(http01.NewProviderServer("", strconv.Itoa(model.ChallengePort))); err != nil {
		return nil, err
	}
	req := certificate.ObtainRequest{Domains: r.Cert.Domains, KeyType: certcrypto.EC256, Bundle: true}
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

func dnsProvider(a api.DnsAccount) (challenge.Provider, error) {
	token := model.Str(a.Token)
	switch a.Provider {
	case "cloudflare":
		c := cloudflare.NewDefaultConfig()
		c.AuthToken = token
		return cloudflare.NewDNSProviderConfig(c)
	case "digitalocean":
		c := digitalocean.NewDefaultConfig()
		c.AuthToken = token
		return digitalocean.NewDNSProviderConfig(c)
	case "duckdns":
		c := duckdns.NewDefaultConfig()
		c.Token = token
		return duckdns.NewDNSProviderConfig(c)
	case "gandi":
		c := gandiv5.NewDefaultConfig()
		c.PersonalAccessToken = token
		return gandiv5.NewDNSProviderConfig(c)
	case "hetzner":
		c := hetzner.NewDefaultConfig()
		c.APIToken = token
		return hetzner.NewDNSProviderConfig(c)
	case "rfc2136":
		c := dnsupdate.NewDefaultConfig()
		c.Nameserver = model.Str(a.Server)
		if _, _, err := net.SplitHostPort(c.Nameserver); err != nil {
			c.Nameserver = net.JoinHostPort(c.Nameserver, "53")
		}
		c.TSIGKey, c.TSIGSecret, c.TSIGAlgorithm = model.Str(a.KeyName), token, "hmac-sha256."
		if a.KeyAlgorithm != nil && *a.KeyAlgorithm != "" {
			c.TSIGAlgorithm = string(*a.KeyAlgorithm) + "."
		}
		return dnsupdate.NewDNSProviderConfig(c)
	}
	return nil, fmt.Errorf("%q is not a supported provider", a.Provider)
}
