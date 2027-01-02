package model

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

var (
	bucketRE  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{1,62}$`)
	regionRE  = regexp.MustCompile(`^[a-z0-9-]{1,40}$`)
	sha256RE  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	shareRE   = regexp.MustCompile(`^[^\x00-\x1f\x7f"/\\\[\]:|<>+=;,*?]{1,80}$`)
	clientRE  = regexp.MustCompile(`^[A-Za-z0-9._-]{5,200}$`)
	accountRE = regexp.MustCompile(`^[^\x00-\x1f\x7f]{1,200}$`)
)

// ShortestFilePassword is how long a password for a configuration file must be.
const ShortestFilePassword = 10

// SSHAddress adds the usual port to the address of a server. It returns
// nothing for what is not an address.
func SSHAddress(s string) string { return ServerAddress(s, "22") }

// ServerAddress adds port to the address of a server that has none. It returns
// nothing for what is not an address.
func ServerAddress(s, usual string) string {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		host, port = strings.Trim(s, "[]"), usual
	}
	if a, err := netip.ParseAddr(host); err != nil && !HostName(host) || err == nil && a.Zone() != "" {
		return ""
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return ""
	}
	return net.JoinHostPort(host, port)
}

// CertificateFingerprint reads a SHA-256 fingerprint in any usual notation.
func CertificateFingerprint(s string) string {
	s = strings.ToLower(strings.NewReplacer(":", "", " ", "").Replace(strings.TrimPrefix(strings.ToLower(s), "sha256:")))
	if !sha256RE.MatchString(s) {
		return ""
	}
	return s
}

// SignInApp tells apart the apps that somebody signs in to for a place.
func SignInApp(b api.BackupPlace) string {
	h := sha256.Sum256([]byte(strings.Join([]string{string(b.Type), Str(b.ClientId), Str(b.Tenant)}, "\x00")))
	return hex.EncodeToString(h[:6])
}

// SignInToken is what the configuration keeps of a sign-in. It names the app, so the
// token never goes to another service after somebody changed the place.
func SignInToken(b api.BackupPlace, token string) string { return SignInApp(b) + ":" + token }

// SignInOf returns the token of the service, or nothing if it is not of this app.
func SignInOf(b api.BackupPlace) string {
	t, ok := strings.CutPrefix(Str(b.Token), SignInApp(b)+":")
	if !ok {
		return ""
	}
	return t
}

func (v *checker) backups() {
	keys(v, "backups", List(v.c.Backups), func(b api.BackupPlace) string { return b.Name }, nameRE, nameRule)
	for _, b := range List(v.c.Backups) {
		p := func(f string) []string { return at("backups", b.Name, f) }
		if len(Str(b.FilePassword)) < ShortestFilePassword {
			v.add(p("filePassword"), "Choose a password of at least %d characters for the copies. You need it to use one", ShortestFilePassword)
		}
		if b.Encrypt != nil && !b.Encrypt.Valid() {
			v.add(p("encrypt"), "Use secrets or everything")
		}
		within(v, p("keep"), b.Keep, 1, 1000)
		v.outside(b, p, "on the page Backups, or with sign-in backup "+b.Name)
	}
}

// outside checks how the firewall reaches b. p gives the path of a field, and signIn says
// where to sign in with a cloud service.
func (v *checker) outside(b api.BackupPlace, p func(string) []string, signIn string) {
	if u := Str(b.Username); u != "" && !accountRE.MatchString(u) {
		v.add(p("username"), "%q is not a user name", u)
	}
	u, err := url.Parse(Str(b.Url))
	valid := err == nil && u.Host != "" && u.User == nil && u.RawQuery == "" && u.Fragment == "" && (u.Scheme == "https" || u.Scheme == "http")
	switch b.Type {
	case api.BackupPlaceTypeSftp:
		if SSHAddress(Str(b.Server)) == "" {
			v.add(p("server"), "Enter the name or address of the server, such as nas.example.com")
		}
		if Str(b.Username) == "" {
			v.add(p("username"), "Enter the user to sign in as")
		}
		if k := Str(b.HostKey); k != "" {
			v.publicKey(k, p("hostKey"))
		}
	case api.BackupPlaceTypeWebdav:
		if !valid {
			v.add(p("url"), "Enter the address of the folder, such as https://cloud.example.com/remote.php/dav/files/anna/")
		} else if u.Scheme == "http" && Str(b.Password) != "" {
			v.add(p("url"), "A password must not be sent without encryption. Use an https address")
		}
	case api.BackupPlaceTypeS3:
		if !valid {
			v.add(p("url"), "Enter the address of the service, such as https://s3.eu-central-1.amazonaws.com")
		}
		if !bucketRE.MatchString(Str(b.Bucket)) {
			v.add(p("bucket"), "Enter the name of the bucket")
		}
		if r := Str(b.Region); r != "" && !regionRE.MatchString(r) {
			v.add(p("region"), "%q is not a region, such as eu-central-1", r)
		}
		if Str(b.Username) == "" || Str(b.Password) == "" {
			v.add(p("username"), "Enter an access key, and its secret as the password")
		}
	case api.BackupPlaceTypeFtps, api.BackupPlaceTypeFtp, api.BackupPlaceTypeSmb:
		if ServerAddress(Str(b.Server), "21") == "" {
			v.add(p("server"), "Enter the name or address of the server, such as nas.example.com")
		}
		if Str(b.Username) == "" {
			v.add(p("username"), "Enter the user to sign in as")
		}
		if b.Type == api.BackupPlaceTypeSmb && !shareRE.MatchString(Str(b.Share)) {
			v.add(p("share"), "Enter only the name of the shared folder, such as backups")
		}
	case api.BackupPlaceTypeNfs:
		// The server itself tells the ports, so the address has none.
		host := strings.Trim(Str(b.Server), "[]")
		if a, err := netip.ParseAddr(host); err != nil && !HostName(host) || err == nil && a.Zone() != "" {
			v.add(p("server"), "Enter the name or address of the server, such as nas.example.com")
		}
		if s := Str(b.Share); !strings.HasPrefix(s, "/") || len(s) > 1000 {
			v.add(p("share"), "Enter the path that the server exports, such as /volume1/backups")
		}
	case api.BackupPlaceTypeGoogleDrive, api.BackupPlaceTypeOnedrive, api.BackupPlaceTypeDropbox:
		if !clientRE.MatchString(Str(b.ClientId)) {
			v.add(p("clientId"), "Enter the client ID or app key of the app that you registered with the service")
		}
		if b.Type == api.BackupPlaceTypeGoogleDrive && Str(b.ClientSecret) == "" {
			v.add(p("clientSecret"), "Enter the client secret that Google shows next to the client ID")
		}
		if t := Str(b.Tenant); t != "" && !guidRE.MatchString(t) && !HostName(t) {
			v.add(p("tenant"), "%q is not a directory (tenant) ID", t)
		}
		if Str(b.Token) == "" {
			v.add(p("token"), "Sign in with the service first: %s", signIn)
		} else if SignInOf(b) == "" {
			v.add(p("token"), "The sign-in was for another app. Sign in again: %s", signIn)
		}
	default:
		v.add(p("type"), "%q is not a kind of place", b.Type)
	}
	if c := Str(b.Certificate); c != "" && CertificateFingerprint(c) == "" {
		v.add(p("certificate"), "Enter the SHA-256 fingerprint of the certificate, which has 64 digits and letters")
	}
}
