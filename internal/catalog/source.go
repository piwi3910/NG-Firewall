package catalog

import (
	"bytes"
	"context"
	"crypto/ed25519"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

// The apps have a repository of their own, so that they get newer versions without an
// update of the firewall: https://github.com/azrtydxb/Kuvryn-Guard-Apps. It tries each
// version and publishes one signed file with all apps, which the firewall fetches.
const address = "https://github.com/azrtydxb/Kuvryn-Guard-Apps/releases/latest/download/catalogue.json"

const (
	// signedAs is what the signature is valid for, and nothing else.
	signedAs = "Kuvryn Guard catalogue\n"
	// format is raised there when earlier firewalls could do harm with a new catalogue.
	format  = 1
	maxFile = 8 << 20
)

// shipped is the catalogue for a firewall that did not reach the internet yet. Bring it up
// to date before a release with make catalog.
//
//go:embed catalogue.json
var shipped []byte

//go:embed catalogue.pub
var publicKey string

// book is a catalogue that was checked. Nothing changes it.
type book struct {
	built time.Time
	apps  []App
	// left are the apps that this version of the firewall does not accept.
	left []string
}

var current atomic.Pointer[book]

func init() {
	b, err := readBook(shipped, trusted())
	if err != nil {
		panic(err)
	}
	current.Store(b)
}

func trusted() ed25519.PublicKey {
	k, err := base64.StdEncoding.DecodeString(strings.TrimSpace(publicKey))
	if err != nil || len(k) != ed25519.PublicKeySize {
		panic("the public key of the catalogue is damaged")
	}
	return k
}

// All lists the apps.
func All() []App { return current.Load().apps }

// readBook checks the signature of a catalogue, and then each app in it. What is signed
// can still have mistakes, or be made for a later version. So an app gets in only if all
// it asks for is known here, and there is no word for more rights than a container has.
func readBook(file []byte, key ed25519.PublicKey) (*book, error) {
	var signed struct{ Signature, Catalogue string }
	if err := json.Unmarshal(file, &signed); err != nil {
		return nil, errors.New("this is not a catalogue of apps")
	}
	sig, err := base64.StdEncoding.DecodeString(signed.Signature)
	if err != nil || !ed25519.Verify(key, []byte(signedAs+signed.Catalogue), sig) {
		return nil, errors.New("the signature of the catalogue is not from its makers")
	}
	var all struct {
		Format int
		Built  time.Time
		Apps   []json.RawMessage
	}
	if err := json.Unmarshal([]byte(signed.Catalogue), &all); err != nil {
		return nil, errors.New("the catalogue is damaged")
	}
	if all.Format != format {
		return nil, errors.New("the catalogue needs a newer version of the firewall")
	}
	out := &book{built: all.Built}
	for _, x := range all.Apps {
		a, err := readApp(x)
		if err == nil && slices.ContainsFunc(out.apps, func(b App) bool { return b.Name == a.Name }) {
			err = errors.New("it is there twice")
		}
		if err != nil {
			slog.Warn("left an app out of the catalogue", "app", a.Name, "error", err)
			out.left = append(out.left, a.Name)
			continue
		}
		out.apps = append(out.apps, a)
	}
	if len(out.apps) == 0 {
		return nil, errors.New("the catalogue has no app for this firewall")
	}
	return out, nil
}

// readApp reads one app. More about it than this version knows does no harm, but
// more about how to run it does.
func readApp(b []byte) (App, error) {
	var x struct {
		Name, Title, Category, About, Website, Docs, Code, License, Origin, After, Logo string

		Terms              []Terms
		Storage            []Storage
		Container, Machine json.RawMessage
		Versions           []Version
	}
	err := json.Unmarshal(b, &x)
	a := App{Name: x.Name, Title: x.Title, Category: x.Category, About: x.About, Website: x.Website, Docs: x.Docs, Code: x.Code, License: x.License,
		Source: x.Origin, After: x.After, Logo: x.Logo, Terms: x.Terms, Storage: x.Storage, Versions: x.Versions}
	if err != nil {
		return a, err
	}
	strict := func(b []byte, to any) error {
		d := json.NewDecoder(bytes.NewReader(b))
		d.DisallowUnknownFields()
		return d.Decode(to)
	}
	type common struct {
		Processor, Web string
		Ports          []string
	}
	var run common
	switch {
	case (x.Container == nil) == (x.Machine == nil):
		return a, errors.New("it is neither a container nor a virtual machine")
	case x.Container != nil:
		var c struct {
			common
			Settings []Setting
			Parts    []Part
		}
		err = strict(x.Container, &c)
		run, a.Settings, a.Parts = c.common, c.Settings, c.Parts
	default:
		var m struct {
			common
			System
		}
		err = strict(x.Machine, &m)
		run, a.System = m.common, &m.System
	}
	if err != nil {
		return a, err
	}
	a.Processor, a.Web, a.Ports = run.Processor, run.Web, run.Ports
	if err := a.check(); err != nil {
		return a, err
	}
	return a.at(a.Versions[0]), nil
}

var (
	imageRE  = regexp.MustCompile(`^(docker\.io|ghcr\.io|quay\.io)/[a-z0-9._/-]+:[A-Za-z0-9_][A-Za-z0-9._-]{0,127}@sha256:[0-9a-f]{64}$`)
	hashRE   = regexp.MustCompile(`^([0-9a-f]{64})?$`)
	portRE   = regexp.MustCompile(`^(tcp|udp)/[0-9]{1,5}(-[0-9]{1,5})?$`)
	webRE    = regexp.MustCompile(`^(https?://\{address\}(:[0-9]{1,5})?(/[A-Za-z0-9._/-]*)?|\{[A-Z_]+\})$`)
	wordRE   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,60}$`)
	logoRE   = regexp.MustCompile(`^data:image/(png|svg\+xml);base64,[A-Za-z0-9+/=]+$`)
	folderRE = regexp.MustCompile(`^(/[A-Za-z0-9._-]+)+$`)
)

const (
	maxText = 1000
	maxLogo = 100 << 10
	maxPort = 50
)

// check says why the firewall does not offer the app. The configuration that comes out of
// it is checked again, like one that a person writes.
func (a App) check() error {
	web := func(s string) bool {
		u, err := url.Parse(s)
		return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && len(s) <= maxText
	}
	texts := []string{a.Title, a.Category, a.About, a.License, a.Source, a.After}
	links := []string{a.Website}
	for _, s := range []string{a.Docs, a.Code} {
		if s != "" {
			links = append(links, s)
		}
	}
	for _, t := range a.Terms {
		texts, links = append(texts, t.Title), append(links, t.URL)
	}
	for _, s := range a.Settings {
		texts = append(texts, s.Title, s.Help, s.Placeholder)
		if !wordRE.MatchString(s.Name) {
			return fmt.Errorf("%q is not the name of a setting", s.Name)
		}
	}
	for _, v := range a.Versions {
		texts = append(texts, v.Version, v.Added, v.Tested)
		if v.Notes != "" {
			links = append(links, v.Notes)
		}
	}
	switch {
	case !model.ContainerName(a.Name):
		return errors.New("it has no proper name")
	case slices.ContainsFunc(texts, func(s string) bool { return len(s) > maxText }):
		return errors.New("one of its texts is too long")
	case slices.Contains([]string{a.Title, a.Category, a.About, a.License, a.Source}, ""):
		return errors.New("its description is not complete")
	case !allOf(links, web):
		return errors.New("one of its links is not a web address with https")
	case a.Logo != "" && (len(a.Logo) > maxLogo || !logoRE.MatchString(a.Logo)):
		return errors.New("its logo is not a small picture")
	case len(a.Ports) == 0 || len(a.Ports) > maxPort || !allOf(a.Ports, portRE.MatchString):
		return errors.New("its ports are wrong")
	case a.Web != "" && !webRE.MatchString(a.Web):
		return errors.New("its web page is not at its own address")
	case len(a.Versions) == 0:
		return errors.New("it has no versions")
	}
	for _, s := range a.Storage {
		if !slices.ContainsFunc(a.Parts, func(p Part) bool { return p.Name == s.Part && slices.Contains(p.Volumes, s.Folder) }) {
			return fmt.Errorf("its storage %q is no volume of it", s.Folder)
		}
		if s.Title == "" || len(s.Title) > maxText {
			return fmt.Errorf("its storage %q has no proper title", s.Folder)
		}
	}
	if a.System != nil {
		return a.checkSystem(web)
	}
	if len(a.Parts) == 0 || a.Parts[0].Name != "" || a.Parts[0].Companion {
		return errors.New("it has no main container")
	}
	for i, p := range a.Parts {
		switch {
		case i > 0 && !model.ContainerName(partName(a.Name, p)):
			return fmt.Errorf("the part %q has no proper name", p.Name)
		case p.MemoryMb < 1:
			return fmt.Errorf("the part %q has no limit for its memory", p.Name)
		case !allOf(p.Volumes, func(s string) bool { return folderRE.MatchString(s) && path.Clean(s) == s }):
			return fmt.Errorf("the part %q keeps data at a wrong place", p.Name)
		}
		for k := range p.Environment {
			if !wordRE.MatchString(k) {
				return fmt.Errorf("%q is not the name of a setting", k)
			}
		}
	}
	for _, v := range a.Versions {
		for _, p := range a.Parts {
			if !imageRE.MatchString(v.Images[p.key()]) {
				return fmt.Errorf("version %s has no image with a digest for the part %q", v.Version, p.Name)
			}
		}
	}
	return nil
}

func (a App) checkSystem(web func(string) bool) error {
	s := a.System
	if s.Cpus < 1 || s.MemoryMb < 1 || s.DiskGb < 1 || s.Firmware != "" && !s.Firmware.Valid() || !slices.Contains([]string{"needed", "optional", "none"}, s.Login) {
		return errors.New("its virtual machine is not complete")
	}
	for _, v := range a.Versions {
		if len(v.Disks) == 0 {
			return fmt.Errorf("version %s has no disk image", v.Version)
		}
		for _, d := range v.Disks {
			if !web(d.URL) || !hashRE.MatchString(d.SHA256) {
				return fmt.Errorf("version %s has a wrong disk image", v.Version)
			}
		}
	}
	return nil
}

func allOf(l []string, yes func(string) bool) bool {
	return !slices.ContainsFunc(l, func(s string) bool { return !yes(s) })
}

// Source keeps the catalogue up to date.
type Source struct {
	file, address string
	key           ed25519.PublicKey
	client        *http.Client

	mu      sync.Mutex
	checked time.Time
	problem string
}

// Open uses the catalogue that was fetched last and is kept in file, unless this version of
// the firewall came with a newer one.
func Open(file string) *Source {
	s := &Source{file: file, address: address, key: trusted(), client: &http.Client{Timeout: time.Minute}}
	b, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return s
	}
	var x *book
	if err == nil {
		x, err = readBook(b, s.key)
	}
	if err != nil {
		slog.Warn("the stored catalogue of apps is not used", "error", err)
		return s
	}
	if x.built.After(current.Load().built) {
		current.Store(x)
	}
	return s
}

// Refresh fetches the catalogue. What is installed stays as it is.
func (s *Source) Refresh(ctx context.Context) error {
	err := s.refresh(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.checked, s.problem = time.Now(), ""
	if err != nil {
		s.problem = err.Error()
	}
	return err
}

func (s *Source) refresh(ctx context.Context) error {
	q, err := http.NewRequestWithContext(ctx, http.MethodGet, s.address, nil)
	if err != nil {
		return err
	}
	a, err := s.client.Do(q)
	if where := (*url.Error)(nil); errors.As(err, &where) {
		err = where.Err
	}
	if err != nil {
		return err
	}
	defer a.Body.Close()
	if a.StatusCode != http.StatusOK {
		return fmt.Errorf("the server answered %s", a.Status)
	}
	b, err := io.ReadAll(io.LimitReader(a.Body, maxFile+1))
	if err != nil {
		return err
	}
	if len(b) > maxFile {
		return errors.New("the catalogue is too large")
	}
	x, err := readBook(b, s.key)
	if err != nil {
		return err
	}
	// Somebody between us and the server could send an old one, with holes that are
	// closed since.
	now := current.Load().built
	if x.built.Before(now) {
		return fmt.Errorf("the server has a catalogue of %s, older than the one in use", x.built.Format(time.DateOnly))
	}
	if x.built.Equal(now) {
		return nil
	}
	if err := store.Write(s.file, b, 0o600); err != nil {
		return err
	}
	current.Store(x)
	return nil
}

// Status says how new the catalogue is.
func (s *Source) Status() api.AppCatalogStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := current.Load()
	out := api.AppCatalogStatus{Built: b.built, LeftOut: append([]string{}, b.left...)}
	if !s.checked.IsZero() {
		out.Checked = model.Ptr(s.checked)
	}
	if s.problem != "" {
		out.Error = model.Ptr(s.problem)
	}
	return out
}
