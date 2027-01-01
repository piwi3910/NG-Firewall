// Package update brings new software to the firewall. A new version is
// installed in a copy of the system and started once on trial. When it does not
// work, the old system is still there and starts again.
package update

import (
	"archive/tar"
	"cmp"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// An update is a tar file: the manifest, its signature, and the packages the
// manifest lists with their hashes. Only the manifest is signed, and it comes
// first, so a few kilobytes tell what an update on a server is.
const (
	manifestName  = "manifest.json"
	signatureName = "manifest.sig"
	packageDir    = "packages/"
	product       = "ng-firewall"
	moduleProduct = "ng-firewall-module" // earlier versions refuse it
	format        = 1
	maxManifest   = 4 << 20
	// The signature is only valid for this purpose.
	signedAs = "NG Firewall update\n"

	// What the same things are called once the product is renamed. This version
	// accepts both and still makes files that earlier versions accept.
	nextProduct       = "kuvryn-guard"
	nextModuleProduct = "kuvryn-guard-module"
	nextSignedAs      = "Kuvryn Guard update\n"
)

// MaxSize is the largest update that is accepted.
const MaxSize = 4 << 30

// Manifest says what is in an update.
type Manifest struct {
	Format       int       `json:"format"`
	Product      string    `json:"product"`
	Version      string    `json:"version"`
	Architecture string    `json:"architecture"`
	Built        time.Time `json:"built"`
	Notes        string    `json:"notes,omitempty"`
	// Module is set for an update of one module, such as ips. It is for one
	// version of the firewall. Program is the version of what runs in it.
	Module  string `json:"module,omitempty"`
	For     string `json:"for,omitempty"`
	Program string `json:"program,omitempty"`
	// Install lists the packages that must be there afterwards. The others
	// are only used to renew what is installed, or because these need them.
	Install []string        `json:"install"`
	Files   map[string]File `json:"files"`
}

// File is one package.
type File struct {
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Security says whether the update fixes security problems. Its notes have a
// line for each, such as "Security: a stranger could sign in".
func (m Manifest) Security() bool {
	return securityRE.MatchString(m.Notes)
}

// Restart is why the makers want a restart into this update, or empty. Its notes
// have a line for that, such as "Restart: a hole in the kernel is closed".
func (m Manifest) Restart() string {
	if x := restartRE.FindStringSubmatch(m.Notes); x != nil {
		return cmp.Or(x[1], "its makers ask for it")
	}
	return ""
}

// Size is the size of all packages.
func (m Manifest) Size() int64 {
	var n int64
	for _, f := range m.Files {
		n += f.Size
	}
	return n
}

var (
	versionRE  = regexp.MustCompile(`^[0-9][A-Za-z0-9.+~-]{0,100}$`)
	fileRE     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+~%:_-]{0,250}$`)
	securityRE = regexp.MustCompile(`(?im)^\s*security:`)
	restartRE  = regexp.MustCompile(`(?im)^\s*restart:\s*(.*?)\s*$`)
	nameRE     = regexp.MustCompile(`^[a-z0-9][a-z0-9.+-]{0,100}$`)
)

func (m Manifest) check() error {
	module := m.Product == moduleProduct || m.Product == nextModuleProduct
	switch {
	case !module && m.Product != product && m.Product != nextProduct:
		return errors.New("this file is not an update of Kuvryn Guard")
	case m.Format != format:
		return errors.New("this update needs a newer version first")
	case !versionRE.MatchString(m.Version) || len(m.Install) == 0 || module != (m.Module != ""):
		return errors.New("the update is damaged")
	case m.Module != "" && (!nameRE.MatchString(m.Module) || !versionRE.MatchString(m.For) || !slices.Equal(m.Install, []string{modulePackage(m.Module)})):
		return errors.New("the update is damaged")
	}
	for _, p := range m.Install {
		if !nameRE.MatchString(p) {
			return errors.New("the update is damaged")
		}
	}
	for n, f := range m.Files {
		if !fileRE.MatchString(n) || f.Size < 0 || f.Size > MaxSize {
			return errors.New("the update is damaged")
		}
	}
	if m.Size() > MaxSize {
		return errors.New("the update is too large")
	}
	return nil
}

// Keys reads the public keys that updates may be signed with.
func Keys(dir string) ([]ed25519.PublicKey, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.pub"))
	if err != nil {
		return nil, err
	}
	var out []ed25519.PublicKey
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		k, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
		if err != nil || len(k) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("%s is not a public key", f)
		}
		out = append(out, k)
	}
	return out, nil
}

// ReadManifest reads the signed start of an update.
func ReadManifest(r io.Reader, keys []ed25519.PublicKey) (Manifest, error) {
	m, _, err := open(r, keys)
	return m, err
}

func open(r io.Reader, keys []ed25519.PublicKey) (Manifest, *tar.Reader, error) {
	var m Manifest
	t := tar.NewReader(r)
	part := func(name string) ([]byte, error) {
		h, err := t.Next()
		if err != nil || h.Name != name || h.Size > maxManifest {
			return nil, errors.New("this file is not an update of Kuvryn Guard")
		}
		return io.ReadAll(t)
	}
	b, err := part(manifestName)
	if err != nil {
		return m, nil, err
	}
	s, err := part(signatureName)
	if err != nil {
		return m, nil, err
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(s)))
	if err != nil || !slices.ContainsFunc(keys, func(k ed25519.PublicKey) bool {
		return ed25519.Verify(k, append([]byte(signedAs), b...), sig) || ed25519.Verify(k, append([]byte(nextSignedAs), b...), sig)
	}) {
		return m, nil, errors.New("the signature of the update is not from the makers of this firewall")
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return m, nil, errors.New("the update is damaged")
	}
	return m, t, m.check()
}

// Unpack checks the update in r completely. It writes the packages to dir, or
// nowhere if dir is empty. progress gets the bytes done so far.
func Unpack(r io.Reader, keys []ed25519.PublicKey, dir string, progress func(int64)) (Manifest, error) {
	m, t, err := open(r, keys)
	if err != nil {
		return m, err
	}
	missing := len(m.Files)
	var done int64
	seen := map[string]bool{}
	for {
		h, err := t.Next()
		if errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return m, errors.New("the update is not complete")
		}
		name, ok := strings.CutPrefix(h.Name, packageDir)
		f, known := m.Files[name]
		if !ok || !known || seen[name] || h.Typeflag != tar.TypeReg || h.Size != f.Size {
			return m, errors.New("the update is damaged")
		}
		seen[name] = true
		missing--
		if err := unpackFile(t, f, dir, name); err != nil {
			return m, err
		}
		done += f.Size
		if progress != nil {
			progress(done)
		}
	}
	if missing > 0 {
		return m, errors.New("the update is not complete")
	}
	return m, nil
}

func unpackFile(r io.Reader, f File, dir, name string) error {
	sum := sha256.New()
	out := io.Writer(sum)
	var file *os.File
	if dir != "" {
		var err error
		if file, err = os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644); err != nil {
			return err
		}
		defer file.Close()
		out = io.MultiWriter(sum, file)
	}
	n, err := io.Copy(out, r)
	if errors.Is(err, io.ErrUnexpectedEOF) {
		return errors.New("the update is not complete")
	} else if err != nil {
		return err
	}
	if n != f.Size || hex.EncodeToString(sum.Sum(nil)) != f.SHA256 {
		return errors.New("the update is damaged")
	}
	if file != nil {
		return file.Close()
	}
	return nil
}

// Pack writes an update with all files of dir to w. It fills in the format and
// the list of files.
func Pack(w io.Writer, m Manifest, dir string, key ed25519.PrivateKey) error {
	m.Format, m.Product, m.Files = format, product, map[string]File{}
	if m.Module != "" {
		m.Product = moduleProduct
	}
	es, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range es {
		f, err := os.Open(filepath.Join(dir, e.Name()))
		if err != nil {
			return err
		}
		sum := sha256.New()
		n, err := io.Copy(sum, f)
		_ = f.Close()
		if err != nil {
			return err
		}
		m.Files[e.Name()] = File{Size: n, SHA256: hex.EncodeToString(sum.Sum(nil))}
	}
	if err := m.check(); err != nil {
		return err
	}
	b, err := json.MarshalIndent(m, "", " ")
	if err != nil {
		return err
	}
	t := tar.NewWriter(w)
	small := func(name string, b []byte) error {
		if err := t.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(b)), ModTime: m.Built}); err != nil {
			return err
		}
		_, err := t.Write(b)
		return err
	}
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(key, append([]byte(signedAs), b...)))
	if err := errors.Join(small(manifestName, b), small(signatureName, []byte(sig+"\n"))); err != nil {
		return err
	}
	for _, e := range es { // sorted by name
		f, err := os.Open(filepath.Join(dir, e.Name()))
		if err != nil {
			return err
		}
		err = t.WriteHeader(&tar.Header{Name: packageDir + e.Name(), Mode: 0o644, Size: m.Files[e.Name()].Size, ModTime: m.Built})
		if err == nil {
			_, err = io.Copy(t, f)
		}
		_ = f.Close()
		if err != nil {
			return err
		}
	}
	return t.Close()
}
