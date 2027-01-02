package guests

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

// Guests load the images over the Wi-Fi before they can do anything else, and every
// update copies them to the other system, so they have limits.
const (
	MaxImage  = 1 << 20
	maxImages = 50
)

//go:embed logo.webp
var logo embed.FS

// Refused says why an image cannot be stored or deleted.
type Refused string

func (r Refused) Error() string { return string(r) }

// kinds are the images that every phone can show. SVG is not one of them, because it
// can contain scripts.
var kinds = map[string]string{"image/png": "png", "image/jpeg": "jpg", "image/webp": "webp"}

// Image is a stored image.
type Image struct {
	Name string
	Size int64
}

// Images lists the uploaded images.
func (m *Manager) Images() ([]Image, error) {
	es, err := os.ReadDir(m.images)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	out := []Image{}
	for _, e := range es {
		if i, err := e.Info(); err == nil && i.Mode().IsRegular() && model.GuestImageName(e.Name()) {
			out = append(out, Image{e.Name(), i.Size()})
		}
	}
	return out, nil
}

var notInName = regexp.MustCompile(`[^a-z0-9]+`)

func hashOf(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:6]) }

// AddImage stores an image. Its name begins like file and has a hash of the contents.
func (m *Manager) AddImage(file string, b []byte) (Image, error) {
	if len(b) > MaxImage {
		return Image{}, Refused("An image can have up to 1 MB")
	}
	kind := kinds[http.DetectContentType(b)]
	if kind == "" {
		return Image{}, Refused("This is not a PNG, JPEG or WebP image")
	}
	file = strings.TrimSuffix(file, filepath.Ext(file))
	file = strings.Trim(notInName.ReplaceAllString(strings.ToLower(file), "-"), "-")
	if file = strings.Trim(file[:min(len(file), 30)], "-"); file == "" {
		file = "image"
	}
	name := fmt.Sprintf("%s-%s.%s", file, hashOf(b), kind)
	m.storing.Lock()
	defer m.storing.Unlock()
	all, err := m.Images()
	if err != nil {
		return Image{}, err
	}
	out := Image{name, int64(len(b))}
	if slices.Contains(all, out) {
		return out, nil
	}
	if len(all) >= maxImages {
		return Image{}, Refused(fmt.Sprintf("There are %d images already. Delete some first", maxImages))
	}
	return out, m.keepImage(name, b)
}

func (m *Manager) keepImage(name string, b []byte) error {
	if err := os.MkdirAll(m.images, 0o700); err != nil {
		return err
	}
	return store.Write(filepath.Join(m.images, name), b, 0o600)
}

// DeleteImage removes an image.
func (m *Manager) DeleteImage(name string) error {
	if !model.GuestImageName(name) {
		return fs.ErrNotExist
	}
	return os.Remove(filepath.Join(m.images, name))
}

// Image returns an image with its type, also the logo that every firewall has.
func (m *Manager) Image(name string) ([]byte, string, error) {
	if name == model.GuestLogo {
		b, err := logo.ReadFile("logo.webp")
		return b, "image/webp", err
	}
	if !model.GuestImageName(name) {
		return nil, "", fs.ErrNotExist
	}
	b, err := os.ReadFile(filepath.Join(m.images, name))
	return b, http.DetectContentType(b), err
}

// hasImage reports whether a page can show name.
func (m *Manager) hasImage(name string) bool {
	if !model.GuestImageName(name) {
		return false
	}
	_, err := os.Stat(filepath.Join(m.images, name))
	return err == nil
}

// ImageNames lists the images here that the running configuration uses, for the other
// member of a cluster.
func (m *Manager) ImageNames() []string {
	m.mu.Lock()
	c := m.c
	m.mu.Unlock()
	return slices.DeleteFunc(model.KeptGuestImages(c), func(n string) bool { return !m.hasImage(n) })
}

// ImagesOf returns those of names that are here, as long as they have up to most bytes
// together. The first one always fits.
func (m *Manager) ImagesOf(names []string, most int) map[string][]byte {
	out := map[string][]byte{}
	for _, n := range names {
		if !model.GuestImageName(n) {
			continue
		}
		b, _, err := m.Image(n)
		if err != nil || len(out) > 0 && len(b) > most {
			continue
		}
		out[n], most = b, most-len(b)
	}
	return out
}

// MissingImages lists what c shows, here or on other firewalls, and is not here.
func (m *Manager) MissingImages(c model.Config) []string {
	return slices.DeleteFunc(model.KeptGuestImages(c), m.hasImage)
}

// ImportImages takes images of the other member. The name of each tells what must be in it.
func (m *Manager) ImportImages(in map[string][]byte) error {
	m.storing.Lock()
	defer m.storing.Unlock()
	for n, b := range in {
		if !model.GuestImageName(n) || len(b) > MaxImage || !strings.HasSuffix(strings.TrimSuffix(n, filepath.Ext(n)), "-"+hashOf(b)) || "."+kinds[http.DetectContentType(b)] != filepath.Ext(n) {
			return fmt.Errorf("%q is not an image for guests", n)
		}
		if err := m.keepImage(n, b); err != nil {
			return err
		}
	}
	return nil
}
