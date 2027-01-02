package engine

import (
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/conf"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/schema"
	"github.com/azrtydxb/Kuvryn-Guard/internal/seal"
)

// Images stores pictures by a name that tells what is in them.
type Images interface {
	ImagesOf(names []string, most int) map[string][]byte
	ImportImages(map[string][]byte) error
}

// A file with more could not be loaded again, because of the limit for requests.
const maxImages = 8 << 20

// Images are comments at the end of a file, so that older software can load it too.
var imageRE = regexp.MustCompile(`(?m)^# Image (\S+)\n((?:#   \S+\n?)+)`)

func (e *Engine) writeImages(c model.Config) string {
	if e.Images == nil {
		return ""
	}
	names := model.KeptGuestImages(c)
	have := e.Images.ImagesOf(names, maxImages)
	var out strings.Builder
	for _, n := range names {
		if have[n] == nil {
			fmt.Fprintf(&out, "\n# Without the image %s, which is missing or makes the file too large\n", n)
			continue
		}
		fmt.Fprintf(&out, "\n# Image %s\n", n)
		for l := range slices.Chunk([]byte(base64.StdEncoding.EncodeToString(have[n])), 96) {
			fmt.Fprintf(&out, "#   %s\n", l)
		}
	}
	return out.String()
}

// readImages returns the images in text that c shows.
func readImages(text string, c model.Config) (map[string][]byte, error) {
	out := map[string][]byte{}
	names := model.KeptGuestImages(c)
	for _, m := range imageRE.FindAllStringSubmatch(text, -1) {
		if !slices.Contains(names, m[1]) {
			continue
		}
		b, err := base64.StdEncoding.DecodeString(strings.NewReplacer("#", "", " ", "", "\n", "").Replace(m[2]))
		if err != nil {
			return nil, fmt.Errorf("the image %s is damaged", m[1])
		}
		out[m[1]] = b
	}
	return out, nil
}

// Refused says why a backup cannot be made or read.
type Refused string

func (r Refused) Error() string { return string(r) }

const (
	ErrNoPassword    = Refused("This file is protected with a password. Enter the one it was made with")
	ErrWrongPassword = Refused("This is not the password the file was made with")
	shortestPassword = 10
)

// A file that is protected with a password says so in a comment.
var saltRE = regexp.MustCompile(`(?m)^# Protected with a password, salt ([A-Z2-7]{26})$`)

// Backup returns the running configuration as text. With a password, the
// secrets in it can be read on every firewall, else only on this one.
func (e *Engine) Backup(password string) (string, error) {
	c, v := e.Running()
	key := e.key
	header := fmt.Sprintf("# Configuration of the firewall %s, version %d of %s.\n", c.System.Hostname, v.Version, v.Time.UTC().Format(time.DateTime+" UTC"))
	if password == "" {
		header += "# Only this firewall can read the secrets in it.\n"
	} else {
		if len(password) < shortestPassword {
			return "", Refused(fmt.Sprintf("Choose a password of at least %d characters", shortestPassword))
		}
		salt := seal.Salt()
		var err error
		if key, err = seal.FromPassword(password, salt); err != nil {
			return "", err
		}
		header += "# Protected with a password, salt " + salt + "\n"
	}
	text, err := sealed(c, key)
	return header + "\n" + text + e.writeImages(c), err
}

// A file of which everything is encrypted has one long word after its comments,
// with another file inside.
var hiddenRE = regexp.MustCompile(`(?m)^# All of it is encrypted\.\n\n(\S+)\n?$`)

// HiddenBackup is like Backup, and nothing in it can be read without the password.
func (e *Engine) HiddenBackup(password string) (string, error) {
	text, err := e.Backup(password)
	if err != nil {
		return "", err
	}
	m := saltRE.FindStringSubmatch(text)
	if m == nil {
		return "", Refused("Everything can only be encrypted with a password")
	}
	key, err := seal.FromPassword(password, m[1])
	if err != nil {
		return "", err
	}
	return "# Configuration of a firewall.\n" + m[0] + "\n# All of it is encrypted.\n\n" + key.Seal(text) + "\n", nil
}

// sealed writes c as text with its secrets encrypted.
func sealed(c model.Config, key *seal.Key) (string, error) {
	t, err := conf.ToTree(c)
	if err != nil {
		return "", err
	}
	if err := schema.Secrets(t, func(_ []string, v string) (string, error) { return key.Seal(v), nil }); err != nil {
		return "", err
	}
	return conf.File(t), nil
}

// LoadFile puts a configuration file into the draft.
func (e *Engine) LoadFile(text, password string, guards ...Guard) (api.Draft, error) {
	// An editor on Windows ends lines in its own way.
	text = strings.ReplaceAll(strings.TrimPrefix(text, "\ufeff"), "\r\n", "\n")
	salt := saltRE.FindStringSubmatch(text)
	if h := hiddenRE.FindStringSubmatch(text); h != nil && salt != nil {
		if password == "" {
			return api.Draft{}, ErrNoPassword
		}
		key, err := seal.FromPassword(password, salt[1])
		if err != nil {
			return api.Draft{}, err
		}
		if text, err = key.Open(h[1]); err != nil {
			return api.Draft{}, ErrWrongPassword
		}
	}
	t, err := conf.Parse(text)
	if err != nil {
		return api.Draft{}, Refused("This is not a configuration file: " + err.Error())
	}
	if salt != nil {
		if password == "" {
			return api.Draft{}, ErrNoPassword
		}
		key, err := seal.FromPassword(password, salt[1])
		if err != nil {
			return api.Draft{}, err
		}
		if err := schema.Secrets(t, func(_ []string, v string) (string, error) { return key.Open(v) }); err != nil {
			return api.Draft{}, ErrWrongPassword
		}
	}
	c, err := e.fromTree(t)
	if errors.Is(err, seal.ErrOther) {
		return api.Draft{}, Refused("In this file, " + err.Error() + ". Or make the backup again with a password, which works on every firewall")
	}
	if err != nil {
		return api.Draft{}, Refused("This is not a configuration file: " + err.Error())
	}
	images, err := readImages(text, c)
	if err != nil {
		return api.Draft{}, Refused("In this file, " + err.Error())
	}
	model.KeepWebPort(&c)
	e.mu.Lock()
	revision := e.draft.Revision
	e.mu.Unlock()
	d, err := e.setDraft(revision, c, true, nil, guards...)
	if err == nil && e.Images != nil && len(images) > 0 {
		err = e.Images.ImportImages(images)
	}
	return d, err
}
