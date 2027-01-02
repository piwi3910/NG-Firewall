// Package seal encrypts secrets in the configuration file with a key that
// stays on the firewall, so the file can be copied without giving them away.
package seal

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"

	"golang.org/x/crypto/scrypt"

	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

const prefix = "sealed:"

// ErrOther means that a value was sealed with a different key.
var ErrOther = errors.New("was sealed on another firewall, type it again")

// Key seals and opens values.
type Key struct{ aead cipher.AEAD }

// Load reads the key at path, or makes it.
func Load(path string) (*Key, error) {
	k, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		k = make([]byte, 32)
		if _, err := rand.Read(k); err != nil {
			return nil, err
		}
		err = store.Write(path, k, 0o600)
	}
	if err != nil {
		return nil, err
	}
	key, err := newKey(k)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return key, nil
}

func newKey(k []byte) (*Key, error) {
	b, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	a, err := cipher.NewGCMWithRandomNonce(b)
	return &Key{a}, err
}

// Salt makes the public value that goes with a key from a password.
func Salt() string {
	return rand.Text()
}

// FromPassword makes a key that every firewall can make again from the same
// password and salt.
func FromPassword(password, salt string) (*Key, error) {
	k, err := scrypt.Key([]byte(password), []byte(salt), 1<<16, 8, 1, 32)
	if err != nil {
		return nil, err
	}
	return newKey(k)
}

// Name makes a name that goes with a password. It takes as long to guess the password from
// it as from something that was sealed with it.
func Name(password, purpose string) (string, error) {
	k, err := scrypt.Key([]byte(password), []byte("name for "+purpose), 1<<16, 8, 1, 32)
	return hex.EncodeToString(k)[:min(12, 2*len(k))], err
}

// Seal encrypts s.
func (k *Key) Seal(s string) string {
	return prefix + base64.RawURLEncoding.EncodeToString(k.aead.Seal(nil, nil, []byte(s), nil))
}

// Open decrypts what Seal made. Any other value comes back as it is.
func (k *Key) Open(s string) (string, error) {
	enc, ok := strings.CutPrefix(s, prefix)
	if !ok {
		return s, nil
	}
	b, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil {
		return "", ErrOther
	}
	p, err := k.aead.Open(nil, nil, b, nil)
	if err != nil {
		return "", ErrOther
	}
	return string(p), nil
}
