// Package passwd turns passwords into hashes and checks them, and does the
// arithmetic of authenticator apps.
package passwd

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 6238, what every authenticator app uses
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const (
	minLength = 10
	maxLength = 72 // bcrypt ignores the rest
	cost      = 12
)

// One at a time, so that sign-in attempts cannot take all processors.
var hashing sync.Mutex

// ErrLength is returned for passwords that are too short or too long.
var ErrLength = fmt.Errorf("use a password of %d to %d characters", minLength, maxLength)

// Hash makes the hash of a new password.
func Hash(password string) (string, error) {
	if len(password) < minLength || len(password) > maxLength {
		return "", ErrLength
	}
	hashing.Lock()
	defer hashing.Unlock()
	h, err := bcrypt.GenerateFromPassword([]byte(password), cost)
	return string(h), err
}

// IsHash tells a hash from a password that someone typed.
func IsHash(s string) bool {
	c, err := bcrypt.Cost([]byte(s))
	return err == nil && c >= 10 && c <= 14 && len(s) == 60
}

var dummy, _ = bcrypt.GenerateFromPassword([]byte("no such user"), cost)

// Check compares a password with a hash. Without a hash it fails, and takes as
// long as with one.
func Check(hash, password string) bool {
	h := []byte(hash)
	if hash == "" {
		h = dummy
	}
	hashing.Lock()
	defer hashing.Unlock()
	return bcrypt.CompareHashAndPassword(h, []byte(password)) == nil && hash != ""
}

// Digest is a hash for values that are random, such as tokens.
func Digest(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

const step = 30 * time.Second

// NewSecret makes a secret for an authenticator app.
func NewSecret() string {
	b := make([]byte, 20)
	_, _ = rand.Read(b)
	return b32.EncodeToString(b)
}

func key(secret string) ([]byte, error) {
	k, err := b32.DecodeString(strings.TrimRight(strings.ToUpper(strings.ReplaceAll(secret, " ", "")), "="))
	if err != nil || len(k) < 10 {
		return nil, errors.New("this is not the secret of an authenticator app")
	}
	return k, nil
}

// CheckSecret reports whether secret can be used.
func CheckSecret(secret string) error {
	_, err := key(secret)
	return err
}

func codeAt(k []byte, n int64) string {
	m := hmac.New(sha1.New, k)
	_ = binary.Write(m, binary.BigEndian, n)
	h := m.Sum(nil)
	o := h[len(h)-1] & 15
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(h[o:])&0x7fffffff)%1_000_000)
}

// Code returns the code of secret at t.
func Code(secret string, t time.Time) string {
	k, err := key(secret)
	if err != nil {
		return ""
	}
	return codeAt(k, t.Unix()/int64(step/time.Second))
}

// CheckCode compares a code with the ones around t. Codes up to step last are
// used up. It returns the step that matched.
func CheckCode(secret, code string, t time.Time, last int64) (int64, bool) {
	k, err := key(secret)
	if err != nil {
		return 0, false
	}
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	now := t.Unix() / int64(step/time.Second)
	for n := now - 1; n <= now+1; n++ {
		if n > last && subtle.ConstantTimeCompare([]byte(codeAt(k, n)), []byte(code)) == 1 {
			return n, true
		}
	}
	return 0, false
}

// NewRecoveryCodes makes ten codes, and what to store of them.
func NewRecoveryCodes() (codes []string, stored string) {
	var hashes []string
	for range 10 {
		s := strings.ToLower(rand.Text()[:16])
		codes = append(codes, s[:4]+"-"+s[4:8]+"-"+s[8:12]+"-"+s[12:])
		hashes = append(hashes, Digest(s))
	}
	return codes, strings.Join(hashes, " ")
}

// UseRecoveryCode returns what is left in stored after using code.
func UseRecoveryCode(stored, code string) (string, bool) {
	h := Digest(strings.ToLower(strings.NewReplacer("-", "", " ", "").Replace(code)))
	var left []string
	found := false
	for _, s := range strings.Fields(stored) {
		if s == h {
			found = true
		} else {
			left = append(left, s)
		}
	}
	return strings.Join(left, " "), found
}
