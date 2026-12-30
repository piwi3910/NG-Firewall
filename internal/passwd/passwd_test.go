package passwd

import (
	"testing"
	"time"
)

func TestCodesOfTheStandard(t *testing.T) {
	const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" // RFC 6238, appendix B
	for at, want := range map[int64]string{59: "287082", 1111111109: "081804", 1234567890: "005924", 20000000000: "353130"} {
		if got := Code(secret, time.Unix(at, 0)); got != want {
			t.Errorf("at %d: %s, want %s", at, got, want)
		}
	}
	now := time.Unix(1234567890, 0)
	n, ok := CheckCode(secret, "005 924", now.Add(20*time.Second), 0)
	if !ok {
		t.Fatal("a code from the step before was refused")
	}
	if _, ok := CheckCode(secret, "005924", now, n); ok {
		t.Error("a code worked twice")
	}
	if _, ok := CheckCode(secret, "005924", now.Add(2*time.Minute), 0); ok {
		t.Error("an old code worked")
	}
}

func TestRecoveryCodesWorkOnce(t *testing.T) {
	codes, stored := NewRecoveryCodes()
	left, ok := UseRecoveryCode(stored, codes[3])
	if !ok {
		t.Fatal("refused")
	}
	if _, ok := UseRecoveryCode(left, codes[3]); ok {
		t.Error("worked twice")
	}
	if _, ok := UseRecoveryCode(left, codes[4]); !ok {
		t.Error("another code was lost")
	}
}

func TestPasswords(t *testing.T) {
	h, err := Hash("long enough pw")
	if err != nil || !IsHash(h) || !Check(h, "long enough pw") || Check(h, "other") || Check("", "") || Check("", "no such user") {
		t.Error("wrong")
	}
	if _, err := Hash("short"); err == nil {
		t.Error("a short password was accepted")
	}
}
