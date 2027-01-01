package cli

import (
	"strings"
	"testing"
)

func TestNamesOfOthersCannotControlTheTerminal(t *testing.T) {
	var b strings.Builder
	w := plain{&b}
	in := "TV\x1b]0;x\x07\x1b[2J\r\u009b1m\u202egnp.exe\té漢\n"
	if n, err := w.Write([]byte(in)); n != len(in) || err != nil {
		t.Fatal(n, err)
	}
	// A character can come in two parts.
	_, _ = w.Write([]byte("é"[:1]))
	_, _ = w.Write([]byte("é"[1:]))
	const no = "\ufffd"
	if want := "TV" + no + "]0;x" + no + no + "[2J" + no + no + "1m" + no + "gnp.exe\té漢\né"; b.String() != want {
		t.Errorf("got %q, want %q", b.String(), want)
	}
}
