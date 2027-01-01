package cli

import (
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

// plain passes text on without characters that control a terminal. Names of
// devices, Wi-Fi networks, switches and websites come from others, who could
// otherwise change what an administrator sees, or type commands for them.
type plain struct{ io.Writer }

func (p plain) Write(b []byte) (int, error) {
	if _, err := io.WriteString(p.Writer, harmless(string(b))); err != nil {
		return 0, err
	}
	return len(b), nil
}

func harmless(s string) string {
	if !strings.ContainsFunc(s, controls) {
		return s
	}
	var b strings.Builder
	for len(s) > 0 {
		r, n := utf8.DecodeRuneInString(s)
		if controls(r) {
			b.WriteRune(utf8.RuneError)
		} else {
			b.WriteString(s[:n]) // also half a character, whose rest comes later
		}
		s = s[n:]
	}
	return b.String()
}

func controls(r rune) bool {
	return unicode.IsControl(r) && r != '\n' && r != '\t' || unicode.Is(unicode.Bidi_Control, r)
}

// colours is for the few things that the command line draws itself.
func (c *CLI) colours() io.Writer {
	if p, ok := c.Out.(plain); ok {
		return p.Writer
	}
	return c.Out
}
