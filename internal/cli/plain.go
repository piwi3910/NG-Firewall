package cli

import (
	"io"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// plain passes text on without characters that control a terminal. Names of
// devices, Wi-Fi networks, switches and websites come from others, who could
// otherwise change what an administrator sees, or type commands for them.
type plain struct {
	io.Writer
	half []byte // the beginning of a character whose rest comes with the next part
}

func (p *plain) Write(b []byte) (int, error) {
	all := append(p.half, b...)
	p.half = nil
	// A character has at most four bytes. Passed on in two parts, it would not
	// be recognised as one that controls the terminal.
	for i := len(all) - 1; i >= 0 && i >= len(all)-utf8.UTFMax; i-- {
		if utf8.RuneStart(all[i]) {
			if !utf8.FullRune(all[i:]) {
				all, p.half = all[:i], slices.Clone(all[i:])
			}
			break
		}
	}
	if _, err := io.WriteString(p.Writer, harmless(string(all))); err != nil {
		return 0, err
	}
	return len(b), nil
}

// harmless also replaces what is not a character at all, because some terminals
// take single bytes for commands.
func harmless(s string) string {
	return strings.Map(func(r rune) rune {
		if controls(r) {
			return utf8.RuneError
		}
		return r
	}, s)
}

func controls(r rune) bool {
	return unicode.IsControl(r) && r != '\n' && r != '\t' || unicode.Is(unicode.Bidi_Control, r)
}

// colours is for the few things that the command line draws itself.
func (c *CLI) colours() io.Writer {
	if p, ok := c.Out.(*plain); ok {
		return p.Writer
	}
	return c.Out
}
