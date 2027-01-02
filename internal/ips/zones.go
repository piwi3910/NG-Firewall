package ips

import (
	"slices"
	"strings"
)

// local are the names for networks at home that signatures use.
var local = []string{"$HOME_NET", "$HTTP_SERVERS", "$SMTP_SERVERS", "$SQL_SERVERS", "$DNS_SERVERS", "$TELNET_SERVERS", "$DC_SERVERS",
	"$DNP3_SERVER", "$DNP3_CLIENT", "$MODBUS_CLIENT", "$MODBUS_SERVER", "$ENIP_CLIENT", "$ENIP_SERVER"}

// within limits a signature to traffic of some networks. It works on the text, so
// the engine does not need another configuration, and does not have to start again.
// A signature for traffic between two networks at home needs two texts. Nothing comes
// back when there are no networks, or when the signature is not about them.
func within(rest, networks string) []string {
	open := strings.Index(rest, "(")
	if networks == "" || open < 0 {
		return nil
	}
	w := header(rest[:open])
	if len(w) != 6 {
		return nil
	}
	const from, arrow, to = 1, 3, 4
	with := func(side int, options string) string {
		x := slices.Clone(w)
		x[side] = networks
		return strings.Join(x, " ") + " " + options
	}
	options := rest[open:]
	fits := func(names ...string) []int {
		var out []int
		for _, side := range []int{from, to} {
			if slices.Contains(names, w[side]) {
				out = append(out, side)
			}
		}
		return out
	}
	sides := fits(local...)
	if len(sides) == 0 {
		sides = fits("any")
	}
	switch {
	case len(sides) == 0:
		return nil
	case len(sides) == 1:
		return []string{with(sides[0], options)}
	case w[arrow] == "<>" || strings.Contains(options, "gid:"):
		return []string{with(from, options)}
	}
	// Two signatures cannot have the same number in the same group.
	return []string{with(from, options), with(to, "(gid:2; "+strings.TrimPrefix(options, "("))}
}

// header splits the words of a signature before its options. Lists in brackets can
// have spaces.
func header(s string) []string {
	var out []string
	word, depth := "", 0
	for _, r := range s {
		switch {
		case r == '[':
			depth++
		case r == ']':
			depth--
		case r == ' ' || r == '\t':
			if depth == 0 && word != "" {
				out = append(out, word)
				word = ""
			}
			continue
		}
		word += string(r)
	}
	if word != "" {
		out = append(out, word)
	}
	return out
}
