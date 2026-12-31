package discover

import (
	"encoding/csv"
	"encoding/hex"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// makersDir has the lists of the IEEE, from the Debian package ieee-data.
const makersDir = "/usr/share/ieee-data"

// makers finds who the hardware addresses were given to. It reads the lists each
// time, because that takes a moment and keeping them takes megabytes.
func makers(dir string, macs []string) map[string]string {
	out := map[string]string{}
	if len(macs) == 0 {
		return out
	}
	// The first letters of an address that a list can have: 24, 28 or 36 bits.
	wanted := map[string][]string{}
	for _, m := range macs {
		hw, err := net.ParseMAC(m)
		if err != nil || len(hw) != 6 || private(m) {
			continue
		}
		h := strings.ToUpper(hex.EncodeToString(hw))
		for _, n := range []int{6, 7, 9} {
			wanted[h[:n]] = append(wanted[h[:n]], m)
		}
	}
	// A longer assignment is part of a shorter one that belongs to the IEEE itself.
	for _, name := range []string{"oui.csv", "mam.csv", "oui36.csv"} {
		f, err := os.Open(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		r := csv.NewReader(f)
		r.LazyQuotes, r.FieldsPerRecord, r.ReuseRecord = true, -1, true
		for {
			row, err := r.Read()
			if err != nil {
				break
			}
			if len(row) < 3 {
				continue
			}
			for _, m := range wanted[row[1]] {
				if n := maker(row[2]); n != "" {
					out[m] = n
				}
			}
		}
		f.Close()
	}
	return out
}

var companyForm = regexp.MustCompile(`(?i)[\s,.]+(inc|incorporated|corp|corporation|co|company|ltd|limited|llc|gmbh|ag|sa|s\.a|bv|b\.v|nv|ab|oy|as|a/s|kg|srl|s\.r\.l|spa|plc|pte|pty|private|\(shenzhen\)|\(china\))?[\s,.]*$`)

// maker shortens the name of a company to what people call it.
func maker(s string) string {
	s = strings.TrimSpace(s)
	if s == "Private" || s == "IEEE Registration Authority" {
		return ""
	}
	for {
		short := strings.TrimSpace(companyForm.ReplaceAllString(s, ""))
		if short == s || short == "" {
			return clean(s)
		}
		s = short
	}
}

// private reports whether a hardware address is made up instead of given to a
// maker. Phones do this for each network.
func private(mac string) bool {
	hw, err := net.ParseMAC(mac)
	return err == nil && len(hw) > 0 && hw[0]&2 != 0
}
