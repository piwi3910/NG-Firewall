package hardware

import (
	"regexp"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

var (
	// What the names of makers and cards say besides the name itself.
	firmWords = regexp.MustCompile(`(?i)(,| and subsidiaries| semiconductor| technolog(y|ies)| corporation| corp\b| inc\b| ltd\b| co\.| electronics| communications| group).*$`)
	asides    = regexp.MustCompile(`\([^)]*\)|\[[^\]]*\]`)
	cardWords = regexp.MustCompile(`(?i)\b(pci[ -]express|pcie|pci|usb|fast ethernet|gigabit ethernet|gigabit network|ethernet|network|controller|connection|adapter|wireless|family|device|for)\b`)
	// The chip of a Mellanox card has a number that nobody knows.
	bracketed = regexp.MustCompile(`\[(ConnectX[^\]]*)\]`)
)

// card is the maker and the model in a few words, such as Intel I226-V. The database
// writes them in full, as in Intel Corporation Ethernet Controller I226-V.
func card(p *api.HardwarePort, id string) *string {
	vendor := vendors[id]
	if vendor == "" && p.Vendor != nil {
		vendor = strings.TrimSpace(firmWords.ReplaceAllString(*p.Vendor, ""))
	}
	model := ""
	if p.Model != nil {
		model = *p.Model
	}
	if !strings.HasPrefix(model, "PCI ") && !strings.HasPrefix(model, "USB ") { // not only a number
		if m := bracketed.FindStringSubmatch(model); m != nil {
			model = m[1]
		}
		if s := words(cardWords.ReplaceAllString(asides.ReplaceAllString(model, " "), " ")); s != "" {
			model = s
		}
	}
	// Some models begin with their maker.
	if len(model) >= len(vendor) && strings.EqualFold(model[:len(vendor)], vendor) {
		vendor = ""
	}
	return some(words(vendor + " " + model))
}

func words(s string) string { return strings.Join(strings.Fields(s), " ") }
