// Package forward is the proxy that devices are set to use: for web pages, for
// FTP and for anything that speaks SOCKS.
//
// It decides little itself. Each connection it makes for a device enters the
// firewall again, through an interface in the zone of that device, with the
// address and the hardware address of the device. So the policies, and
// everything they ask for, see the same as without the proxy.
package forward

import (
	"encoding/json"
	"os"
	"reflect"

	"github.com/azrtydxb/Kuvryn-Guard/internal/apps"
	"github.com/azrtydxb/Kuvryn-Guard/internal/filetype"
	"github.com/azrtydxb/Kuvryn-Guard/internal/websites"
)

const (
	// Zone is the conntrack zone of the direction from the device. It tells
	// connections of the proxy from those that the device makes itself.
	Zone = 3
	// Mark and MarkMask tell that a packet is an answer for the proxy. No way
	// out of a policy route has this number.
	Mark     = 0x7f000000
	MarkMask = 0xff000000
	// Back is the interface through which answers go to the proxy.
	Back = "proxy-back"
)

// Settings come from kvguardd in a file.
type Settings struct {
	Zones []ZoneSettings `json:"zones"`
	// DataPorts are where clients of the FTP proxy fetch files, from and to.
	DataPorts [2]int `json:"dataPorts"`
	WebPort   int    `json:"webPort,omitempty"` // as devices know it
	Announce  bool   `json:"announce,omitempty"`
	SignIn    bool   `json:"signIn,omitempty"`
	ReadOnly  bool   `json:"readOnly,omitempty"`
	// Sites are not fetched, and files with these endings neither.
	Sites []string `json:"sites,omitempty"`
	Files []string `json:"files,omitempty"`
	// FileTypes are extensions that a file must not have, by its name or its content.
	FileTypes filetype.List `json:"fileTypes,omitempty"`
	// WebFilter decides which websites are allowed.
	WebFilter *websites.Filter `json:"webFilter,omitempty"`
	// BlockApps are the apps and categories that are refused, and Apps the user's own.
	BlockApps []string   `json:"blockApps,omitempty"`
	Apps      []apps.App `json:"apps,omitempty"`
}

// ZoneSettings is a zone whose devices may use the proxy. A port that is
// missing is a protocol that is off.
type ZoneSettings struct {
	Name      string `json:"name"`
	Interface string `json:"interface"`
	Web       int    `json:"web,omitempty"`
	Socks     int    `json:"socks,omitempty"`
	FTP       int    `json:"ftp,omitempty"`
	// DNS says that devices in the zone may ask the firewall for names. Then the
	// proxy asks in their name, so that DNS filtering knows who wants to know.
	DNS bool `json:"dns,omitempty"`
}

// Load reads the settings.
func Load(path string) (Settings, error) {
	var s Settings
	b, err := os.ReadFile(path)
	if err == nil {
		err = json.Unmarshal(b, &s)
	}
	return s, err
}

// Configure takes other settings over. It reports false when they need a new
// start.
func (p *Proxy) Configure(s Settings) bool {
	old := p.settings.Load()
	if !reflect.DeepEqual(old.Zones, s.Zones) || old.DataPorts != s.DataPorts {
		return false
	}
	p.use(s)
	return true
}
