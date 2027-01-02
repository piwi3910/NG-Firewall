package discover

import (
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

type signOf[K ~string] struct {
	is    K
	words []string
}
type (
	sign       = signOf[api.DeviceKind]
	systemSign = signOf[api.DeviceSystem]
)

// What a device says about itself, in the order of how much it tells. A word
// that ends with * is the beginning of the text, others are anywhere in it.
var (
	modelSigns = []sign{
		{api.DeviceKindPhone, []string{"iphone", "pixel", "sm-g*", "sm-s*", "sm-a*"}},
		{api.DeviceKindTablet, []string{"ipad", "sm-t*", "sm-x*"}},
		{api.DeviceKindTv, []string{"appletv", "apple tv", "chromecast", "bravia", "smart tv", "webos", "roku", "shield android", "aftv*", "qled", "[tv]"}},
		{api.DeviceKindSpeaker, []string{"audioaccessory", "homepod", "google home", "nest mini", "nest audio", "sonos", "soundbar", "echo"}},
		{api.DeviceKindComputer, []string{"macbook", "imac", "macmini", "macpro", "mac1*", "windows"}},
		{api.DeviceKindServer, []string{"diskstation", "rackstation", "qnap", "truenas", "xserve", "readynas", "my cloud"}},
		{api.DeviceKindPrinter, []string{"laserjet", "officejet", "deskjet", "envy", "pixma", "ecotank", "workforce", "printer"}},
		{api.DeviceKindConsole, []string{"playstation", "xbox", "nintendo"}},
		{api.DeviceKindCamera, []string{"camera", "ipcam", "doorbell"}},
		{api.DeviceKindNetwork, []string{"internetgatewaydevice", "wlanaccesspoint", "access point", "router", "switch"}},
	}
	// What a device calls its maker or program when it asks for an address.
	vendorSigns = []sign{
		{api.DeviceKindConsole, []string{"xbox", "ps4*", "ps5*", "nintendo"}},
		{api.DeviceKindPrinter, []string{"jetdirect", "hewlett-packard officejet", "hewlett-packard laserjet", "epson", "canon", "brother"}},
		{api.DeviceKindNetwork, []string{"ubnt*", "ubiquiti", "cisco ap", "arubaap*", "aruba", "ruckus", "mikrotik", "meraki"}},
	}
	serviceSigns = []sign{
		{api.DeviceKindPrinter, []string{"_ipp._tcp*", "_ipps._tcp*", "_printer._tcp*", "_pdl-datastream._tcp*", "_uscan._tcp*"}},
		{api.DeviceKindTv, []string{"_androidtvremote2._tcp*", "_googlecast._tcp*", "_mediaremotetv._tcp*"}},
		{api.DeviceKindSpeaker, []string{"_sonos._tcp*", "_spotify-connect._tcp*"}},
		{api.DeviceKindServer, []string{"_nfs._tcp*", "_proxmox*", "_adisk._tcp*"}},
		{api.DeviceKindSmartHome, []string{"_hap._tcp*", "_hue._tcp*", "_shelly._tcp*", "_matter._tcp*", "_esphomelib._tcp*", "_miio._udp*", "_home-assistant._tcp*"}},
		{api.DeviceKindPhone, []string{"_apple-mobdev2._tcp*"}},
		{api.DeviceKindComputer, []string{"_workstation._tcp*", "_rfb._tcp*", "_smb._tcp*", "_ssh._tcp*"}},
	}
	nameSigns = []sign{
		{api.DeviceKindPhone, []string{"iphone", "phone", "galaxy-s*", "galaxy-a*", "pixel", "oneplus", "redmi"}},
		{api.DeviceKindTablet, []string{"ipad", "tablet", "galaxy-tab"}},
		{api.DeviceKindComputer, []string{"macbook", "imac", "mac-mini", "laptop", "desktop", "notebook", "thinkpad", "-pc", "pc-*", "win-*"}},
		{api.DeviceKindTv, []string{"appletv", "apple-tv", "chromecast", "bravia", "lgwebostv", "television", "smart-tv", "samsung-tv", "-tv", "tv-*", "roku", "firetv", "fire-tv"}},
		{api.DeviceKindSpeaker, []string{"homepod", "sonos", "google-home", "nest-mini", "speaker", "echo-*"}},
		{api.DeviceKindPrinter, []string{"printer", "laserjet", "officejet", "epson", "brw*", "brn*", "npi*"}},
		{api.DeviceKindServer, []string{"nas", "server", "diskstation", "proxmox", "esxi", "truenas", "synology"}},
		{api.DeviceKindCamera, []string{"camera", "ipcam", "cam-*", "doorbell", "reolink"}},
		{api.DeviceKindConsole, []string{"playstation", "ps4", "ps5", "xbox", "nintendo", "steamdeck"}},
		{api.DeviceKindNetwork, []string{"switch", "router", "access-point", "accesspoint", "unifi", "openwrt", "mikrotik", "usw-*", "uap-*", "u6-*", "u7-*"}},
		{api.DeviceKindSmartHome, []string{"shelly", "tasmota", "esp-*", "esp32", "esp8266", "hue", "thermostat", "homeassistant", "home-assistant", "vacuum", "roomba", "plug"}},
	}
	makerSigns = []sign{
		{api.DeviceKindSpeaker, []string{"sonos", "bose"}},
		{api.DeviceKindPrinter, []string{"brother industries", "canon", "seiko epson", "kyocera", "lexmark"}},
		{api.DeviceKindServer, []string{"synology", "qnap", "super micro", "proxmox"}},
		{api.DeviceKindCamera, []string{"hikvision", "dahua", "axis communications", "reolink", "ring", "arlo"}},
		{api.DeviceKindConsole, []string{"nintendo", "sony interactive", "valve"}},
		{api.DeviceKindNetwork, []string{"ubiquiti", "mikrotik", "routerboard", "cisco", "aruba", "ruckus", "netgear", "juniper", "tp-link", "zyxel", "avm "}},
		{api.DeviceKindSmartHome, []string{"espressif", "signify", "philips lighting", "shelly", "allterco", "tuya", "nest labs", "ecobee", "irobot", "roborock", "tado", "netatmo", "somfy"}},
		{api.DeviceKindTv, []string{"roku", "vizio"}},
	}
)

func match[K ~string](signs []signOf[K], texts ...string) (K, bool) {
	for _, s := range signs {
		for _, t := range texts {
			t = strings.ToLower(t)
			if t != "" && slices.ContainsFunc(s.words, func(w string) bool {
				if begin, ok := strings.CutSuffix(w, "*"); ok {
					return strings.HasPrefix(t, begin)
				}
				return strings.Contains(t, w)
			}) {
				return s.is, true
			}
		}
	}
	return "", false
}

// kind guesses what sort of device it is. It is empty when nothing tells.
func (r *record) kind() api.DeviceKind {
	if k, ok := match(modelSigns, r.Model, r.About); ok {
		return k
	}
	if k, ok := match(nameSigns, r.Hostname, r.Name); ok {
		return k
	}
	if k, ok := match(vendorSigns, r.Habit.Vendor); ok {
		return k
	}
	if k, ok := match(serviceSigns, r.Services...); ok {
		return k
	}
	if k, ok := match(makerSigns, r.Maker); ok {
		return k
	}
	// The least certain: what most devices with such a system are.
	switch r.system() {
	case api.DeviceSystemAndroid, api.DeviceSystemIos:
		return api.DeviceKindPhone
	case api.DeviceSystemMacos, api.DeviceSystemWindows, api.DeviceSystemChromeos:
		return api.DeviceKindComputer
	}
	return ""
}

var (
	// Apple's televisions and speakers ask for an address as its phones do.
	noSystem         = []string{"appletv", "apple tv", "apple-tv", "audioaccessory", "homepod", "xbox"}
	systemModelSigns = []systemSign{
		{api.DeviceSystemIos, []string{"iphone", "ipad", "ipod"}},
		{api.DeviceSystemMacos, []string{"macbook", "imac", "macmini", "macpro", "mac1*"}},
		{api.DeviceSystemAndroid, []string{"pixel", "sm-g*", "sm-s*", "sm-a*", "sm-t*", "sm-x*", "android", "chromecast", "bravia"}},
		{api.DeviceSystemWindows, []string{"windows"}},
	}
	systemNameSigns = []systemSign{
		{api.DeviceSystemIos, []string{"iphone", "ipad"}},
		{api.DeviceSystemMacos, []string{"macbook", "imac", "mac-mini", "macmini"}},
		{api.DeviceSystemChromeos, []string{"chromebook"}},
		{api.DeviceSystemAndroid, []string{"android", "galaxy-*", "pixel-*", "oneplus", "redmi"}},
		{api.DeviceSystemWindows, []string{"desktop-*", "win-*"}},
		{api.DeviceSystemLinux, []string{"raspberrypi", "ubuntu", "debian", "fedora", "proxmox", "steamdeck"}},
	}
	systemServiceSigns = []systemSign{
		{api.DeviceSystemAndroid, []string{"_androidtvremote2._tcp*"}},
		{api.DeviceSystemIos, []string{"_apple-mobdev2._tcp*"}},
		{api.DeviceSystemLinux, []string{"_workstation._tcp*"}},
	}
)

// system guesses the operating system. It is empty when nothing tells.
func (r *record) system() api.DeviceSystem {
	if _, other := match([]systemSign{{"", noSystem}}, r.Model, r.About, r.Hostname, r.Name, r.Habit.Vendor); other {
		return ""
	}
	if s, ok := match(systemModelSigns, r.Model, r.About); ok {
		return s
	}
	// How a device asks for its address is harder to change than its name.
	if s := r.Habit.system(); s != "" {
		return s
	}
	if s, ok := match(systemNameSigns, r.Hostname, r.Name); ok {
		return s
	}
	s, _ := match(systemServiceSigns, r.Services...)
	return s
}
