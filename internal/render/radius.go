package render

import (
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"unicode/utf16"

	"golang.org/x/crypto/md4" //nolint:staticcheck // what MS-CHAP asks for

	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

// Files of the RADIUS server, which is FreeRADIUS with settings of our own.
const (
	RadiusUnit     = "kvguard-radius.service"
	RadiusConf     = GeneratedDir + "/radius.conf"
	RadiusAccounts = GeneratedDir + "/radius-accounts"
	RadiusDevices  = GeneratedDir + "/radius-devices"
	RadiusCert     = GeneratedDir + "/radius-certificate.pem"
	RadiusKey      = GeneratedDir + "/radius-key.pem"
	// RadiusEvents is where the server writes what it answered.
	RadiusEvents = "/run/kvguard-radius/events"
	// RadiusPort is for sign-ins, and the next one for reports.
	RadiusPort = 1812
)

func init() {
	features = append(features, radius)
	inputRules = append(inputRules, radiusInput)
}

func radius(r *Rendered, c model.Config, _ objects.Contents) {
	if !model.RadiusOn(c) {
		return
	}
	var clients strings.Builder
	for _, x := range model.RadiusClients(c) {
		n, ok := model.RadiusNetwork(x.Address)
		if !ok || model.Str(x.Secret) == "" {
			continue
		}
		// auto asks for a signature on every packet from the first one that has it.
		// Sign-ins with a password always need one. Old switches send none
		// when they ask for a hardware address.
		fmt.Fprintf(&clients, "client %s {\n\tipaddr = %s\n\tsecret = '%s'\n\tshortname = %s\n\trequire_message_authenticator = auto\n\tlimit_proxy_state = auto\n}\n", x.Name, n, *x.Secret, x.Name)
	}
	if model.WifiAccounts(c) {
		fmt.Fprintf(&clients, "client this-firewall {\n\tipaddr = 127.0.0.1\n\tsecret = '%s'\n\tshortname = this-firewall\n\trequire_message_authenticator = yes\n}\n", ownWifiSecret)
	}
	var accounts, devices strings.Builder
	for _, a := range model.NetworkAccounts(c) {
		if model.Str(a.Password) != "" && model.MayConnect(c, a.Disabled, a.Expires, a.User) {
			fmt.Fprintf(&accounts, "\"%s\" NT-Password := 0x%s\n%s\n", a.Name, ntHash(*a.Password), radiusReply(a.Vlan))
		}
	}
	for _, d := range c.Devices {
		if !model.Bool(d.Admit) || !model.MayConnect(c, nil, nil, d.User) {
			continue
		}
		for _, m := range model.List(d.Macs) {
			if mac, err := net.ParseMAC(m); err == nil {
				fmt.Fprintf(&devices, "\"%s\" Auth-Type := Accept\n%s\n", hex.EncodeToString(mac), radiusReply(d.Vlan))
			}
		}
	}
	r.Files[RadiusConf] = File{Content: header + fmt.Sprintf(strings.ReplaceAll(radiusConf, `\t`, "\t"), clients.String(), RadiusPort, RadiusPort+1), Mode: 0o600}
	r.Files[RadiusAccounts] = File{Content: header + accounts.String(), Mode: 0o600}
	r.Files[RadiusDevices] = File{Content: header + devices.String(), Mode: 0o600}
	r.Units = append(r.Units, Unit{Name: RadiusUnit, Files: []string{RadiusConf, RadiusAccounts, RadiusDevices, RadiusCert, RadiusKey}})
}

// radiusReply tells the access point the VLAN, and to ask again every hour, so
// that an account that ended does not stay connected for long.
func radiusReply(vlan *int) string {
	s := "\tSession-Timeout = 3600,\n\tTermination-Action = RADIUS-Request"
	if vlan != nil {
		s += fmt.Sprintf(",\n\tTunnel-Type = VLAN,\n\tTunnel-Medium-Type = IEEE-802,\n\tTunnel-Private-Group-Id = \"%d\"", *vlan)
	}
	return s
}

// ntHash is the form of a password that MS-CHAP needs. It also keeps odd
// characters out of the file.
func ntHash(password string) string {
	h := md4.New()
	for _, u := range utf16.Encode([]rune(password)) {
		_, _ = h.Write([]byte{byte(u), byte(u >> 8)})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func radiusInput(c model.Config) []string {
	if !model.RadiusOn(c) {
		return nil
	}
	var ports []string
	for _, z := range c.Zones {
		for _, n := range model.List(model.RadiusSettings(c).From) {
			if n == z.Name {
				ports = append(ports, z.Interfaces...)
			}
		}
	}
	if len(ports) == 0 {
		return nil
	}
	var out []string
	for _, x := range model.RadiusClients(c) {
		if n, ok := model.RadiusNetwork(x.Address); ok {
			out = append(out, fmt.Sprintf("iifname %s %s saddr %s udp dport { %d, %d } accept", quoted(ports), family(n), n, RadiusPort, RadiusPort+1))
		}
	}
	return out
}

func family(n netip.Prefix) string {
	if n.Addr().Is4() {
		return "ip"
	}
	return "ip6"
}

// The paths come from the unit, which passes the files as credentials. People
// use PEAP or TTLS. The outer name can be "anonymous", so the inner one counts.
// What a device says is escaped, so that it cannot add lines of its own.
// The server does not read \t in messages, so real tabs take their place.
const radiusConf = `prefix = /usr
name = kvguard-radius
libdir = /usr/lib/freeradius
run_dir = $ENV{RUNTIME_DIRECTORY}
max_request_time = 30
cleanup_delay = 5
max_requests = 16384
hostname_lookups = no
proxy_requests = no
log {
	destination = stdout
	auth = no
}
security {
	allow_core_dumps = no
	max_attributes = 200
	reject_delay = 1
	status_server = no
}
thread pool {
	start_servers = 1
	max_servers = 8
	min_spare_servers = 1
	max_spare_servers = 2
	max_requests_per_server = 0
	auto_limit_acct = no
}
%[1]s
modules {
	expr {
		safe_characters = "@abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_:"
	}
	always reject {
		rcode = reject
	}
	files accounts {
		filename = $ENV{CREDENTIALS_DIRECTORY}/accounts
	}
	files devices {
		filename = $ENV{CREDENTIALS_DIRECTORY}/devices
		key = "%%{control:Tmp-String-0}"
	}
	pap {
	}
	mschap {
		use_mppe = yes
		require_encryption = yes
		require_strong = yes
	}
	eap {
		default_eap_type = peap
		timer_expire = 60
		max_sessions = 4096
		tls-config tls-common {
			private_key_file = $ENV{CREDENTIALS_DIRECTORY}/key
			certificate_file = $ENV{CREDENTIALS_DIRECTORY}/certificate
			cipher_list = "HIGH:!aNULL:!MD5:!RC4:!3DES"
			tls_min_version = "1.2"
			tls_max_version = "1.2"
			ecdh_curve = ""
			cache {
				enable = no
			}
		}
		peap {
			tls = tls-common
			default_eap_type = mschapv2
			copy_request_to_tunnel = yes
			virtual_server = inner
		}
		ttls {
			tls = tls-common
			default_eap_type = mschapv2
			copy_request_to_tunnel = yes
			virtual_server = inner
		}
		mschapv2 {
		}
	}
	linelog answers {
		filename = $ENV{RUNTIME_DIRECTORY}/events
		permissions = 0600
		format = ""
		reference = "messages.%%{reply:Packet-Type}"
		messages {
			Access-Accept = "accept\t%%{Client-Shortname}\t%%{escape:%%{Calling-Station-Id}}\t%%{escape:%%{%%{session-state:User-Name}:-%%{User-Name}}}\t%%{control:Tmp-String-0}\t%%{reply:Tunnel-Private-Group-Id}\t"
			Access-Reject = "reject\t%%{Client-Shortname}\t%%{escape:%%{Calling-Station-Id}}\t%%{escape:%%{%%{session-state:User-Name}:-%%{User-Name}}}\t%%{control:Tmp-String-0}\t\t%%{escape:%%{Module-Failure-Message}}"
		}
	}
	linelog reports {
		filename = $ENV{RUNTIME_DIRECTORY}/events
		permissions = 0600
		format = "report\t%%{Client-Shortname}\t%%{escape:%%{Calling-Station-Id}}\t\t\t\t%%{Acct-Status-Type}"
	}
}
server default {
	listen {
		type = auth
		ipaddr = *
		port = %[2]d
	}
	listen {
		type = auth
		ipv6addr = ::
		port = %[2]d
	}
	listen {
		type = acct
		ipaddr = *
		port = %[3]d
	}
	listen {
		type = acct
		ipv6addr = ::
		port = %[3]d
	}
	authorize {
		if (&EAP-Message) {
			eap {
				ok = return
			}
		}
		elsif (&User-Name =~ /^([0-9a-f]{2})[:-]?([0-9a-f]{2})[:.-]?([0-9a-f]{2})[:-]?([0-9a-f]{2})[:.-]?([0-9a-f]{2})[:-]?([0-9a-f]{2})$/i) {
			update control {
				&Tmp-String-0 := "%%{tolower:%%{1}%%{2}%%{3}%%{4}%%{5}%%{6}}"
			}
			devices
			if (!ok) {
				reject
			}
		}
		else {
			reject
		}
	}
	authenticate {
		eap
	}
	accounting {
		reports
	}
	post-auth {
		if (&session-state:User-Name) {
			update reply {
				&reply: += &session-state:
			}
		}
		answers
		Post-Auth-Type REJECT {
			update reply {
				&Tunnel-Type !* ANY
				&Tunnel-Medium-Type !* ANY
				&Tunnel-Private-Group-Id !* ANY
				&Session-Timeout !* ANY
				&Termination-Action !* ANY
			}
			answers
		}
	}
}
server inner {
	authorize {
		update outer.session-state {
			&User-Name := &User-Name
		}
		eap {
			ok = return
		}
		accounts
		if (!ok) {
			reject
		}
		mschap
		pap
	}
	authenticate {
		eap
		Auth-Type MS-CHAP {
			mschap
		}
		Auth-Type PAP {
			pap
		}
	}
	post-auth {
		update outer.session-state {
			&Tunnel-Type := &reply:Tunnel-Type
			&Tunnel-Medium-Type := &reply:Tunnel-Medium-Type
			&Tunnel-Private-Group-Id := &reply:Tunnel-Private-Group-Id
			&Session-Timeout := &reply:Session-Timeout
			&Termination-Action := &reply:Termination-Action
		}
	}
}
`
