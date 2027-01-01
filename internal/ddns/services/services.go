// Package services lists the services that can keep a name pointed at the
// firewall, and what each one needs. The code for services with an interface of
// their own is in internal/ddns.
package services

import (
	"cmp"
	"slices"
	"strings"
)

// Ask is something that a service needs from the user.
type Ask struct {
	Label    string
	Help     string
	Optional bool
}

// Service is a dynamic DNS service, or a DNS host whose records can be changed.
type Service struct {
	Code    string
	Name    string
	URL     string // where a person signs up or finds the settings
	Popular bool
	// Host marks a company that manages whole domains. The others give out names, or take
	// updates for single names only.
	Host bool

	Username *Ask
	Password *Ask
	Record   *Ask
	Server   *Ask
	Address  *Ask // in the setting url

	// NoIPv6 marks a service that only knows IPv4 addresses.
	NoIPv6 bool

	// Account is the kind of DNS account whose sign-in works here too. Its settings
	// with these names stand for the user name, the password and the address. An empty
	// AccountPassword means its token.
	Account         string
	AccountUsername string
	AccountPassword string
	AccountAddress  string
	// AccountOnly marks a service that needs more than fits here.
	AccountOnly bool

	// Update is the address to call. Empty means that internal/ddns has code for this service.
	//
	//	{hostname}   the whole name            {username} {password} {record} {server}
	//	{short}      the name without Suffix   {zone} {sub}  the domain, and the part before it or @
	//	{leaf}       like sub, but missing for the domain itself       {root}  true for the domain itself
	//	{ip} {ip6}   the addresses             {ips}  both, with a comma
	//	{addr}       one address per call, with {type} A or AAAA
	//
	// A parameter with a value that is missing is left out, and {ip|no} sends "no" instead.
	Update string
	Suffix string
	// Basic is the user name and password in the request, such as {username}:{password}.
	Basic string
	// Header is one more line of the request, such as "Authorization: Token {password}".
	Header string
	// Words means that the answer has the words of the DynDNS protocol, such as good and nochg.
	Words bool
	// Good are words of which one is in the answer after a success. Without any, the code decides.
	Good []string
}

const both = "{username}:{password}"

func user(label, help string) *Ask { return &Ask{Label: label, Help: help} }

var (
	name   = user("User name", "")
	email  = user("Email address", "")
	pass   = user("Password", "")
	token  = user("API token", "")
	apiKey = user("API key", "")
)

// dyndns is a service with the DynDNS protocol at the usual place.
func dyndns(s Service, server string) Service {
	s.Update = "https://" + server + "/nic/update?hostname={hostname}&myip={addr}"
	return words(s)
}

func words(s Service) Service {
	if s.Basic == "" {
		s.Basic = both
	}
	if s.Username == nil && s.Basic == both {
		s.Username = name
	}
	if s.Password == nil {
		s.Password = pass
	}
	s.Words = true
	return s
}

// Cloudflare, DynDNS and URL are the services that the first versions knew.
const (
	Cloudflare = "cloudflare"
	DynDNS     = "dyndns2"
	URL        = "url"
)

// All has the services in the order of their names, and those for everything else last.
var All = sorted([]Service{
	// Services that give out names, or that take updates for single names.
	dyndns(Service{Code: "3322", Name: "3322.org (PubYun)", URL: "https://www.pubyun.com/", NoIPv6: true}, "members.3322.org"),
	words(Service{Code: "all-inkl", Name: "ALL-INKL.COM", URL: "https://all-inkl.com/", Username: user("DynDNS user", "From the KAS of your account"), Update: "https://dyndns.kasserver.com/?host={hostname}&myip={ip}&myip6={ip6}"}),
	dyndns(Service{Code: "alviy", Name: "Alviy", URL: "https://alviy.com/", NoIPv6: true}, "dynupdate.alviy.com"),
	dyndns(Service{Code: "apertodns", Name: "ApertoDNS", URL: "https://apertodns.com/"}, "api.apertodns.com"),
	{Code: "changeip", Name: "ChangeIP", URL: "https://www.changeip.com/", NoIPv6: true, Username: name, Password: pass, Basic: both, Update: "https://nic.changeip.com/nic/update?cmd=update&hostname={hostname}&ip={ip}", Good: []string{"successful"}},
	{Code: "cloudns", Name: "ClouDNS", URL: "https://www.cloudns.net/dynamic-dns/", Popular: true, Password: user("Key of the dynamic URL", "The part after q= in the dynamic URL of this record"), Update: "https://ipv4.cloudns.net/api/dynamicURL/?q={password}&proxy=1", Header: "X-Forwarded-For: {addr}", Good: []string{"ok"}},
	words(Service{Code: "core-networks", Name: "Core Networks", URL: "https://www.core-networks.de/", Update: "https://dyndns.core-networks.de/?hostname={hostname}&myip={addr}&keepipv4=1&keepipv6=1"}),
	{Code: "ddnss", Name: "DDNSS.de", URL: "https://ddnss.de/", Password: user("Update key", ""), Update: "https://ddnss.de/upd.php?key={password}&host={hostname}&ip={ip}&ip6={ip6}", Good: []string{"updated"}},
	{Code: "desec", Name: "deSEC (dedyn.io)", URL: "https://desec.io/", Popular: true, Password: token, Account: "desec", Words: true, Update: "https://update.dedyn.io/?hostname={hostname}&myipv4={ip|preserve}&myipv6={ip6|preserve}", Header: "Authorization: Token {password}"},
	words(Service{Code: "dnshome", Name: "dnsHome.de", URL: "https://www.dnshome.de/", Basic: "{hostname}:{password}", Update: "https://www.dnshome.de/dyndns.php?hostname={hostname}&ip={ip}&ip6={ip6}"}),
	dyndns(Service{Code: "dns-o-matic", Name: "DNS-O-Matic", URL: "https://www.dnsomatic.com/", NoIPv6: true}, "updates.dnsomatic.com"),
	words(Service{Code: "do-de", Name: "do.de (Domain-Offensive)", URL: "https://www.do.de/", Update: "https://ddns.do.de/?hostname={hostname}&myip={addr}"}),
	{Code: "domeneshop", Name: "Domeneshop (Domainnameshop)", URL: "https://domene.shop/", Host: true, Username: user("API token", ""), Password: user("API secret", ""), Account: "domeneshop", AccountUsername: "domeneshop-api-token", AccountPassword: "domeneshop-api-secret", Basic: both, Update: "https://api.domeneshop.no/v0/dyndns/update?hostname={hostname}&myip={ips}"},
	{Code: "dondominio", Name: "DonDominio", URL: "https://www.dondominio.com/", Username: name, Password: apiKey, Update: "https://dondns.dondominio.com/plain/?user={username}&password={password}&host={hostname}&ip={addr}", Good: []string{"ok"}},
	{Code: "duckdns", Name: "Duck DNS", URL: "https://www.duckdns.org/", Popular: true, Suffix: "duckdns.org", Password: user("Token", "It stands at the top of the page after you sign in"), Account: "duckdns", Update: "https://www.duckdns.org/update?domains={short}&token={password}&ip={ip}&ipv6={ip6}", Good: []string{"ok"}},
	{Code: "dynadot", Name: "Dynadot", URL: "https://www.dynadot.com/", Host: true, Password: user("DDNS password", "From the DNS settings of the domain"), Update: "https://www.dynadot.com/set_ddns?containRoot={root}&domain={zone}&subDomain={leaf}&type={type}&ip={addr}&pwd={password}&ttl=300", Good: []string{"ok"}},
	words(Service{Code: "dyn", Name: "Dyn (DynDNS.org)", URL: "https://account.dyn.com/", Popular: true, Password: user("Password or updater key", ""), Update: "https://members.dyndns.org/v3/update?hostname={hostname}&myip={ips}"}),
	words(Service{Code: "dyndns-it", Name: "dynDNS.it", URL: "https://dyndns.it/", NoIPv6: true, Update: "https://update.dyndns.it/nic/update?system=dyndns&hostname={hostname}&myip={ip}"}),
	words(Service{Code: "dynu", Name: "Dynu", URL: "https://www.dynu.com/", Popular: true, Update: "https://api.dynu.com/nic/update?hostname={hostname}&myip={ip|no}&myipv6={ip6|no}"}),
	{Code: "dynv6", Name: "dynv6", URL: "https://dynv6.com/", Popular: true, Password: user("HTTP token", ""), Update: "https://dynv6.com/api/update?zone={hostname}&token={password}&ipv4={ip}&ipv6={ip6}", Good: []string{"updated", "unchanged"}},
	{Code: "easydns", Name: "easyDNS", URL: "https://easydns.com/", Username: name, Password: user("Dynamic DNS token", ""), Basic: both, Update: "https://api.cp.easydns.com/dyn/generic.php?hostname={hostname}&myip={addr}", Good: []string{"no_error", "noerror", "ok"}},
	{Code: "enom", Name: "eNom", URL: "https://www.enom.com/", NoIPv6: true, Password: user("Domain password", ""), Update: "https://dynamic.name-services.com/interface.asp?Command=SetDNSHost&HostName={sub}&Zone={zone}&DomainPassword={password}&Address={ip}", Good: []string{"errcount=0"}},
	words(Service{Code: "eurodns", Name: "EuroDNS", URL: "https://www.eurodns.com/", Update: "https://update.eurodyndns.org/update/?hostname={hostname}&myip={addr}"}),
	{Code: "freedns", Name: "FreeDNS (afraid.org)", URL: "https://freedns.afraid.org/", Popular: true, Username: name, Password: pass, Basic: both, Words: true, Good: []string{"updated", "has not changed"}, Update: "https://freedns.afraid.org/nic/update?hostname={hostname}&myip={addr}"},
	{Code: "freedns-token", Name: "FreeDNS (afraid.org), token of one name", URL: "https://freedns.afraid.org/dynamic/v2/", Password: user("Token", "The part after /u/ in the address that FreeDNS shows for this name"), Update: "https://sync.afraid.org/u/{password}/?address={addr}", Good: []string{"updated", "no ip change"}},
	{Code: "freemyip", Name: "freemyip.com", URL: "https://freemyip.com/", Password: token, NoIPv6: true, Update: "https://freemyip.com/update?token={password}&domain={hostname}&myip={ip}", Good: []string{"ok"}},
	words(Service{Code: "gigahost", Name: "Gigahost", URL: "https://gigahost.no/", Username: email, Update: "https://api.gigahost.no/api/v0/dns/dyndns?hostname={hostname}&myip={ip}&myipv6={ip6}"}),
	{Code: "goip", Name: "GoIP.de", URL: "https://www.goip.de/", Username: name, Password: pass, Update: "https://www.goip.de/setip?username={username}&password={password}&subdomain={hostname}&shortResponse=true&ip={ip}&ip6={ip6}", Good: []string{"{hostname}"}},
	dyndns(Service{Code: "hosting-de", Name: "hosting.de", URL: "https://www.hosting.de/"}, "ddns.hosting.de"),
	words(Service{Code: "hurricane", Name: "Hurricane Electric (dns.he.net)", URL: "https://dns.he.net/", Popular: true, Basic: "{hostname}:{password}", Password: user("Key of this name", "Made with the arrows next to the record, not the password of your account"), Update: "https://dyn.dns.he.net/nic/update?hostname={hostname}&myip={addr}"}),
	words(Service{Code: "hurricane-tunnel", Name: "Hurricane Electric tunnel (tunnelbroker.net)", URL: "https://tunnelbroker.net/", NoIPv6: true, Password: user("Update key", "From the Advanced tab of the tunnel"), Record: user("Tunnel ID", "The name above is only a label, because the tunnel gets the new address"), Update: "https://ipv4.tunnelbroker.net/nic/update?hostname={record}&myip={ip}"}),
	dyndns(Service{Code: "infomaniak", Name: "Infomaniak", URL: "https://www.infomaniak.com/"}, "infomaniak.com"),
	words(Service{Code: "inwx", Name: "INWX", URL: "https://www.inwx.com/", Username: user("DynDNS user", "From the DynDNS account of this name, not your own sign-in"), Update: "https://dyndns.inwx.com/nic/update?hostname={hostname}&myip={ip}&myipv6={ip6}"}),
	words(Service{Code: "ipv64", Name: "IPv64.net", URL: "https://ipv64.net/", Popular: true, Basic: "none:{password}", Password: user("Update token", "Of your account or of this domain"), Update: "https://ipv64.net/nic/update?domain={hostname}&ip={ip}&ip6={ip6}"}),
	words(Service{Code: "joker", Name: "Joker.com", URL: "https://joker.com/", Username: user("DynDNS user", "From the DNS page of the domain"), Update: "https://svc.joker.com/nic/update?username={username}&password={password}&hostname={hostname}&myip={addr}"}),
	{Code: "key-systems", Name: "Key-Systems (domaindiscount24, Moniker)", URL: "https://www.domaindiscount24.com/", NoIPv6: true, Password: user("DynDNS password", ""), Update: "https://dynamicdns.key-systems.net/update.php?hostname={hostname}&password={password}&ip={ip}", Good: []string{"success"}},
	words(Service{Code: "loopia", Name: "Loopia", URL: "https://www.loopia.com/", Update: "https://dyndns.loopia.se/?hostname={hostname}&myip={addr}"}),
	{Code: "1984", Name: "1984 Hosting", URL: "https://1984.hosting/", NoIPv6: true, Password: apiKey, Update: "https://api.1984.is/1.0/freedns/?apikey={password}&domain={hostname}&ip={ip}", Good: []string{`"ok":true`, `"ok": true`, "unaltered"}},
	{Code: "myaddr", Name: "myaddr.tools", URL: "https://myaddr.tools/", Password: user("Private key", ""), Update: "https://myaddr.tools/update?key={password}&ip={addr}"},
	{Code: "mydns-jp", Name: "MyDNS.JP", URL: "https://www.mydns.jp/", Username: user("Master ID", ""), Password: pass, Update: "https://www.mydns.jp/directip.html?MID={username}&PWD={password}&IPV4ADDR={ip}&IPV6ADDR={ip6}"},
	words(Service{Code: "myonlineportal", Name: "MyOnlinePortal", URL: "https://myonlineportal.net/", Update: "https://myonlineportal.net/updateddns?hostname={hostname}&ip={ip}&ip6={ip6}"}),
	{Code: "namecheap", Name: "Namecheap", URL: "https://www.namecheap.com/", Popular: true, Host: true, NoIPv6: true, Password: user("Dynamic DNS password", "From Advanced DNS of the domain, not the password of your account"), Update: "https://dynamicdns.park-your-domain.com/update?host={sub}&domain={zone}&password={password}&ip={ip}", Good: []string{"<errcount>0</errcount>"}},
	{Code: "netcup-token", Name: "netcup, DynDNS token", URL: "https://www.netcup.com/", Password: user("DynDNS token", ""), Update: "https://customercontrolpanel.de/wsDynDns.php?action=update&token={password}&fqdn={hostname}&ipv4Address={ip}&ipv6Address={ip6}"},
	{Code: "njalla", Name: "Njalla", URL: "https://njal.la/", Password: user("Key of this record", "From the dynamic record of the domain"), Update: "https://njal.la/update/?h={hostname}&k={password}&a={ip}&aaaa={ip6}"},
	words(Service{Code: "no-ip", Name: "No-IP", URL: "https://www.noip.com/", Popular: true, Username: user("User name of the DDNS key", "Or the email address of your account"), Password: user("Password of the DDNS key", ""), Update: "https://dynupdate.no-ip.com/nic/update?hostname={hostname}&myip={ips}"}),
	dyndns(Service{Code: "nomadns", Name: "NomaDNS", URL: "https://nomadns.net/"}, "api.nomadns.net"),
	words(Service{Code: "now-dns", Name: "Now-DNS", URL: "https://now-dns.com/", Username: email, Update: "https://now-dns.com/update?hostname={hostname}&myip={addr}"}),
	words(Service{Code: "nsupdate-info", Name: "nsupdate.info", URL: "https://www.nsupdate.info/", Basic: "{hostname}:{password}", Password: user("Update secret of this name", ""), Update: "https://nsupdate.info/nic/update?hostname={hostname}&myip={addr}"}),
	words(Service{Code: "opendns", Name: "OpenDNS", URL: "https://www.opendns.com/", NoIPv6: true, Record: user("Network label", "The name above is only a label, because OpenDNS gives your network the new address"), Update: "https://updates.opendns.com/nic/update?hostname={record}&myip={ip}"}),
	words(Service{Code: "oray", Name: "Oray (PeanutHull)", URL: "https://www.oray.com/", NoIPv6: true, Update: "https://ddns.oray.com/ph/update?hostname={hostname}&myip={ip}"}),
	words(Service{Code: "ovh", Name: "OVHcloud (DynHost)", URL: "https://www.ovhcloud.com/", Popular: true, Username: user("DynHost user", "With the domain in front, such as example.com-home"), Password: user("DynHost password", ""), Update: "https://dns.eu.ovhapis.com/nic/update?system=dyndns&hostname={hostname}&myip={addr}"}),
	{Code: "regfish", Name: "regfish", URL: "https://www.regfish.de/", Password: user("DynDNS token", ""), Update: "https://dyndns.regfish.de/?fqdn={hostname}&forcehost=1&token={password}&ipv4={ip}&ipv6={ip6}", Good: []string{"success"}},
	words(Service{Code: "schokokeks", Name: "schokokeks.org", URL: "https://schokokeks.org/", NoIPv6: true, Update: "https://dyndns.schokokeks.org/nic/update?myip={ip}"}),
	dyndns(Service{Code: "selfhost", Name: "selfHOST.de", URL: "https://www.selfhost.de/", NoIPv6: true}, "carol.selfhost.de"),
	dyndns(Service{Code: "simply", Name: "Simply.com", URL: "https://www.simply.com/", Username: user("Account", "Such as S123456"), Password: apiKey}, "ddns.simply.com"),
	{Code: "sitelutions", Name: "Sitelutions", URL: "https://www.sitelutions.com/", NoIPv6: true, Username: name, Password: pass, Record: user("Record ID", ""), Update: "https://dnsup.sitelutions.com/dnsup?user={username}&pass={password}&id={record}&ip={ip}", Good: []string{"success"}},
	words(Service{Code: "spdyn", Name: "spDYN (Securepoint)", URL: "https://spdyn.de/", Basic: "{hostname}:{password}", Password: user("Update token", ""), Update: "https://update.spdyn.de/nic/update?hostname={hostname}&myip={addr}"}),
	dyndns(Service{Code: "strato", Name: "STRATO", URL: "https://www.strato.de/", Popular: true, Username: user("Domain", "Such as example.com")}, "dyndns.strato.com"),
	words(Service{Code: "udmedia", Name: "UD Media", URL: "https://www.udmedia.de/", Update: "https://www.udmedia.de/nic/update?hostname={hostname}&myip={addr}"}),
	dyndns(Service{Code: "variomedia", Name: "Variomedia", URL: "https://www.variomedia.de/"}, "dyndns.variomedia.de"),
	{Code: "ydns", Name: "YDNS", URL: "https://ydns.io/", Username: user("API user name", ""), Password: user("API password", ""), Basic: both, Update: "https://ydns.io/api/v1/update/?host={hostname}&ip={addr}", Good: []string{"ok", "good", "nochg"}},
	{Code: "zoneedit", Name: "Zoneedit", URL: "https://www.zoneedit.com/", Username: name, Password: user("DYN token", "From the settings of the domain"), Basic: both, Update: "https://api.cp.zoneedit.com/dyn/generic.php?hostname={hostname}&myip={addr}", Good: []string{`success_code="200"`, `success code="200"`, `success code="201"`}},

	// Companies that manage domains. The code for them is in internal/ddns.
	{Code: "alibaba", Name: "Alibaba Cloud (Aliyun)", URL: "https://www.alibabacloud.com/", Host: true, Username: user("Access key ID", ""), Password: user("Access key secret", ""), Account: "alidns", AccountUsername: "alicloud-access-key", AccountPassword: "alicloud-secret-key"},
	{Code: "azure", Name: "Azure DNS", URL: "https://azure.microsoft.com/products/dns", Host: true, Popular: true, Account: "azuredns", AccountOnly: true},
	{Code: "bunny", Name: "bunny.net", URL: "https://bunny.net/", Host: true, Password: apiKey, Account: "bunny"},
	{Code: Cloudflare, Name: "Cloudflare", URL: "https://www.cloudflare.com/", Host: true, Popular: true, Password: user("API token", "It must be able to edit the DNS records of this domain"), Account: "cloudflare"},
	{Code: "digitalocean", Name: "DigitalOcean", URL: "https://www.digitalocean.com/", Host: true, Popular: true, Password: token, Account: "digitalocean"},
	{Code: "dnsexit", Name: "DNSExit", URL: "https://dnsexit.com/", Password: apiKey, Update: "https://api.dnsexit.com/dns/ud/?apikey={password}&host={hostname}&ip={addr}", Good: []string{`"code":0,`, `"code" : 0,`, `"code": 0,`, `"code":1,`, `"code" : 1,`, `"code": 1,`}},
	{Code: "dnsimple", Name: "DNSimple", URL: "https://dnsimple.com/", Host: true, Password: token, Account: "dnsimple"},
	{Code: "dnsmadeeasy", Name: "DNS Made Easy", URL: "https://dnsmadeeasy.com/", Host: true, Username: apiKey, Password: user("API secret", ""), Account: "dnsmadeeasy", AccountUsername: "dnsmadeeasy-api-key", AccountPassword: "dnsmadeeasy-api-secret"},
	{Code: "dnspod", Name: "DNSPod (Tencent Cloud)", URL: "https://www.dnspod.cn/", Host: true, Password: user("API token", "Number and token with a comma between them, such as 12345,abcdef")},
	{Code: "dreamhost", Name: "DreamHost", URL: "https://www.dreamhost.com/", Host: true, Password: apiKey, Account: "dreamhost"},
	{Code: "gandi", Name: "Gandi", URL: "https://www.gandi.net/", Host: true, Popular: true, Password: user("Personal access token", ""), Account: "gandi"},
	{Code: "godaddy", Name: "GoDaddy", URL: "https://www.godaddy.com/", Host: true, Popular: true, Username: apiKey, Password: user("API secret", "GoDaddy only gives access to accounts with several domains")},
	{Code: "google-cloud", Name: "Google Cloud DNS", URL: "https://cloud.google.com/dns", Host: true, Popular: true, Account: "gcloud", AccountOnly: true},
	{Code: "hetzner", Name: "Hetzner", URL: "https://www.hetzner.com/", Host: true, Popular: true, Password: user("API token", "From a project in the Hetzner Console. Tokens of the old DNS Console no longer work"), Account: "hetzner"},
	{Code: "hostinger", Name: "Hostinger", URL: "https://www.hostinger.com/", Host: true, Password: token, Account: "hostinger"},
	{Code: "ionos", Name: "IONOS", URL: "https://www.ionos.com/", Host: true, Popular: true, Password: user("API key", "Prefix and secret with a dot between them"), Account: "ionos"},
	{Code: "linode", Name: "Linode (Akamai Cloud)", URL: "https://www.linode.com/", Host: true, Password: token, Account: "linode"},
	{Code: "luadns", Name: "LuaDNS", URL: "https://www.luadns.com/", Host: true, Username: email, Password: token, Account: "luadns", AccountUsername: "luadns-api-username", AccountPassword: "luadns-api-token"},
	{Code: "mythic-beasts", Name: "Mythic Beasts", URL: "https://www.mythic-beasts.com/", Host: true, Username: user("API key ID", ""), Password: user("API secret", ""), Account: "mythicbeasts", AccountUsername: "mythicbeasts-client-id", AccountPassword: "mythicbeasts-client-secret"},
	{Code: "name-com", Name: "Name.com", URL: "https://www.name.com/", Host: true, Username: name, Password: token, Account: "namedotcom", AccountUsername: "namecom-username", AccountPassword: "namecom-api-token"},
	{Code: "namesilo", Name: "NameSilo", URL: "https://www.namesilo.com/", Host: true, Password: apiKey, Account: "namesilo"},
	{Code: "nearlyfreespeech", Name: "NearlyFreeSpeech.NET", URL: "https://www.nearlyfreespeech.net/", Host: true, Username: name, Password: apiKey, Account: "nearlyfreespeech", AccountUsername: "nearlyfreespeech-login", AccountPassword: "nearlyfreespeech-api-key"},
	{Code: "netcup", Name: "netcup, API", URL: "https://www.netcup.com/", Host: true, Account: "netcup", AccountOnly: true},
	{Code: "netlify", Name: "Netlify", URL: "https://www.netlify.com/", Host: true, Password: token, Account: "netlify"},
	{Code: "ns1", Name: "NS1 (IBM)", URL: "https://ns1.com/", Host: true, Password: apiKey, Account: "ns1"},
	{Code: "porkbun", Name: "Porkbun", URL: "https://porkbun.com/", Host: true, Popular: true, Username: apiKey, Password: user("Secret API key", "API access must be on for the domain"), Account: "porkbun", AccountUsername: "porkbun-api-key", AccountPassword: "porkbun-secret-api-key"},
	{Code: "powerdns", Name: "PowerDNS, your own server", URL: "https://www.powerdns.com/", Host: true, Password: apiKey, Address: user("Address of the API", "Such as http://192.168.1.5:8081"), Account: "pdns", AccountPassword: "pdns-api-key", AccountAddress: "pdns-api-url"},
	{Code: "route53", Name: "Amazon Route 53", URL: "https://aws.amazon.com/route53/", Host: true, Popular: true, Username: user("Access key ID", ""), Password: user("Secret access key", ""), Account: "route53", AccountUsername: "aws-access-key-id", AccountPassword: "aws-secret-access-key"},
	{Code: "scaleway", Name: "Scaleway", URL: "https://www.scaleway.com/", Host: true, Password: user("Secret key", ""), Account: "scaleway", AccountPassword: "scw-secret-key"},
	{Code: "servercow", Name: "Servercow", URL: "https://www.servercow.de/", Host: true, Username: name, Password: pass, Account: "servercow", AccountUsername: "servercow-username", AccountPassword: "servercow-password"},
	{Code: "spaceship", Name: "Spaceship", URL: "https://www.spaceship.com/", Host: true, Username: apiKey, Password: user("API secret", ""), Account: "spaceship", AccountUsername: "spaceship-api-key", AccountPassword: "spaceship-api-secret"},
	{Code: "transip", Name: "TransIP", URL: "https://www.transip.nl/", Host: true, Popular: true, Account: "transip", AccountOnly: true},
	{Code: "vercel", Name: "Vercel", URL: "https://vercel.com/", Host: true, Username: &Ask{Label: "Team ID", Optional: true}, Password: token, Account: "vercel", AccountUsername: "vercel-team-id"},
	{Code: "vultr", Name: "Vultr", URL: "https://www.vultr.com/", Host: true, Password: apiKey, Account: "vultr"},
}, []Service{
	{Code: "rfc2136", Name: "Own DNS server (RFC 2136: BIND, Knot and others)", Username: user("Name of the TSIG key", "Uses hmac-sha256. Choose a DNS account for hmac-sha512"), Password: user("Secret of the key", ""), Server: user("DNS server", "Such as 192.168.1.5"), Account: "rfc2136"},
	words(Service{Code: DynDNS, Name: "Another service with the DynDNS protocol", Server: user("Server", "Such as update.example.com"), Update: "https://{server}/nic/update?hostname={hostname}&myip={ips}"}),
	{Code: URL, Name: "Own web address", Username: &Ask{Label: "User name", Optional: true}, Password: &Ask{Label: "Password or token", Optional: true}, Address: user("Web address", "{hostname}, {ip}, {ip6}, {username} and {password} are filled in")},
})

func sorted(l, last []Service) []Service {
	slices.SortFunc(l, func(a, b Service) int { return cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	return append(l, last...)
}

// Generic reports whether the code stands for any server that the user names.
func (s Service) Generic() bool { return s.Code == "rfc2136" || s.Code == DynDNS || s.Code == URL }

// Find returns the service with this code.
func Find(code string) (Service, bool) {
	i := slices.IndexFunc(All, func(s Service) bool { return s.Code == code })
	if i < 0 {
		return Service{}, false
	}
	return All[i], true
}
