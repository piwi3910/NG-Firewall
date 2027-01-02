package feeds

import (
	"net/url"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// Signatures is a ready-made source for intrusion prevention.
type Signatures struct {
	api.ThreatFeed
	// url has KEY where the key of the user goes.
	url string
}

// Link is where to download the source with a key.
func (s Signatures) Link(key string) string {
	return strings.ReplaceAll(s.url, "KEY", url.PathEscape(key))
}

// FindSignatures returns the source with a name.
func FindSignatures(name string) (Signatures, bool) {
	for _, s := range AllSignatures {
		if s.Name == name {
			return s, true
		}
	}
	return Signatures{}, false
}

func signatures(name api.IpsSourceCatalog, title, text, credit, terms, url string) Signatures {
	return Signatures{url: url, ThreatFeed: api.ThreatFeed{
		Name: string(name), Title: title, Description: text, Credit: credit, Terms: terms,
		Kind: api.ThreatFeedKindSignatures, Price: api.ThreatFeedPriceFree, UpdateMinutes: 60,
	}}
}

// keyed says that a source needs a key, and where it comes from.
func (s Signatures) keyed(price api.ThreatFeedPrice, page string) Signatures {
	s.Price, s.KeyPage, s.Needs = price, &page, &[]api.ThreatFeedNeeds{api.ThreatFeedNeedsKey}
	return s
}

func (s Signatures) private() Signatures {
	s.NotCommercial = yes()
	return s
}

func (s Signatures) advised() Signatures {
	s.Advised = yes()
	return s
}

// AllSignatures lists the sources in the order to show them. The terms were read on
// 2027-01-02. Left out: the files of SSLBL with JA3 (they block normal programs),
// Antiphishing (needs lists next to its rules, which we don't unpack), and the
// Spamhaus data feeds (they come over BGP).
var AllSignatures = []Signatures{
	signatures(api.IpsSourceCatalogEmergingThreats, "Emerging Threats Open", "Broad set for malware, exploits, scans and policy. What is used when no source is configured",
		"Proofpoint Emerging Threats and contributors. MIT license", "https://community.emergingthreats.net/t/frequently-asked-questions/56",
		"https://rules.emergingthreats.net/open/suricata-8.0.0/emerging.rules.tar.gz").advised(),
	signatures(api.IpsSourceCatalogSslbl, "abuse.ch SSLBL", "TLS certificates of botnet command and control servers",
		"abuse.ch. Public domain (CC0)", "https://sslbl.abuse.ch/blacklist/",
		"https://sslbl.abuse.ch/blacklist/sslblacklist_tls_cert.tar.gz").advised(),
	signatures(api.IpsSourceCatalogLateralMovement, "Stamus lateral movement", "An intruder who moves between Windows machines. Only sees traffic between zones",
		"Stamus Networks. GNU GPL version 3", "https://www.stamus-networks.com/stamus-labs",
		"https://ti.stamus-networks.io/open/stamus-lateral-rules.tar.gz"),
	signatures(api.IpsSourceCatalogHunting, "Hunting rules", "Unusual traffic for analysts to look at. Many alerts about harmless traffic",
		"Travis Green. GNU GPL version 3", "https://github.com/travisbgreen/hunting-rules",
		"https://github.com/travisbgreen/hunting-rules/raw/master/hunting.rules.tar.gz"),
	signatures(api.IpsSourceCatalogStalkerware, "Stalkerware indicators", "Apps that secretly spy on the owner of a phone",
		"Echap. Creative Commons Attribution 4.0", "https://github.com/AssoEchap/stalkerware-indicators",
		"https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/generated/suricata.rules"),
	signatures(api.IpsSourceCatalogHuntersLedger, "The Hunters Ledger", "Servers and tools from published investigations of malware",
		"The Hunters Ledger. Creative Commons Attribution 4.0", "https://the-hunters-ledger.com",
		"https://the-hunters-ledger.com/feeds/suricata/hunters-ledger.rules"),
	signatures(api.IpsSourceCatalogPawPatrules, "PAW Patrules", "Hacking tools, tunnels, remote control and suspicious services",
		"PAW Patrules. Creative Commons Attribution-ShareAlike 4.0", "https://pawpatrules.fr",
		"https://rules.pawpatrules.fr/suricata/paw-patrules.tar.gz"),
	signatures(api.IpsSourceCatalogPtOpen, "PT Open", "Exploits and attack tools, from Positive Technologies in Russia",
		"Positive Technologies. Own license: free, also for companies, without passing on changed copies", "https://rules.ptsecurity.com",
		"https://rules.ptsecurity.com/files/ptopen.rules.tar.gz"),
	signatures(api.IpsSourceCatalogSnortCommunity, "Snort community", "The free set of Snort. Written for another engine, so some signatures do not load",
		"Cisco Talos and contributors. GNU GPL version 2", "https://www.snort.org/faq/what-are-community-rules",
		"https://www.snort.org/downloads/community/community-rules.tar.gz"),
	signatures(api.IpsSourceCatalogUrlhaus, "abuse.ch URLhaus", "Web addresses that spread malware now",
		"abuse.ch. Free for non-commercial use, companies can need a subscription of Spamhaus", "https://urlhaus.abuse.ch/api/",
		"https://urlhaus-api.abuse.ch/v2/files/exports/KEY/urlhaus_ids_suricata.rules").keyed(api.ThreatFeedPriceAccount, "https://auth.abuse.ch/").private(),
	signatures(api.IpsSourceCatalogThreatfox, "abuse.ch ThreatFox", "Domains, addresses and servers of malware, shared by researchers",
		"abuse.ch. Free for non-commercial use, companies can need a subscription of Spamhaus", "https://threatfox.abuse.ch/export/",
		"https://threatfox-api.abuse.ch/v2/files/exports/KEY/threatfox_suricata.rules").keyed(api.ThreatFeedPriceAccount, "https://auth.abuse.ch/").private(),
	signatures(api.IpsSourceCatalogSnortTalos, "Snort Talos", "The set of Cisco Talos. Free 30 days late with an account, at once with a subscription. Written for another engine, so some signatures do not load",
		"Cisco Talos. Snort Subscriber Rules License", "https://www.snort.org/snort_license",
		"https://www.snort.org/rules/snortrules-snapshot-29200.tar.gz?oinkcode=KEY").keyed(api.ThreatFeedPriceAccount, "https://www.snort.org/oinkcodes"),
	signatures(api.IpsSourceCatalogEtPro, "Emerging Threats Pro", "The commercial set of Proofpoint, with daily signatures for new malware and exploits. Has all of Emerging Threats Open",
		"Proofpoint. Commercial subscription", "https://www.proofpoint.com/us/products/et-pro-ruleset",
		"https://rules.emergingthreatspro.com/KEY/suricata-8.0.0/etpro.rules.tar.gz").keyed(api.ThreatFeedPricePaid, "https://www.proofpoint.com/us/products/et-pro-ruleset"),
	signatures(api.IpsSourceCatalogSecureworks, "Secureworks", "The commercial malware and security set of Sophos Secureworks",
		"Secureworks. Commercial subscription", "https://www.secureworks.com",
		"https://ws.secureworks.com/ti/ruleset/KEY/Suricata_suricata-enhanced_latest.tgz").keyed(api.ThreatFeedPricePaid, "https://www.secureworks.com"),
}
