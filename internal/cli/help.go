package cli

import (
	"fmt"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/apps"
	"github.com/azrtydxb/Kuvryn-Guard/internal/conf"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ddns/services"
	"github.com/azrtydxb/Kuvryn-Guard/internal/dnsproviders"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/schema"
)

// Option is one possible next word. Words in angle brackets stand for
// something to type.
type Option struct{ Word, Help string }

type command struct {
	word, help string
	next       []command
	// args continues with words of the configuration or other live values.
	args func(c *CLI, words []string) []Option
}

func leaf(word, help string) command { return command{word: word, help: help} }

var showConfig = command{word: "configuration", help: "Running configuration", args: (*CLI).pathOptions}

var operational = []command{
	{word: "show", help: "Show information", next: []command{
		leaf("status", "Health of the firewall"),
		leaf("interfaces", "Network ports with addresses and traffic"),
		leaf("policies", "New connections per policy since the last commit and in total, and the last one"),
		leaf("monitors", "Results of the monitors"),
		leaf("kubernetes", "Kubernetes clusters, their services and the websites they ask for"),
		leaf("switched", "What monitors, schedules and the watchdog turned on or off"),
		leaf("watchdog", "What the watchdog sees and what it restarted"),
		leaf("acceleration", "Accelerated connections to other sites, and what compression saves"),
		leaf("controllers", "Switches and access points, their ports and Wi-Fi networks"),
		leaf("lldp", "Switches and other equipment at the ports"),
		leaf("spanning-tree", "Root bridge, and role and state of each port, of the bridges with spanning tree"),
		leaf("map", "Switches and access points, and how they are connected"),
		leaf("mobile", "4G and 5G connections"),
		{word: "wifi", help: "Wi-Fi cards, what they can do and who is connected", next: []command{
			{word: "networks", help: "Look for networks in the neighborhood with a card", args: wifiArg},
		}},
		leaf("ups", "State of the UPS (battery backup)"),
		{word: "time", help: "The clock, the sources it follows and who asks for the time", next: []command{
			leaf("devices", "Serial ports, pulses and clocks that a time source can use"),
			leaf("ports", "Which ports can stamp packets for PTP in the network card"),
		}},
		leaf("sdwan", "Quality of the internet lines and tunnels between sites, which are in use, and the key of this site"),
		leaf("telemetry", "Whether log servers, flow collectors and OpenTelemetry receive what is sent"),
		leaf("objects", "Current contents of the address objects, your own and those that every firewall has"),
		{word: "routes", help: "Routes in force and candidates, of all routing tables or one, or the route to an address", args: (*CLI).routeArgs},
		leaf("routing", "Routers this firewall exchanges routes with"),
		leaf("evpn", "Networks shared with other sites, and where devices are"),
		{word: "address-plan", help: "Subnets, how full they are and what does not fit together, or the addresses in one", args: (*CLI).subnetArg},
		leaf("leases", "Addresses handed out by the DHCP server"),
		leaf("dhcp-options", "DHCP options that the firewall knows by name, with their numbers and an example"),
		leaf("boot-files", "Files of the TFTP server, and where it answers"),
		{word: "assistant", help: "Conversations with the assistant, or one of them", args: func(*CLI, []string) []Option {
			return []Option{{"<number>", "1 is the newest"}}
		}},
		{word: "connections", help: "Tracked connections, the largest first", args: func(c *CLI, ws []string) []Option {
			out := settingOptions(connectionSettings)(c, ws)
			if len(ws) == 0 {
				out = append(out, searchOptions...)
			}
			return out
		}},
		leaf("bandwidths", "What went through each bandwidth that policies use, since the last commit"),
		leaf("traffic", "Traffic of each inside device now"),
		{word: "flows", help: "Which device uses which app now, where it goes and how fast", args: func(*CLI, []string) []Option { return searchOptions }},
		{word: "measurements", help: "Load of the firewall and its interfaces over time", next: historyRanges},
		{word: "usage", help: "Devices, apps and destinations with the most traffic", next: []command{
			leaf("hour", "The last hour"),
			leaf("day", "The last 24 hours"),
			leaf("week", "The last seven days"),
			leaf("month", "The last 31 days"),
		}},
		{word: "report", help: "Websites, apps, devices and more on record, or suggestions for policies", next: reportCommands()},
		leaf("dynamic-dns", "Last update of each dynamic DNS name"),
		leaf("alerts", "Recent events, and who was told"),
		leaf("time-ranges", "When time ranges hold next, such as maintenance windows"),
		leaf("internet-lines", "Speed, delay and outages of the internet connections"),
		leaf("backups", "Copies of the configuration elsewhere"),
		leaf("workload-backups", "Backups of containers and virtual machines"),
		{word: "log", help: "Decisions of policies and alerts. Add follow to keep watching", next: []command{
			leaf("follow", "Show new entries as they come"),
			leaf("connection", "Every connection of the last while, also those that no policy logs. Needs reporting"),
			leaf("ips", "Only alerts of intrusion prevention"),
			leaf("policy", "Only decisions of policies"),
			leaf("malware", "Only malware in downloads"),
			leaf("threat", "Only what threat blocking stopped"),
			leaf("system", "Only what happened on the firewall itself"),
			leaf("service", "What the services say, such as DHCP and VPN. Add part:dhcp for one of them"),
			leaf("web", "Only suspicious requests to published services"),
			{word: "summary", help: "How many entries there are, and what they have most in common", args: func(_ *CLI, ws []string) []Option {
				if len(ws) == 0 {
					return append([]Option{{strings.Join(eventKinds, "|"), "Only this kind"}}, searchOptions[:2]...)
				}
				return searchOptions[:2]
			}},
		}, args: func(*CLI, []string) []Option {
			return []Option{{"follow", "Show new entries as they come"}, {"connection|ips|policy|malware|threat|web|system|service", "Only this kind"}, searchOptions[0], searchOptions[1], searchOptions[2]}
		}},
		leaf("proxy", "What the proxy does, and who uses it"),
		leaf("antivirus", "What the malware scanner does and found"),
		leaf("ips", "Engines and signatures of intrusion prevention"),
		leaf("ai-gateway", "Whether programs can use the AI gateway, and what is wrong if not"),
		{word: "ai-models", help: "Models that an AI provider of your own offers", args: func(c *CLI, ws []string) []Option {
			if len(ws) > 0 {
				return nil
			}
			gateway, _ := c.tree()["aiGateway"].(conf.Tree)
			return c.entryNames(schema.Root.At("aiGateway.providers"), gateway)
		}},
		{word: "ai-prompt-classes", help: "How well the AI gateway tells the kinds of questions apart"},
		{word: "ai-usage", help: "What the AI gateway was used for, by whom and what it cost", next: []command{
			leaf("hour", "The last hour"), leaf("day", "The last day, also without a word"), leaf("week", "The last week"), leaf("month", "The last month"),
		}},
		{word: "dns-activity", help: "How many names devices asked for, and what was blocked", next: []command{
			leaf("hour", "The last hour, also without a word"), leaf("day", "The last day"), leaf("week", "The last week"),
		}},
		{word: "dns-questions", help: "The newest names that devices asked for, and what the filter did", args: func(*CLI, []string) []Option {
			return []Option{{"blocked", "Only what was blocked"}, {"<text>", "Only names with this in them, or questions of this address"}}
		}},
		leaf("dns-lists", "Lists of the DNS filter, and how their download went"),
		leaf("dns-zones", "Zones that the DNS filter answers for, and what a registrar needs to know"),
		leaf("dns-finds", "Devices that hide data in DNS or try random names"),
		leaf("dns-filter", "Whether names are filtered, and what is wrong if not"),
		leaf("decryption", "What is decrypted for inspection, and what refuses it"),
		leaf("tenant-restrictions", "Cloud services that only accept accounts of your tenants, and where that does not work"),
		{word: "decryption-certificate", help: "The certificate that devices have to trust, or its file", next: []command{
			leaf("pem", "As text, for Linux and Firefox"),
			leaf("mobileconfig", "As a profile, for iPhone and iPad"),
		}},
		leaf("web-categories", "Categories of websites that web filters can block"),
		leaf("blocked", "Senders on the internet that are blocked for a while"),
		{word: "quarantine", help: "Devices in quarantine and waiting for approval, and the rules", next: []command{
			{word: "history", help: "Earlier quarantines, of all devices or one", args: quarantined},
			leaf("preview", "Which devices the rules in the draft would have caught in the last 7 days"),
		}},
		{word: "honeypot", help: "Who connected to the honeypot, or what one of them tried", args: honeypotSenders},
		{word: "incidents", help: "What goes wrong, with its probable cause, or one incident with its signals", args: incidentArgs},
		{word: "behaviour", help: "Devices that behave in another way than usual", next: []command{
			leaf("devices", "What is usual for each device"),
		}},
		{word: "security-check", help: "How safe the configuration is, and advice on policies", next: []command{
			leaf("accepted", "Findings that are as somebody wants them"),
			leaf("checks", "Every check and its result"),
			leaf("draft", "What the draft would change about it"),
			leaf("policies", "Only policies that are not used, too wide or not needed"),
		}, args: findingNames(func(api.SecurityFinding) bool { return true })},
		leaf("threats", "What threat blocking stopped, and devices to check"),
		{word: "threat-center", help: "Threats that all protections found in the last day", args: func(*CLI, []string) []Option {
			return []Option{{"follow", "Show new threats as they come"}, {"<text>", "Only threats with these words, such as a device, country or signature"}}
		}},
		{word: "threat-lookup", help: "Which lists have an address, network, domain, URL or file", args: func(*CLI, []string) []Option {
			return []Option{{"<value>", "IP address, network, domain, URL, or fingerprint such as SHA-1"}}
		}},
		leaf("threat-sources", "Signatures and lists in use, with their number and age"),
		leaf("threat-feeds", "Ready-made lists of dangerous addresses, and sources of signatures"),
		{word: "hardware", help: "Health of the machine itself, or one part of it", next: []command{
			leaf("processor", "Load, clock and temperature of the processor, and the busiest programs"),
			leaf("memory", "Memory, its modules and errors"),
			leaf("sensors", "Temperatures, fans, power and voltages"),
			leaf("drives", "The drives, and whether everything is mirrored"),
			leaf("ports", "Network cards, their packets and errors, and modules in them"),
			leaf("acceleration", "Offloads and other help for speed: what is there and what is in use"),
			{word: "history", help: "Measurements of the hardware over time", next: historyRanges},
		}},
		leaf("capabilities", "What the hardware can do, and settings that lack it"),
		leaf("drives", "Drives of the firewall, and whether they are mirrored"),
		leaf("updates", "Installed versions and newer ones"),
		{word: "changelog", help: "What is new in the version that runs, in another one or in all", args: func(*CLI, []string) []Option {
			return []Option{{"all", "All versions up to this one"}, {"modules", "Our own programs in modules, such as Nexora"}, {"<version>", "Only this version, such as 0.2.7"}}
		}},
		leaf("web-firewall", "What the web application firewall inspected and stopped"),
		leaf("modules", "Optional features and what they use"),
		{word: "services", help: "Services that every firewall knows, besides your own", args: func(*CLI, []string) []Option {
			return []Option{{"<text>", "Only services with this in their name, use, category or ports"}}
		}},
		{word: "file-types", help: "File types that every firewall knows, besides your own", args: func(*CLI, []string) []Option {
			return []Option{{"<text>", "Only file types with this in their name, use or extensions"}}
		}},
		{word: "apps", help: "Apps that policies can name", args: func(*CLI, []string) []Option {
			return []Option{{"<text>", "Only apps and categories with this in their name"}}
		}},
		leaf("containers", "Your containers"),
		leaf("virtual-machines", "Your virtual machines"),
		leaf("host-devices", "USB, Bluetooth and GPU devices for containers and virtual machines"),
		{word: "removal", help: "What goes along when a container or virtual machine is deleted from the draft", args: func(c *CLI, ws []string) []Option {
			if len(ws) > 0 {
				return nil
			}
			return append(c.entryNames(schema.Root.ByJSON("containers"), c.tree()), c.entryNames(schema.Root.ByJSON("virtualMachines"), c.tree())...)
		}},
		leaf("container-data", "What containers and virtual machines keep on this firewall, also orphaned data"),
		leaf("storage", "State of the storage profiles and their disks, also orphaned ones"),
		{word: "app-catalog", help: "Ready-made apps that can run as containers, or one of them", args: catalogArg},
		leaf("vpn", "VPN tunnels and who is connected"),
		leaf("vpn-certificate", "Certificate that IPsec clients and devices on Wi-Fi with accounts must trust"),
		leaf("load-balancers", "Live state of the load balancer: its frontends, backends and servers"),
		leaf("published-services", "Health and traffic of published services and their servers"),
		leaf("certificates", "Certificates, when they expire, what uses them and what went wrong"),
		leaf("authorities", "Own authorities in the draft, which devices have to trust"),
		{word: "authority-certificate", help: "The certificate of an own authority, for devices that have to trust it", args: func(c *CLI, _ []string) []Option { return c.entryNames(schema.Root.ByJSON("authorities"), c.tree()) }},
		{word: "signing-request", help: "What the authority of your company needs to make a certificate", args: func(c *CLI, _ []string) []Option { return c.entryNames(schema.Root.ByJSON("certificates"), c.tree()) }},
		{word: "dns-providers", help: "DNS providers that can prove a domain, or what one of them needs", args: func(c *CLI, _ []string) []Option {
			return c.refOptions(&schema.Node{Refs: []string{"builtinDnsProviders"}})
		}},
		{word: "dynamic-dns-services", help: "Services for dynamic DNS, or what one of them needs", args: func(c *CLI, _ []string) []Option {
			return c.refOptions(&schema.Node{Refs: []string{"builtinDynamicDnsServices"}})
		}},
		leaf("users", "Users with their role, API keys and last sign-in"),
		leaf("change-requests", "Changes of the configuration that API keys and users asked for"),
		leaf("api", "The API and the MCP server"),
		{word: "devices", help: "Devices on the inside networks, what they are and whose", next: []command{leaf("all", "Also those that are away now")}},
		{word: "device-traffic", help: "Where the traffic of one device goes now", args: func(*CLI, []string) []Option {
			return []Option{{"<device>", "Name, IP address or hardware address"}}
		}},
		leaf("portal", "The SSL VPN portal: who is signed in and what is open"),
		leaf("bastion", "Sessions of the SSH bastion, its key and the server keys it remembers"),
		leaf("radius", "Who joined the network through the RADIUS server, and whom it refused"),
		leaf("recordings", "Recorded SSH sessions"),
		leaf("visitors", "Who signed in to reach published servers"),
		leaf("guests", "Guest devices that are signed in"),
		leaf("vouchers", "Codes for guests"),
		leaf("portal-images", "Images that the login page for guests can show"),
		{word: "audit", help: "Who did what", args: func(*CLI, []string) []Option {
			return append([]Option{{"<number>", "How many entries, 30 if left out"}}, searchOptions[:2]...)
		}},
		leaf("central", "Managed firewalls, or the server that manages this one"),
		leaf("cluster", "The two firewalls of a cluster, and which of them does what"),
		leaf("history", "Committed versions"),
		{word: "version", help: "One committed version and what it changed", args: numberArg},
		showConfig,
	}},
	leaf("configure", "Change the configuration"),
	{word: "object", help: "Change a dynamic object now, without a commit", args: func(*CLI, []string) []Option {
		return []Option{{"<name>", "Dynamic object"}, {"add", "Add addresses"}, {"remove", "Remove addresses"}}
	}},
	{word: "clear", help: "Reset something", next: clearCommands},
	{word: "ssh-request", help: "Approve or deny an SSH session that waits for it. See: show bastion", next: requestCommands},
	{word: "save-recording", help: "Copy the recording of an SSH session to a file", args: func(_ *CLI, ws []string) []Option {
		return [][]Option{{{"<recording>", "From show recordings"}}, {{"<file>", "New file"}}, nil}[min(len(ws), 2)]
	}},
	{word: "boot-file", help: "Files that devices get from the TFTP server of the firewall", next: []command{
		{word: "add", help: "Store a file, or replace it. Works at once", args: func(_ *CLI, ws []string) []Option {
			return [][]Option{{{"<file>", "File on this computer"}}, {{"<name>", "Name that devices ask for, such as boot/ipxe.efi. The one of the file if left out"}}, nil}[min(len(ws), 2)]
		}},
		{word: "delete", help: "Delete a file", args: (*CLI).bootFileNames},
	}},
	{word: "backup", help: "Save the running configuration as a file", args: func(_ *CLI, ws []string) []Option {
		return [][]Option{{{"<file>", "New file"}}, nil}[min(len(ws), 1)]
	}},
	{word: "workload-backup", help: "Back up containers and virtual machines now, or restore one", next: workloadBackupCommands},
	{word: "sign-in", help: "Sign in with a service that the firewall uses", next: []command{
		{word: "workload-backup", help: "The same, for backups of containers and virtual machines", args: func(c *CLI, ws []string) []Option {
			if len(ws) == 0 {
				return c.workloadEntries("destinations")
			}
			return nil
		}},
		{word: "backup", help: "Google Drive, OneDrive or Dropbox, for copies of the configuration. Opens with a browser on any device", args: func(c *CLI, ws []string) []Option {
			if len(ws) == 0 {
				return c.entryNames(schema.Root.ByJSON("backups"), c.tree())
			}
			return nil
		}},
	}},
	{word: "test", help: "Try something out", next: []command{
		{word: "website", help: "What the running web filters do with a website", args: func(_ *CLI, ws []string) []Option {
			return [][]Option{{{"<website>", "Such as www.example.com"}}, nil}[min(len(ws), 1)]
		}},
		leaf("report", "Send the report by email now"),
		{word: "policy", help: "Which rule would this traffic hit?", args: settingOptions(policyTestSettings)},
		{word: "alert", help: "Send a test message", args: func(c *CLI, _ []string) []Option {
			return c.entryNames(schema.Root.ByJSON("alerts"), c.tree())
		}},
		{word: "backup", help: "Store a copy of the configuration elsewhere now. Add trust-new-key after the server was installed again", args: func(c *CLI, ws []string) []Option {
			if len(ws) == 0 {
				return c.entryNames(schema.Root.ByJSON("backups"), c.tree())
			}
			return []Option{{"trust-new-key", "Forget the key of its server first"}}
		}},
		{word: "radius", help: "Ask a remote RADIUS server whether it accepts a user. Without a user it only checks the address and the secret", args: func(c *CLI, ws []string) []Option {
			if len(ws) == 0 {
				return c.entryNames(schema.Root.ByJSON("radiusServers"), c.tree())
			}
			return nil
		}},
		{word: "storage-profile", help: "Connect to the storage system of a profile and disconnect again. Changes nothing there", args: storageProfiles},
		{word: "speed", help: "Test the speed of an internet connection. Fills it for about 20 seconds", args: func(c *CLI, ws []string) []Option {
			if len(ws) == 0 {
				return c.entryNames(schema.Root.ByJSON("interfaces"), c.tree())
			}
			return nil
		}},
	}},
	{word: "find", help: "Look for something on the network", next: []command{
		leaf("devices", "Look for devices now, instead of in a while"),
		{word: "address", help: "Which device uses an address. Asks the network", args: func(c *CLI, ws []string) []Option {
			switch len(ws) {
			case 0:
				return []Option{{"<address>", "IPv4 address"}}
			case 1:
				return c.entryNames(schema.Root.ByJSON("interfaces"), c.tree())
			}
			return nil
		}},
		{word: "telegram-chats", help: "Chats that wrote to the Telegram bot of an alert lately, to send alerts there", args: func(c *CLI, ws []string) []Option {
			if len(ws) > 0 {
				return nil
			}
			return c.entryNames(schema.Root.ByJSON("alerts"), c.tree())
		}},
	}},
	{word: "dns-zone", help: "Get a hosted DNS zone again, or change its keys", args: zoneArgs},
	{word: "controller", help: "Check and change switches and access points", next: controllerCommands},
	{word: "free-address", help: "Find the lowest free address, range or network in a subnet in IPAM", args: freeAddressArgs},
	{word: "capture", help: "Record packets on an interface", args: func(c *CLI, ws []string) []Option {
		if len(ws) == 0 {
			return c.entryNames(schema.Root.ByJSON("interfaces"), c.tree())
		}
		return settingOptions(captureSettings)(c, ws[1:])
	}},
	{word: "update", help: "Bring in new software or signatures", next: updateCommands},
	{word: "make", help: "Make something that is needed later", next: []command{leaf("decryption-certificate", "The certificate that devices must trust before policies open their connections")}},
	{word: "drive", help: "Mirror everything on several drives", next: driveCommands},
	{word: "renew", help: "Request something again", next: []command{{word: "certificate", help: "Request a certificate now", args: func(*CLI, []string) []Option {
		return []Option{{"<name>", "Certificate in the running configuration"}}
	}}}},
	{word: "revoke", help: "Have something not trusted any more", next: []command{{word: "certificate", help: "Tell the ACME authority that others may have the key, and request a new certificate", args: func(*CLI, []string) []Option {
		return []Option{{"<name>", "Certificate in the running configuration"}}
	}}}},
	{word: "assistant", help: "Ask an outside language model about this firewall", next: []command{
		{word: "ask", help: "Start a conversation", args: questionArg},
		{word: "reply", help: "Go on with the last conversation", args: questionArg},
		leaf("check", "Look for problems in the configuration and the logs"),
		leaf("models", "Models of the service in the draft. Also shows whether its address and key work"),
		{word: "delete", help: "Stop and remove a conversation", args: func(*CLI, []string) []Option {
			return []Option{{"<number>", "From show assistant"}}
		}},
		{word: "apply", help: "Use a fix it proposed in the last conversation", args: func(*CLI, []string) []Option {
			return []Option{{"<number>", "Proposal, followed by the minutes to confirm, 5 if left out"}}
		}},
	}},
	leaf("confirm", "Keep a commit that waits for confirmation"),
	{word: "phone", help: "Let a phone or laptop connect from anywhere, with a QR code. Works at once", args: phoneArgs},
	{word: "password", help: "Change your password, or as an administrator that of another user", args: (*CLI).userNames},
	{word: "two-factor", help: "Second factor for signing in", next: []command{
		leaf("enable", "Set up an authenticator app for yourself"),
		leaf("disable", "Turn off your second factor"),
		{word: "reset", help: "Turn off the second factor of a user who lost it", args: (*CLI).userNames},
	}},
	{word: "token", help: "API keys for programs and AI agents", next: []command{
		{word: "add", help: "Make an API key", args: (*CLI).tokenOptions},
		{word: "change", help: "Change the limits of an API key, or turn it off and on", args: (*CLI).tokenChanges},
		{word: "rotate", help: "Give an API key a new secret", args: (*CLI).userNames},
		{word: "delete", help: "Withdraw an API key", args: (*CLI).userNames},
	}},
	{word: "change-request", help: "Decide on a change that an API key or user asked for", next: []command{
		{word: "show", help: "What it changes", args: requestNumber},
		{word: "apply", help: "Commit it, without the draft", args: requestNumber},
		{word: "reject", help: "Turn it down, with a reason if you like", args: requestNumber},
	}},
	{word: "voucher", help: "Codes that let guests in", next: []command{
		{word: "add", help: "Make vouchers", args: settingOptions(voucherSettings)},
		{word: "delete", help: "Take a voucher back, and end its devices", args: voucherCodes},
	}},
	{word: "portal-image", help: "Images for the login page for guests", next: []command{
		{word: "add", help: "Upload a PNG, JPEG or WebP image of up to 1 MB", args: func(_ *CLI, ws []string) []Option {
			return [][]Option{{{"<file>", "File on this computer"}}, nil}[min(len(ws), 1)]
		}},
		{word: "save", help: "Copy an image to a file", args: func(c *CLI, ws []string) []Option {
			if len(ws) == 1 {
				return []Option{{"<file>", "New file"}}
			}
			return portalImageNames(c, ws)
		}},
		{word: "delete", help: "Delete an image that no page shows", args: portalImageNames},
	}},
	{word: "incident", help: "Let the assistant look at an incident, or say whether it is real", next: []command{
		{word: "analyze", help: "The assistant looks for the root cause and can propose a fix", args: incidentIDs},
		{word: "real", help: "It was worth knowing", args: incidentIDs},
		{word: "false-alarm", help: "It was none. The same raises no alert for 30 days", args: incidentIDs},
	}},
	{word: "behaviour", help: "Say what is normal for a device", next: []command{
		{word: "normal", help: "Something unusual counts as usual from now on", args: unusual},
		{word: "relearn", help: "Forget what is usual for a device, and learn it anew", args: habitual},
	}},
	{word: "quarantine", help: "Put a device in quarantine, or release it", next: []command{
		{word: "add", help: "Put a device in quarantine now", args: quarantineArgs},
		{word: "change", help: "Extend the quarantine of a device, or change its action", args: quarantineChanges},
		{word: "release", help: "End the quarantine of a device", args: quarantined},
		{word: "approve", help: "Do what a rule that needs approval asks for", args: waiting},
		{word: "decline", help: "Turn down what a rule asks for, for 24 hours", args: waiting},
	}},
	{word: "honeypot", help: "Who connected to the honeypot", next: []command{
		{word: "forget", help: "Remove a sender from the list and from the address objects of the type honeypot", args: honeypotSenders},
	}},
	{word: "load-balancer", help: "Take a server out of a load balancer, or put it back", next: []command{
		{word: "on", help: "The server gets traffic again", args: balancedServers},
		{word: "drain", help: "The server keeps its visitors and gets no new ones", args: balancedServers},
		{word: "off", help: "The server gets nothing any more", args: balancedServers},
	}},
	{word: "block", help: "Block a sender on the internet for a while, at once", args: blockArgs},
	{word: "threat", help: "Always allow or block what a threat is about, at once", next: []command{
		{word: "allow", help: "Make an exception", args: threatArgs},
		{word: "block", help: "Always stop it", args: threatArgs},
		{word: "refresh", help: "Download an address list now", args: threatFeedArgs},
	}},
	{word: "unblock", help: "Let a blocked sender back", args: blockedSenders},
	{word: "central", help: "Manage firewalls from one place", next: []command{
		{word: "invite", help: "On the server: make a code with which a firewall joins", args: func(*CLI, []string) []Option {
			return []Option{{"<name>", "Name for the firewall"}}
		}},
		{word: "join", help: "On a firewall: let a server manage it", args: func(*CLI, []string) []Option {
			return []Option{{"<code>", "The code the server made"}}
		}},
		leaf("leave", "Stop following the server, and keep what it shared"),
		leaf("preview", "On the server: what the draft would change on the firewalls"),
	}},
	{word: "cluster", help: "Two firewalls that act as one", next: []command{
		{word: "create", help: "Make this firewall the first member", args: func(*CLI, []string) []Option {
			return []Option{{"<name>", "Name for this firewall in the cluster"}, {"<port>", "Network port with the cable to the other one"}}
		}},
		{word: "invite", help: "Make a code with which the second firewall joins", args: func(*CLI, []string) []Option {
			return []Option{{"<name>", "Name for the second firewall"}}
		}},
		{word: "join", help: "On the second firewall: join, and take over the configuration", args: func(*CLI, []string) []Option {
			return []Option{{"<code>", "The code the first firewall made"}}
		}},
		{word: "standby", help: "Take the work away from a member, such as before an update", args: (*CLI).memberNames},
		{word: "active", help: "Let a member on standby work again", args: (*CLI).memberNames},
		{word: "remove", help: "Take a member out of the cluster", args: (*CLI).memberNames},
		leaf("leave", "On the last member or a removed one: end the cluster"),
	}},
	{word: "restart", help: "Restart the firewall, for which traffic stops for some minutes, or a virtual machine", next: []command{leaf("now", "Restart the firewall now"), {word: "virtual-machine", help: "Restart a virtual machine", args: machineArgs}}},
	{word: "shut-down", help: "Turn the firewall off", next: []command{leaf("now", "Do it")}},
	leaf("help", "How to use this command line"),
	leaf("exit", "Leave"),
}

var commitWords = []command{
	leaf("check", "Look for problems without changing anything"),
	{word: "confirmed", help: "Choose how long it waits for confirm", args: func(*CLI, []string) []Option {
		return []Option{{"<minutes>", "1 to 60"}, {"comment", "Describe the change"}}
	}},
	{word: "permanent", help: "Keep it without asking, such as in a script"},
	{word: "comment", help: "Describe the change", args: func(*CLI, []string) []Option { return []Option{{"<text>", "In quotes"}} }},
}

func rollbackArgs(_ *CLI, ws []string) []Option {
	switch len(ws) {
	case 0:
		return []Option{{"<number>", "0 is the running version, 1 the one before"}}
	case 1:
		return []Option{{"commit", "Use it at once, and return after 5 minutes unless confirmed"}}
	case 2:
		var out []Option
		for _, w := range commitWords {
			out = append(out, Option{w.word, w.help})
		}
		return out
	}
	return nil
}

var configuration = []command{
	{word: "set", help: "Add or change a setting", args: (*CLI).setOptions},
	{word: "delete", help: "Remove a setting", args: (*CLI).pathOptions},
	{word: "move", help: "Change the order of policies or NAT rules", args: (*CLI).moveOptions},
	{word: "rename", help: "Give an entry another name, also everywhere it is used", args: (*CLI).renameOptions},
	{word: "replace", help: "Delete an entry, and use another one wherever it was used", args: (*CLI).renameOptions},
	{word: "references", help: "Show where an entry is used", args: (*CLI).renameOptions},
	{word: "show", help: "Show the draft, all or a part of it. Add | compare or | set", args: (*CLI).pathOptions},
	{word: "commit", help: "Use the draft, and go back after 5 minutes unless confirmed", next: commitWords},
	{word: "security-check", help: "Act on what the security check found, in the draft", next: []command{
		{word: "fix", help: "Make the proposed change", args: findingNames(func(f api.SecurityFinding) bool { return f.Fix != nil })},
		{word: "accept", help: "Leave it as it is. A reason can follow", args: findingNames(func(api.SecurityFinding) bool { return true })},
	}},
	{word: "vpn-import", help: "Connect to an OpenVPN server with the .ovpn file it gave you", args: vpnImportArgs},
	{word: "client-certificate", help: "Make a certificate with which a device shows websites who it is", args: clientCertificateArgs},
	{word: "certificate-import", help: "Add a certificate and its key from a file", args: certificateImportArgs},
	{word: "policy-from-traffic", help: "Make a policy for traffic that was seen, with the objects it needs", args: func(c *CLI, ws []string) []Option {
		if len(ws) == 0 {
			return []Option{{"allow", "Let such traffic through"}, {"block", "Stop such traffic"}}
		}
		return settingOptions(trafficSettings)(c, ws[1:])
	}},
	{word: "vpn-client", help: "Add a device to a VPN interface and show its settings", args: vpnClientArgs},
	{word: "free-address", help: "Find the lowest free address, range or network in a subnet in IPAM", args: freeAddressArgs},
	{word: "app", help: "Add, update or remove a ready-made app from the catalogue", next: appCommands},
	{word: "rollback", help: "Go back to an earlier version, through the draft or at once", args: rollbackArgs},
	{word: "load", help: "Replace the draft with a configuration file", args: func(*CLI, []string) []Option {
		return []Option{{"<file>", "Such as a copy of /etc/kvguard/kvguard.conf"}}
	}},
	{word: "update", help: "Bring in new software or signatures", next: updateCommands},
	leaf("confirm", "Keep a commit that waits for confirmation"),
	leaf("cancel", "Return to the version before an unconfirmed commit"),
	leaf("discard", "Drop all uncommitted changes"),
	{word: "run", help: "Use a command from outside configuration mode"},
	leaf("help", "How to use this command line"),
	leaf("exit", "Leave configuration mode. The draft is kept"),
}

func init() {
	configuration[slices.IndexFunc(configuration, func(c command) bool { return c.word == "run" })].next = operational[:1]
}

func numberArg(*CLI, []string) []Option { return []Option{{"<number>", "From show history"}} }

func words(cs []command) []string {
	var out []string
	for _, c := range cs {
		out = append(out, c.word)
	}
	return out
}

// options lists what can follow the complete words before the cursor.
func (c *CLI) options(before []string) []Option {
	cs := operational
	if c.configuring {
		cs = configuration
	}
	for i, w := range before {
		name, err := conf.Pick(w, words(cs))
		if err != nil {
			return nil
		}
		cmd := cs[slices.IndexFunc(cs, func(x command) bool { return x.word == name })]
		if cmd.args != nil {
			return cmd.args(c, before[i+1:])
		}
		cs = cmd.next
	}
	var out []Option
	for _, x := range cs {
		out = append(out, Option{x.word, x.help})
	}
	return out
}

func childOptions(n *schema.Node) []Option {
	var out []Option
	for _, x := range conf.Settable(n) {
		out = append(out, Option{x.Name, x.Description})
	}
	return out
}

func (c *CLI) entryNames(n *schema.Node, at conf.Tree) []Option {
	var out []Option
	list, _ := at[n.JSON].([]any)
	for _, e := range list {
		m := e.(conf.Tree)
		help := ""
		if d, ok := m["description"].(string); ok {
			help = d
		}
		out = append(out, Option{fmt.Sprint(m[n.Key]), help})
	}
	return out
}

// appOptions lists the categories and apps that every firewall knows.
func appOptions() []Option {
	var out []Option
	for _, c := range apps.Categories {
		out = append(out, Option{c.Name, "Category: " + c.Title})
	}
	for _, a := range apps.Builtin() {
		if !slices.ContainsFunc(out[:len(apps.Categories)], func(o Option) bool { return o.Word == a.Name }) {
			out = append(out, Option{a.Name, a.Title})
		}
	}
	return out
}

// dnsSettingOptions lists the settings that the provider of a DNS account knows.
func dnsSettingOptions(account conf.Tree, n *schema.Node) []Option {
	code, _ := account["provider"].(string)
	if p, ok := dnsproviders.Find(code); ok {
		var out []Option
		for _, s := range p.Settings {
			help := s.Label
			if s.Secret {
				help += " (secret)"
			}
			if s.Required {
				help += " (needed)"
			}
			if s.Help != "" {
				help += ". " + s.Help
			}
			out = append(out, Option{s.Name, help})
		}
		return out
	}
	return []Option{{"<name>", n.Description}}
}

// manyApps is in place of the apps while nothing of the name is typed, because
// there are too many to read.
var manyApps = Option{"<app>", "One of the known apps. Type the start of its name, or look with: show apps <text>"}

// fewer leaves out the known apps, but not the categories and own ones.
func fewer(all []Option) []Option {
	first := slices.Index(all, appOptions()[0])
	if first < 0 {
		return all
	}
	end := first + len(appOptions())
	return slices.Concat(all[:first+len(apps.Categories)], []Option{manyApps}, all[end:])
}

// serviceOptions lists the services that every firewall knows, but for those
// that the configuration has itself.
func serviceOptions(own []Option) []Option {
	var out []Option
	for _, k := range model.KnownServices() {
		if !slices.ContainsFunc(own, func(o Option) bool { return o.Word == k.Name }) {
			out = append(out, Option{k.Name, k.Title})
		}
	}
	return out
}

// addressOptions lists the address objects that every firewall has and that fit a
// setting, but for those that the configuration has itself.
func addressOptions(n *schema.Node, own []Option) []Option {
	var out []Option
	for _, a := range model.KnownAddressesFor(n) {
		if !slices.ContainsFunc(own, func(o Option) bool { return o.Word == a.Name }) {
			out = append(out, Option{a.Name, *a.Description})
		}
	}
	return out
}

// fileTypeOptions lists the file types that every firewall has, but for those that
// the configuration has itself.
func fileTypeOptions(own []Option) []Option {
	var out []Option
	for _, t := range model.KnownFileTypes() {
		if !slices.ContainsFunc(own, func(o Option) bool { return o.Word == t.Name }) {
			out = append(out, Option{t.Name, *t.Description})
		}
	}
	return out
}

func (c *CLI) refOptions(n *schema.Node) []Option {
	var out []Option
	for _, r := range n.Refs {
		switch r {
		case "builtinApps":
			out = append(out, appOptions()...)
			continue
		case "builtinDynamicDnsServices":
			for _, s := range services.All {
				out = append(out, Option{s.Code, s.Name})
			}
			continue
		case "builtinHostDevices":
			out = append(out, c.hostDeviceOptions()...)
			continue
		case "builtinDnsProviders":
			for _, p := range dnsproviders.All() {
				out = append(out, Option{p.Code, p.Name})
			}
			continue
		}
		at := c.tree()
		parts := strings.Split(r, ".")
		for _, p := range parts[:len(parts)-1] {
			at, _ = at[p].(conf.Tree)
		}
		if coll := schema.Root.At(r); coll != nil {
			own := c.entryNames(coll, at)
			out = append(out, own...)
			if r == "services" {
				out = append(out, serviceOptions(own)...)
			}
			if r == "fileTypes" {
				out = append(out, fileTypeOptions(own)...)
			}
			// The address plan is left out where only dynamic objects fit.
			if r == "addresses" && slices.Contains(n.Refs, "subnets") {
				out = append(out, addressOptions(n, own)...)
			}
		}
	}
	for _, v := range n.Values {
		out = append(out, Option{v, ""})
	}
	return out
}

func (c *CLI) valueOptions(n *schema.Node) []Option {
	if len(n.Enum) > 0 {
		var out []Option
		for _, e := range n.Enum {
			if c.possible(n, e) {
				out = append(out, Option{e, ""})
			}
		}
		return out
	}
	if n.Type == "boolean" {
		return []Option{{"true", n.Description}, {"false", ""}}
	}
	return append(c.refOptions(n), Option{"<" + n.Name + ">", n.Description})
}

// setOptions follows the words of a set command.
func (c *CLI) setOptions(ws []string) []Option {
	n, at := schema.Root, c.tree()
	for i := 0; i < len(ws); i++ {
		x, err := conf.Child(n, ws[i])
		if err != nil {
			return nil
		}
		last := i == len(ws)-1
		switch x.Kind {
		case schema.Object:
			at, _ = at[x.JSON].(conf.Tree)
			n = x
		case schema.Collection:
			if last && slices.Contains(x.Refs, "builtinDnsSettings") {
				return dnsSettingOptions(at, x)
			}
			if last {
				return append(append(c.entryNames(x, at), c.refOptions(x)...), Option{"<" + x.Key + ">", x.Description})
			}
			i++
			at, _ = conf.Entry(x, at, ws[i])
			n = x
		default:
			if last {
				opts := c.valueOptions(x)
				if x.Type == "boolean" {
					opts = append(opts, childOptions(n)...)
				}
				return opts
			}
			if x.Type != "boolean" || ws[i+1] == "true" || ws[i+1] == "false" {
				i++
			}
		}
	}
	return childOptions(n)
}

// pathOptions follows the words of a show or delete command.
func (c *CLI) pathOptions(ws []string) []Option {
	n, at := schema.Root, c.tree()
	for i := 0; i < len(ws); i++ {
		x, err := conf.Child(n, ws[i])
		if err != nil {
			return nil
		}
		last := i == len(ws)-1
		switch x.Kind {
		case schema.Object:
			at, _ = at[x.JSON].(conf.Tree)
			n = x
		case schema.Collection:
			if last {
				return c.entryNames(x, at)
			}
			i++
			at, _ = conf.Entry(x, at, ws[i])
			n = x
		case schema.List:
			if !last {
				return nil
			}
			var out []Option
			list, _ := at[x.JSON].([]any)
			for _, e := range list {
				out = append(out, Option{conf.Text(e), ""})
			}
			return out
		default:
			return nil
		}
	}
	return childOptions(n)
}

// ordered lists the settings in n where the order of entries counts, or that
// have such a list inside.
func ordered(n *schema.Node) []*schema.Node {
	return slices.DeleteFunc(n.Shown(), func(x *schema.Node) bool { return !x.Ordered && len(ordered(x)) == 0 })
}

func (c *CLI) moveOptions(ws []string) []Option {
	n, at := schema.Root, c.tree()
	for {
		if len(ws) == 0 {
			var out []Option
			for _, x := range ordered(n) {
				out = append(out, Option{x.Name, x.Description})
			}
			return out
		}
		x, err := conf.Child(n, ws[0])
		if err != nil {
			return nil
		}
		ws = ws[1:]
		var in conf.Tree
		switch x.Kind {
		case schema.Object:
			in, _ = at[x.JSON].(conf.Tree)
		case schema.Collection:
			if len(ws) == 0 {
				return c.entryNames(x, at)
			}
			if x.Ordered && len(ws) == 1 {
				return []Option{{"before", ""}, {"after", ""}}
			}
			if x.Ordered && len(ws) == 2 && (ws[1] == "before" || ws[1] == "after") {
				return c.entryNames(x, at)
			}
			in, _ = conf.Entry(x, at, ws[0])
			ws = ws[1:]
		}
		if in == nil {
			return nil
		}
		n, at = x, in
	}
}

// complete extends the word at the end of line. It returns the new line and
// the options that remain.
func (c *CLI) complete(line string) (string, []Option) {
	ws, err := conf.Split(line)
	if err != nil {
		return line, nil
	}
	part := ""
	if len(ws) > 0 && !strings.HasSuffix(line, " ") {
		part = ws[len(ws)-1]
		ws = ws[:len(ws)-1]
	}
	var hits []Option
	all := c.options(ws)
	if part == "" {
		all = fewer(all)
	}
	for _, o := range all {
		if strings.HasPrefix(o.Word, part) || (part == "" && strings.HasPrefix(o.Word, "<")) {
			hits = append(hits, o)
		}
	}
	var typed []Option
	for _, h := range hits {
		if !strings.HasPrefix(h.Word, "<") {
			typed = append(typed, h)
		}
	}
	if len(typed) == 0 {
		return line, hits
	}
	common := typed[0].Word
	for _, h := range typed[1:] {
		for !strings.HasPrefix(h.Word, common) {
			common = common[:len(common)-1]
		}
	}
	base := strings.TrimSuffix(line, part)
	if len(typed) == 1 && len(hits) == len(typed) {
		return base + conf.Quote(common) + " ", hits
	}
	if len(common) > len(part) {
		return base + common, hits
	}
	return line, hits
}
