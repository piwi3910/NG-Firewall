import { QueryCache, QueryClient, QueryClientProvider, useQueryClient } from "@tanstack/react-query";
import { Siren, type LucideIcon, AppWindow, ArchiveRestore, ArrowLeft, ArrowLeftRight, AtSign, BadgeCheck, Ban, BatteryCharging, Bell, BookA, Box, Boxes, Braces, BrainCircuit, Bug, Building2, Cable, CalendarClock, CalendarRange, Cast, ChartNoAxesColumn, ChartPie, Clock, Clock4, Cloud, Container, Cpu, Download, FileSearch, Funnel, Gauge, ListFilter, Globe, HardDrive, HeartPulse, KeyRound, LayoutDashboard, Layers, Layers2, LifeBuoy, Link2, List, ListChecks, LockOpen, LogOut, Map as MapIcon, MapPinned, MonitorCog, Usb, Network, OctagonX, PanelsTopLeft, Plug, Puzzle, Radar, Radio, Route as RouteIcon, Rss, Save, ScanEye, ScrollText, Server, Settings, Shield, ShieldAlert, ShieldCheck, ShieldBan, Shapes, ShipWheel, Smartphone, Split, Sparkles, SquareTerminal, Star, Stethoscope, Store, Tag, Tags, UserCheck, Users as UsersIcon, UsersRound, Waypoints, Wifi, Workflow, Wrench, Zap, Share2, GitPullRequestArrow, KeySquare, FileType } from "lucide-react";
import { type ReactNode, StrictMode, useCallback, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, Link, Navigate, Route, Routes as Pages, useLocation, useNavigate } from "react-router";
import { ApiError, type Capability, home, take, useHardware, useRights, useSession, useStatus } from "./api";
import { Global, ScopeBanner } from "./central";
import { News } from "./changelog";
import { CommitBar } from "./commit";
import { dashboardPage, fresh, useDesk } from "./desk";
import { Find, type Place } from "./find";
import "./index.css";
import { MainMenu, PageTabs, SearchButton, type Section } from "./menu";
import { Account, TwoFactor } from "./pages/account";
import { Audit, Devices, SignInSettings, Users } from "./pages/access";
import { Asking, Discussing } from "./asking";
import { Fresh } from "./fresh";
import { AssistantPanel } from "./assistant";
import { Minimized, usePanel, usePageClick } from "./panels";
import { AssistantSettings } from "./pages/assistant";
import { ApiDocs } from "./pages/apidocs";
import { Apps } from "./pages/apps";
import { Addresses, Dhcp, Interfaces, NetworkTranslation, Routes, Zones } from "./pages/collections";
import { Central } from "./pages/central";
import { Cluster } from "./pages/cluster";
import { Backups } from "./pages/backups";
import { Storage } from "./pages/storage";
import { WorkloadBackup } from "./pages/workloadbackup";
import { Bastion } from "./pages/bastion";
import { RadiusPage } from "./pages/radius";
import { SslVpn } from "./pages/portal";
import { GuestPage } from "./pages/guestpage";
import { Guests } from "./pages/guests";
import { Notifications } from "./pages/notifications";
import { Around } from "./diagram";
import { Docs } from "./help";
import { DashboardPage, NameDashboard } from "./pages/dashboard";
import { Dns } from "./pages/dns";
import { DnsActivity } from "./pages/dnsactivity";
import { DnsFiltering, DnsGroups } from "./pages/dnsfilter";
import { DnsZones } from "./pages/dnszones";
import { Decryption, InstallCertificate } from "./pages/decryption";
import { InternetLines } from "./pages/lines";
import { History } from "./pages/history";
import { Antivirus } from "./pages/antivirus";
import { Ips } from "./pages/ips";
import { Log } from "./pages/log";
import { Catalog } from "./pages/catalog";
import { VirtualMachines } from "./pages/machines";
import { HostDevices } from "./pages/hostdevices";
import { Containers, Modules } from "./pages/modules";
import { AiClasses, AiRules, AiTools } from "./pages/airules";
import { Ai, AiModels, AiProfiles, AiProviders, AiUsage } from "./pages/ai";
import { Company } from "./pages/company";
import { Actions, Monitors, Schedules } from "./pages/monitoring";
import { Watchdog } from "./pages/watchdog";
import { NetworkMap } from "./pages/map";
import { Discovery, DynamicDns, Shaping } from "./pages/home";
import { ReportSettings, Reports } from "./pages/reports";
import { AddressPlan } from "./pages/plan";
import { Policies } from "./pages/policies";
import { RuleSets, TimeRanges } from "./pages/rulesets";
import { Certificates } from "./pages/certificates";
import { KubernetesClusters } from "./pages/kubernetesclusters";
import { ServerPools } from "./pages/publish";
import { ReverseProxy } from "./pages/reverseproxy";
import { Services } from "./pages/services";
import { useServices } from "./services";
import { useDhcpOptions } from "./dhcp";
import { useKnownAddresses, useKnownFileTypes } from "./known";
import { Protocols, Vrfs } from "./pages/routing";
import { Sdwan } from "./pages/sdwan";
import { Switches } from "./pages/switches";
import { TrafficTags } from "./pages/tags";
import { SignIn } from "./pages/signin";
import { ApiKeys } from "./pages/apikeys";
import { ChangeRequests, Waiting } from "./pages/changerequests";
import { backToConsent, Consent, consentPage, keepConsent } from "./pages/consent";
import { System } from "./pages/system";
import { TelemetryPage } from "./pages/telemetry";
import { Blocked } from "./pages/blocked";
import { Behaviour } from "./pages/behaviour";
import { Incidents } from "./pages/incidents";
import { Decoy } from "./pages/decoy";
import { Quarantine } from "./pages/quarantine";
import { ThreatCenter, ThreatSources } from "./pages/threatcenter";
import { Threats } from "./pages/threats";
import { Drives } from "./pages/drives";
import { HardwarePage } from "./pages/hardware";
import { Time } from "./pages/time";
import { Updates } from "./pages/updates";
import { type Kind, Makers, type Place as Setting, Places } from "./making";
import { type Scope, scope } from "./scope";
import { SecurityCheck } from "./pages/securitycheck";
import { Ups } from "./pages/ups";
import { Troubleshoot } from "./pages/tools";
import { LiveTraffic } from "./pages/traffic";
import { Vpn } from "./pages/vpn";
import { LoadBalancerStatus } from "./pages/loadbalancer";
import { ProxyServer } from "./pages/proxy";
import { DomainLists } from "./pages/domainlists";
import { FileTypes } from "./pages/filetypes";
import { WebFilters } from "./pages/webfilters";
import { WebFirewall } from "./pages/webfirewall";
import { Switcher } from "./switcher";
import { TerminalPanel, TerminalWindow, terminalPage } from "./terminal";
import { applyTheme } from "./theme";
import { Trail, useTrail } from "./trail";
import { Button, PageHead } from "./ui";

/** Items of the menu with several pages, which show as tabs. */
const items = { "Captive portal": Wifi, "Threat center": Radio, "DNS filtering": Funnel, "AI gateway": BrainCircuit, DNS: BookA, API: Braces, "Load balancer": Server } satisfies Record<string, LucideIcon>;

const menu: { to: string; label: string; /** The page of the documentation about it, and its heading. Every question mark on the page leads there, unless it says a better place. */ doc: string; icon: LucideIcon; page: ReactNode; group?: string; /** The item of the menu that has this page as one of its tabs. The first one that is offered opens. */ item?: keyof typeof items; /** Its name on the tab, when that is shorter. */ tab?: string; manage?: boolean; /** Can be shared with several firewalls. */ share?: boolean; /** Hidden while the hardware cannot do it, unless it is set up. */ needs?: Capability["name"]; /** Parts of the configuration that this page edits. */ of?: string[]; /** Other words for it and settings on it, for the search. */ words: string }[] = [
  { to: "/live", label: "Live traffic", doc: "monitoring#live-traffic", icon: ChartNoAxesColumn, page: <LiveTraffic />, group: "Traffic and logs", words: "connections sessions flows bandwidth who uses the line top talkers apps countries sankey" },
  { to: "/map", label: "Network map", doc: "devices#see-your-network", icon: MapIcon, page: <NetworkMap />, words: "topology devices clients graphical traffic follow flow" },
  { to: "/log", label: "Log", doc: "monitoring#search-the-log", icon: List, page: <Log />, words: "events traffic logs blocked denied search live" },
  { to: "/reports", label: "Reports", doc: "reports", icon: ChartPie, page: <Reports />, share: true, of: ["reporting"], words: "reporting websites visited sites apps usage users devices statistics analytics top countries suggestions advice csv telemetry insight" },
  { to: "/internet-lines", label: "Speedtest", doc: "internet-lines", icon: Gauge, page: <InternetLines />, share: true, of: ["internetLines"], words: "internet lines line speed speed test speedtest bandwidth wan latency ping packet loss outage uptime provider isp history" },
  { to: "/troubleshoot", label: "Diagnostics", doc: "monitoring#look-closer", icon: Stethoscope, page: <Troubleshoot />, words: "ping traceroute packet capture policy test dns lookup diagnostics" },
  { to: "/audit", label: "Audit log", doc: "monitoring#who-changed-what", icon: ScrollText, page: <Audit />, manage: true, words: "who changed what" },
  { to: "/policies", label: "Policies", doc: "policies#policies", icon: Shield, page: <Policies />, share: true, of: ["policies", "standards", "networkTranslations", "nat64"], group: "Policies and objects", words: "send to servers load balancer change the sender source nat way out policy routing pbr schedule dos protection limit each sender nat snat dnat masquerade source destination port forward published services publish policy based routing pbr way out rules acl allow deny block access security policy zone inspection logging schedule" },
  { to: "/rule-sets", label: "Rule sets", doc: "policies#rule-sets", icon: ListChecks, page: <RuleSets />, share: true, of: ["ruleSets"], words: "groups of policies jump chain baseline template" },
  { to: "/zones", label: "Zones", doc: "policies#zones", icon: Boxes, page: <Zones />, words: "segments management access ping" },
  { to: "/addresses", label: "Address objects", doc: "policies#address-objects", icon: Tags, page: <Addresses />, share: true, of: ["addresses"], words: "networks ranges groups hosts geo ip country fqdn dns names dynamic lists ready-made private rfc1918 bogons multicast" },
  { to: "/address-plan", label: "IPAM", doc: "address-plan", icon: MapPinned, page: <AddressPlan />, of: ["subnets", "allocations"], words: "ip address management address plan subnets prefixes cidr allocations reserved addresses reservations free next available utilization address objects" },
  { to: "/services", label: "Services", doc: "policies#services", icon: Plug, page: <Services />, share: true, of: ["services"], words: "ports tcp udp protocols" },
  { to: "/apps", label: "Application control", doc: "apps", icon: AppWindow, page: <Apps />, share: true, of: ["apps", "system"], words: "application control layer 7 categories youtube facebook" },
  { to: "/file-types", label: "File types", doc: "file-types", icon: FileType, page: <FileTypes />, share: true, of: ["fileTypes"], words: "file blocking extensions exe zip executables archives scripts macros office downloads mime magic bytes" },
  { to: "/domain-lists", label: "Domain lists", doc: "domain-lists", icon: ListChecks, page: <DomainLists />, share: true, of: ["domainLists"], words: "domains websites urls fqdn hosts names blocklist allowlist whitelist blacklist exceptions" },
  { to: "/time-ranges", label: "Time ranges", doc: "time-ranges", icon: CalendarRange, page: <TimeRanges />, share: true, of: ["timeRanges"], words: "time window maintenance window schedule calendar dates every third friday month school days weekend office hours parental" },
  { to: "/tags", label: "Traffic tags", doc: "tags", icon: Tag, page: <TrafficTags />, share: true, of: ["tags", "tagging"], words: "mark label" },
  { to: "/shaping", label: "Traffic shaping", doc: "bandwidth", icon: Gauge, page: <Shaping />, share: true, of: ["bandwidths", "shaping"], words: "qos quality of service bandwidth limit speed shaper priority dscp device bufferbloat sqm smart queue management aqm cake fq_codel latency under load wan line calls games" },
  { to: "/server-pools", label: "Load balancers", item: "Load balancer", icon: Server, page: <ServerPools />, doc: "load-balancer", share: true, of: ["serverPools"], words: "server pools published services reverse proxy loadbalancer balancing haproxy algorithm round robin least connections health check session persistence sticky cookie drain weight timeout queue website" },
  { to: "/load-balancers", label: "Load balancer status", item: "Load balancer", tab: "Status", icon: ChartNoAxesColumn, page: <LoadBalancerStatus />, doc: "load-balancer#status-of-frontends-backends-and-servers", words: "haproxy stats statistics frontends backends servers up down drain maintenance queue sessions health monitor" },
  { to: "/reverse-proxy", label: "Reverse proxy", doc: "published-services", icon: Globe, page: <ReverseProxy />, share: true, of: ["reverseProxies"], words: "published websites services publish host names virtual host web server haproxy nginx traefik inbound https ssl offloading waf web application firewall load balancer certificate" },
  { to: "/web-firewall", label: "WAF profiles", doc: "web-firewall", icon: ShieldAlert, page: <WebFirewall />, share: true, of: ["webFirewall"], words: "web firewall waf web application firewall reverse proxy owasp coraza sql injection" },
  { to: "/certificates", label: "Certificates", doc: "certificates", icon: BadgeCheck, page: <Certificates />, share: true, of: ["certificates", "acme", "authorities", "dnsAccounts"], words: "acme lets encrypt tls ssl dns accounts authority ca signing request csr pfx self-signed" },
  { to: "/security-check", label: "Security posture", doc: "security-check", icon: ShieldCheck, page: <SecurityCheck />, share: true, of: ["securityCheck"], group: "Protection", words: "recommendations suggestions traffic score rating audit best practice assessment advice unused policies shadowed hygiene optimizer hardening compliance" },
  { to: "/threat-center", label: "Threat center", doc: "threat-center", item: "Threat center", tab: "Live feed", icon: Radio, page: <ThreatCenter />, words: "cybersecure live feed threats attacks blocked detected security events soc monitor geo country" },
  { to: "/threat-sources", label: "Signatures and feeds", doc: "threat-center#signatures-and-lists", item: "Threat center", icon: Rss, page: <ThreatSources />, share: true, of: ["ips", "threatBlocking"], words: "sources rules signatures threat intelligence feeds emerging threats et pro proofpoint snort talos crowdsec abuseipdb otx alienvault recorded future abuse.ch urlhaus threatfox sslbl taxii stix misp key subscription" },
  { to: "/threats", label: "Threat blocking", doc: "threat-blocking", item: "Threat center", icon: ShieldBan, page: <Threats />, share: true, of: ["threatBlocking"], words: "blocklist reputation feeds botnet malicious addresses" },
  { to: "/ips", label: "Intrusion prevention", doc: "intrusion-prevention", icon: Bug, page: <Ips />, share: true, of: ["ips"], needs: "modules", words: "ids suricata signatures attacks threat prevention inspection" },
  { to: "/antivirus", label: "Malware scanning", doc: "malware-scanning", icon: FileSearch, page: <Antivirus />, share: true, of: ["antivirus"], needs: "modules", words: "antivirus gateway virus clamav downloads files" },
  { to: "/dns-filtering", label: "DNS filtering", doc: "dns-filtering", item: "DNS filtering", tab: "Filtering", icon: Funnel, page: <DnsFiltering />, share: true, of: ["dnsFilter"], needs: "modules", words: "nexora pi-hole adguard ads adblock blocklist allowlist whitelist blacklist categories malware phishing adult gambling social safe search suspicious tunnel new domains nrd parental" },
  { to: "/dns-activity", label: "DNS activity", doc: "dns-filtering#see-what-devices-ask-for", item: "DNS filtering", tab: "Activity", icon: ChartNoAxesColumn, page: <DnsActivity />, needs: "modules", words: "query log questions blocked names top domains nexora statistics dns history who asked pi-hole" },
  { to: "/dns-groups", label: "Device groups", doc: "dns-filtering#other-rules-for-some-devices", item: "DNS filtering", icon: UsersRound, page: <DnsGroups />, share: true, of: ["dnsFilter"], needs: "modules", words: "dns filtering children kids guests groups of devices nexora policy parental" },
  { to: "/web-filters", label: "Web filters", doc: "web-filter", icon: ListFilter, page: <WebFilters />, share: true, of: ["webFilters"], words: "url filtering websites categories content filter parental adult gambling social block sites school" },
  { to: "/decryption", label: "SSL inspection", doc: "decryption", icon: LockOpen, page: <Decryption />, share: true, of: ["decryption"], words: "ssl tls decryption interception https certificate authority" },
  { to: "/proxy", label: "Proxy", doc: "proxy", icon: Share2, page: <ProxyServer />, share: true, of: ["proxy"], words: "proxy for devices forward explicit squid http https connect socks socks5 ftp wpad pac web gateway browser filter" },
  { to: "/company-accounts", label: "Tenant restrictions", doc: "company-accounts", icon: Building2, page: <Company />, share: true, of: ["tenantRestrictions"], words: "only company accounts google workspace microsoft 365 entra chatgpt openai claude cursor github slack atlassian jira notion webex dropbox bypass personal private accounts" },
  { to: "/ai", label: "AI gateway", doc: "ai-gateway", item: "AI gateway", tab: "Gateway", icon: BrainCircuit, page: <Ai />, share: true, of: ["aiGateway"], needs: "modules", words: "ai llm claude code anthropic openai chatgpt gemini base url fast llm proxy programs" },
  { to: "/ai-usage", label: "AI usage", doc: "ai-gateway#see-who-uses-it-and-what-it-costs", item: "AI gateway", icon: ChartPie, page: <AiUsage />, needs: "modules", words: "llm cost tokens dollars budget spend requests statistics fast llm proxy" },
  { to: "/ai-providers", label: "Providers", doc: "ai-gateway", item: "AI gateway", icon: Cloud, page: <AiProviders />, share: true, of: ["aiGateway"], needs: "modules", words: "ai llm api keys anthropic openai gemini openrouter mistral groq deepseek xai ollama vllm accounts" },
  { to: "/ai-models", label: "Models", doc: "ai-gateway#a-server-of-your-own-and-a-second-choice", item: "AI gateway", icon: Box, page: <AiModels />, share: true, of: ["aiGateway"], needs: "modules", words: "ai llm claude gpt gemini llama targets fallback second choice" },
  { to: "/ai-profiles", label: "Access profiles", doc: "ai-gateway#limits-for-each-person", item: "AI gateway", icon: UserCheck, page: <AiProfiles />, share: true, of: ["aiGateway"], needs: "modules", words: "ai llm profiles budget limits users tokens mask personal data privacy" },
  { to: "/ai-rules", label: "Routing rules", doc: "ai-gateway#choose-the-model-by-who-asks-when-and-what-about", item: "AI gateway", icon: Split, page: <AiRules />, share: true, of: ["aiGateway"], needs: "modules", words: "ai llm route models by user time length topic cheap local cloud fallback refuse" },
  { to: "/ai-classes", label: "Prompt classes", doc: "ai-gateway#tell-kinds-of-questions-apart", item: "AI gateway", icon: Shapes, page: <AiClasses />, share: true, of: ["aiGateway"], needs: "modules", words: "ai llm classifier semantic routing topics kinds of questions code examples" },
  { to: "/ai-tools", label: "MCP servers", doc: "ai-gateway#give-ai-programs-tools", item: "AI gateway", icon: Wrench, page: <AiTools />, share: true, of: ["aiGateway"], needs: "modules", words: "ai llm mcp model context protocol tools agents claude code" },
  { to: "/quarantine", label: "Quarantine", doc: "quarantine", icon: OctagonX, page: <Quarantine />, share: true, of: ["quarantine"], words: "automated threat response isolate infected device cut off attack compromised restrict override exemption allowlist approve approval captive notice history" },
  { to: "/blocked", label: "Automatic blocklist", doc: "automatic-blocks", icon: Ban, page: <Blocked />, share: true, of: ["blockAttackers"], words: "fail2ban brute force ban black hole block sender failed sign-ins flood port scan limit" },
  { to: "/decoy", label: "Honeypot", doc: "decoy", icon: Radar, page: <Decoy />, share: true, of: ["decoy"], words: "honeypot trap scan port scanner canary" },
  { to: "/behaviour", label: "Behaviour analytics", doc: "unusual-behaviour", icon: ScanEye, page: <Behaviour />, share: true, of: ["behaviour"], words: "anomaly detection ueba baseline abnormal new country exfiltration scan compromised camera iot" },
  { to: "/interfaces", label: "Interfaces", doc: "home-network", icon: Cable, page: <Interfaces />, group: "Network", words: "ports vlan bridge stp rstp mstp spanning tree bpdu guard root loop protection bond lag pppoe wan lan mtu mac address ipv6 prefix tunnel gre ipip tailscale headscale zerotier cloudflare cloudflared pangolin newt ngrok link speed wifi wi-fi wlan wireless ssid access point client hotspot" },
  { to: "/switches", label: "Network integrations", doc: "switches", icon: Link2, page: <Switches />, of: ["controllers"], words: "switches and wi-fi wifi switch integration unifi ubiquiti omada tp-link mikrotik routeros openwrt sonic dell snmp meraki cisco zyxel nebula aruba hpe ruckus controller access points ap vlan ports ssid sdn" },
  { to: "/dhcp", label: "DHCP", doc: "home-network#fixed-addresses-and-names", icon: Network, page: <Dhcp />, share: true, of: ["dhcp", "dhcpRelay"], words: "leases reservations relay address pool gateway options 43 66 67 150 pxe netboot network boot tftp boot files ntp domain provisioning phones wins unifi" },
  { to: "/dns", label: "DNS servers", doc: "home-network#dns", item: "DNS", icon: BookA, page: <Dns />, share: true, of: ["dns", "dnsFilter"], words: "dns resolver forwarders upstream servers names hosts encrypted dot doh dnssec cache recursive rewrites local domain" },
  { to: "/dns-zones", label: "DNS zones", doc: "dns-filtering#zones-of-your-own", item: "DNS", icon: Globe, page: <DnsZones />, share: true, of: ["dnsFilter"], needs: "modules", words: "authoritative hosted records primary secondary transfer axfr tsig dnssec ds rpz response policy catalog split views trust anchors odoh nexora" },
  { to: "/dynamic-dns", label: "Dynamic DNS", doc: "home-network#a-name-for-your-address", item: "DNS", icon: AtSign, page: <DynamicDns />, share: true, of: ["dynamicDns"], words: "ddns dyndns hostname no-ip duckdns cloudflare dynu" },
  { to: "/routes", label: "Static routes", doc: "routing", icon: RouteIcon, page: <Routes />, share: true, of: ["routes"], words: "gateway default route routing table show ip route lookup rib fib metric next hop" },
  { to: "/routing", label: "Routing protocols", doc: "routing", icon: Waypoints, page: <Protocols />, share: true, of: ["routing"], words: "bgp ospf rip isis bfd router id dynamic routing table learned routes neighbors" },
  { to: "/vrfs", label: "VRFs", doc: "routing", icon: Layers, page: <Vrfs />, words: "virtual routing table" },
  { to: "/sdwan", label: "SD-WAN", doc: "sd-wan", icon: Workflow, page: <Sdwan />, share: true, of: ["sdwan"], words: "lines links sites failover quality sla latency wan acceleration steering rules tags qos class dscp" },
  { to: "/discovery", label: "mDNS and IGMP", doc: "home-network#printers-chromecast-and-airplay-in-another-network", icon: Cast, page: <Discovery />, share: true, of: ["mdns", "igmpProxy"], words: "device discovery and tv television mdns bonjour airplay chromecast iptv igmp multicast" },
  { to: "/vpn", label: "VPN servers", doc: "vpn", icon: Globe, page: <Vpn side="servers" />, group: "Remote access", words: "vpn wireguard openvpn ovpn ipsec ikev2 tunnel phone laptop qr code road warrior dial-in remote access site to site" },
  { to: "/vpn-clients", label: "VPN clients", doc: "vpn#connect-to-a-vpn-provider", icon: Cable, page: <Vpn side="clients" />, words: "vpn wireguard openvpn ipsec ikev2 tunnel provider import file conf ovpn mullvad proton nordvpn surfshark dial-out connect to site to site" },
  { to: "/ssl-vpn", label: "SSL VPN", doc: "ssl-vpn", icon: PanelsTopLeft, page: <SslVpn />, manage: true, share: true, of: ["portal", "portalApps"], words: "portal clientless web vpn dashboard users remote desktop vnc terminal browser publish internal sites services apps zero trust" },
  { to: "/bastion", label: "SSH bastion", doc: "ssh-bastion", icon: SquareTerminal, page: <Bastion />, manage: true, share: true, of: ["bastion", "sshServers"], words: "jump host ssh proxy recordings" },
  { to: "/users", label: "Users and groups", doc: "users", icon: UsersIcon, page: <Users />, manage: true, share: true, of: ["groups"], group: "Users and devices", words: "accounts roles administrators passwords groups" },
  { to: "/sign-in", label: "Authentication", doc: "users", icon: KeyRound, page: <SignInSettings />, manage: true, share: true, of: ["signIn"], words: "ldap active directory oidc saml google microsoft 365 entra azure two-factor password policy session visitors published zero trust forward authentication portal sso" },
  { to: "/devices", label: "Devices", doc: "devices", icon: Smartphone, page: <Devices />, share: true, of: ["devices", "deviceDetection"], words: "clients mac addresses owners found detected discover inventory unknown new phone printer tv camera" },
  { to: "/guests", label: "Captive portal", doc: "guest-wifi", item: "Captive portal", tab: "Portal", icon: Wifi, page: <Guests />, share: true, of: ["guestAccess"], words: "captive portal vouchers hotspot guest wifi" },
  { to: "/guest-page", label: "Login page", doc: "guest-wifi#design-the-login-page", item: "Captive portal", icon: PanelsTopLeft, page: <GuestPage />, share: true, words: "captive portal editor designer wysiwyg drag and drop canvas splash page branding logo background template theme guest wifi hotspot" },
  { to: "/radius", label: "802.1X accounts", doc: "wifi-accounts", icon: Wifi, page: <RadiusPage />, share: true, of: ["radius", "radiusServers", "radiusClients", "networkAccounts"], words: "802.1x wpa enterprise remote radius server radsec failover aaa nps" },
  { to: "/catalog", label: "App catalogue", doc: "containers#app-catalogue", icon: Store, page: <Catalog />, needs: "modules", group: "Apps and modules", words: "docker containers install unifi os server home assistant virtual machines ubuntu debian fedora almalinux rocky linux" },
  { to: "/containers", label: "Containers", doc: "containers", icon: Container, page: <Containers />, share: true, of: ["containers"], needs: "modules", words: "docker kubernetes pods images" },
  { to: "/kubernetes-clusters", label: "Kubernetes clusters", doc: "kubernetes", icon: ShipWheel, page: <KubernetesClusters />, of: ["kubernetesClusters"], words: "k8s k3s ingress gateway api httproute operator services pods cert-manager node port dynamic" },
  { to: "/virtual-machines", label: "Virtual machines", doc: "virtual-machines", icon: MonitorCog, page: <VirtualMachines />, share: true, of: ["virtualMachines"], needs: "virtual-machines", words: "vm kubevirt kvm qemu hypervisor ubuntu debian windows cloud image iso guest screen vnc console" },
  { to: "/storage", label: "Storage profiles", doc: "storage", icon: HardDrive, page: <Storage />, share: true, of: ["storageProfiles"], needs: "modules", words: "nas san nfs smb cifs samba iscsi nvme tcp truenas synology qnap unraid csi kubernetes persistent volumes disks share lun" },
  { to: "/host-devices", label: "Device passthrough", doc: "host-devices", icon: Usb, page: <HostDevices />, of: ["hostDevices"], needs: "modules", words: "usb stick bluetooth zigbee z-wave thread serial coral tpu webcam camera tuner dvb sdr hardware host devices containers virtual machines home assistant frigate" },
  { to: "/workload-backup", label: "VM and pod backup", doc: "vm-backup", icon: ArchiveRestore, page: <WorkloadBackup />, manage: true, of: ["workloadBackup"], needs: "modules", words: "velero kopia kubernetes pods docker virtual machines data disks snapshot schedule destination restore nas smb nfs sftp s3 google drive" },
  { to: "/modules", label: "Modules", doc: "modules", icon: Puzzle, page: <Modules />, needs: "modules", words: "k3s memory optional features" },
  { to: "/incidents", label: "Incidents", doc: "incidents", icon: Siren, page: <Incidents />, share: true, of: ["incidents"], group: "Alerts and automation", words: "aiops anomaly detection root cause analysis correlation outage problem baseline forecast deviation" },
  { to: "/notifications", label: "Notifications", doc: "notifications", icon: Bell, page: <Notifications />, share: true, of: ["alerts", "notificationRules"], words: "alerts rules email mail microsoft 365 outlook gmail google slack teams whatsapp sms telegram ntfy pushover discord matrix gotify pagerduty webhook phone push" },
  { to: "/monitors", label: "Monitors", doc: "monitoring#monitors", icon: HeartPulse, page: <Monitors />, share: true, of: ["monitors"], words: "ping check health watch" },
  { to: "/watchdog", label: "Watchdog", doc: "watchdog", icon: LifeBuoy, page: <Watchdog />, of: ["watchdog"], words: "restart reboot hang freeze recover repair self healing failed interface down up container not responding netwatch link monitor automation stitch" },
  { to: "/actions", label: "Actions", doc: "monitoring#monitors", icon: Zap, page: <Actions />, share: true, of: ["actions"], words: "script webhook redial" },
  { to: "/schedules", label: "Schedules", doc: "monitoring#schedules", icon: CalendarClock, page: <Schedules />, share: true, of: ["schedules"], words: "cron time every night" },
  { to: "/telemetry", label: "Telemetry", doc: "telemetry", icon: Radio, page: <TelemetryPage />, share: true, of: ["telemetry"], words: "dns query tracing traces otlp sampling syslog netflow ipfix opentelemetry prometheus snmp export" },
  { to: "/central", label: "Central management", doc: "central-management", icon: Building2, page: <Central />, group: "Multiple firewalls", words: "manage several firewalls" },
  { to: "/cluster", label: "Cluster", doc: "cluster", icon: Layers2, page: <Cluster />, words: "high availability ha failover vrrp active passive" },
  { to: "/system", label: "System", doc: "configuration", icon: Settings, page: <System />, group: "System", words: "external url redirect uri hostname time zone keyboard language restart shut down power backup" },
  { to: "/hardware", label: "Hardware", doc: "hardware", icon: Cpu, page: <HardwarePage />, words: "health monitoring sensors cpu processor cores memory ram temperature heat fans rpm power watts voltage smart disk ssd nvme wear space network cards nic sfp errors driver firmware bios serial number programs processes" },
  { to: "/updates", label: "Updates", doc: "updates", icon: Download, page: <Updates />, share: true, of: ["updates"], words: "upgrade version firmware rollback" },
  { to: "/backups", label: "Backups", doc: "configuration#store-copies-somewhere-else-by-itself", icon: Save, page: <Backups />, manage: true, share: true, of: ["backups"], words: "backup copy nas sftp ssh ftp ftps smb cifs samba windows share nfs webdav nextcloud s3 amazon google drive onedrive microsoft dropbox cloud off-site restore" },
  { to: "/history", label: "History", doc: "configuration#versions", icon: Clock, page: <History />, words: "versions undo rollback compare configuration backup restore" },
  { to: "/change-requests", label: "Change requests", doc: "api-access#change-requests", icon: GitPullRequestArrow, page: <ChangeRequests />, words: "approval approve pending proposals workflow four eyes agent mcp review" },
  { to: "/time", label: "Time", doc: "time", icon: Clock4, page: <Time />, share: true, of: ["ntp", "timeSources", "ptpServers", "timeKeys"], words: "ntp ptp ieee 1588 precision time protocol grandmaster hardware timestamp time server clock gps gnss pps nts chrony stratum" },
  { to: "/drives", label: "Drives", doc: "drives", icon: HardDrive, page: <Drives />, needs: "mirror", words: "raid mirror disk ssd storage" },
  { to: "/ups", label: "UPS", doc: "mobile-power#a-ups-on-the-network", icon: BatteryCharging, page: <Ups />, words: "battery backup uninterruptible power supply nut snmp network card apc eaton" },
  { to: "/api-docs", label: "API documentation", doc: "api", item: "API", tab: "Documentation", icon: Braces, page: <ApiDocs />, words: "swagger openapi rest documentation reference endpoints requests json curl token automation developer integration postman" },
  { to: "/api-keys", label: "API keys", doc: "api-access", item: "API", icon: KeySquare, page: <ApiKeys />, of: ["api"], words: "api tokens rest mcp model context protocol ai agents automation terraform ansible bearer secret rotate oauth rate limit" },
  { to: "/assistant", label: "Assistant", doc: "assistant", icon: Sparkles, page: <AssistantSettings />, manage: true, share: true, of: ["assistant"], words: "ai chat help llm model api key openai compatible chatgpt claude ollama endpoint" },
];

/** The pages with the dialogs that menus open to add what is not there yet. */
const makers: Record<Kind, string> = {
  addresses: "/addresses", services: "/services", zones: "/zones", interfaces: "/interfaces", subnets: "/address-plan", allocations: "/address-plan", vrfs: "/vrfs", users: "/users", groups: "/users",
  devices: "/devices", hostDevices: "/host-devices", tags: "/tags", apps: "/apps", monitors: "/monitors", actions: "/actions", alerts: "/notifications", certificates: "/certificates", authorities: "/certificates", timeKeys: "/time", radiusServers: "/radius", dnsAccounts: "/certificates", serverPools: "/server-pools", timeRanges: "/time-ranges", webFilters: "/web-filters", fileTypes: "/file-types", domainLists: "/domain-lists", tenantRestrictions: "/company-accounts", ruleSets: "/rule-sets", bandwidths: "/shaping", "webFirewall.profiles": "/web-firewall", "sdwan.lines": "/sdwan", "sdwan.qualities": "/sdwan", "aiGateway.providers": "/ai-providers", "aiGateway.models": "/ai-models", "aiGateway.profiles": "/ai-profiles", "aiGateway.promptClasses": "/ai-classes", "aiGateway.toolServers": "/ai-tools", "dnsFilter.lists": "/dns-filtering", "dnsFilter.groups": "/dns-groups", "workloadBackup.destinations": "/workload-backup", reverseProxies: "/reverse-proxy", kubernetesClusters: "/kubernetes-clusters", storageProfiles: "/storage", "quarantine.rules": "/quarantine",
};

/** The lists whose entries have a dialog of their own that other dialogs can open, by page. */
const dialogs: Record<string, string> = {
  ...makers,
  policies: "/policies", standards: "/policies", "securityCheck.accepted": "/security-check", tagging: "/tags", networkTranslations: "/policies", routes: "/routes", dhcp: "/dhcp", dhcpRelay: "/dhcp", timeSources: "/time", ptpServers: "/time", "sdwan.sites": "/sdwan", "sdwan.steering": "/sdwan", "aiGateway.rules": "/ai-rules", "dnsFilter.rewrites": "/dns", "dnsFilter.upstreams": "/dns", "dnsFilter.forwardZones": "/dns",
  shaping: "/shaping", dynamicDns: "/dynamic-dns", notificationRules: "/notifications", internetLines: "/internet-lines", schedules: "/schedules", "watchdog.rules": "/watchdog", "quarantine.overrides": "/quarantine", containers: "/containers", virtualMachines: "/virtual-machines", radiusClients: "/radius", networkAccounts: "/radius", sshServers: "/bastion", portalApps: "/ssl-vpn", controllers: "/switches", backups: "/backups", "workloadBackup.schedules": "/workload-backup",
};
/** The pages of settings that the menu does not name, or that are on several pages. */
const settingsOn: Record<string, string> = { system: "/dns", cluster: "/cluster", central: "/central", ups: "/ups" };
const adminOnly = ["api", "users", "groups", "signIn", "bastion", "sshServers", "portal", "portalApps", "assistant", "backups", "workloadBackup", "central", "cluster"];
const tunnels = ["wireguard", "ipsec", "openvpn"];

/** The page with a setting, and what its dialog needs to know. */
function pageOf(path: string[]): { to?: string; kind?: string; at?: string[]; from?: number } {
  const [first = "", name, inside = ""] = path;
  // These pages have several lists and settings, each with a dialog.
  if (first === "routing" || (first === "vrfs" && inside === "routing")) return { to: "/routing", kind: "routing", at: path };
  if (first === "sdwan") return { to: "/sdwan", kind: "sdwan", at: path.slice(1), from: 3 };
  if (first === "interfaces" && tunnels.includes(inside)) return { to: "/vpn", kind: "interfaces", at: path.slice(1), from: path[3] === "peers" || path[3] === "clients" ? 5 : 3 };
  for (const n of [1, 2]) {
    const list = path.slice(0, n).join(".");
    if (dialogs[list] && path.length > n) return { to: dialogs[list], kind: list, at: path.slice(n), from: list === "ruleSets" && path[2] === "policies" ? 4 : n + 1 };
  }
  // Zones, and the settings of how the filter looks names up, are on pages of their own.
  if (first === "dnsFilter" && name === "hosted") return { to: "/dns-zones" };
  if (first === "dnsFilter" && name === "options") return { to: /^resolver\.(otlp|trace)_/.test(inside) ? "/telemetry" : "/dns" };
  if (first === "signIn" && name === "url") return { to: "/system" };
  return { to: first === "system" && name === "certificate" ? "/system" : (settingsOn[first] ?? menu.find((m) => m.of?.includes(first))?.to) };
}

const groups: Record<string, LucideIcon> = {
  "Traffic and logs": ChartNoAxesColumn, "Policies and objects": Shield, Protection: ShieldCheck, Network, "Remote access": Globe, "Users and devices": UsersIcon,
  "Apps and modules": Container, "Alerts and automation": Bell, "Multiple firewalls": Building2, System: Settings,
};

/** Leads back to where a link to these settings was, such as a policy. */
function WayBack() {
  const { pathname, state } = useLocation();
  const [from, setFrom] = useState<{ here: string; to: string; label: string } | null>(null);
  const back = (state as { back?: { to: string; label: string } } | null)?.back;
  useEffect(() => {
    // The page forgets it when it changes its own address, so keep it.
    if (back) setFrom({ here: pathname, ...back });
  }, [back?.to, pathname]);
  if (from?.here !== pathname) return null;
  return (
    <Link to={from.to} className="mb-3 inline-flex items-center gap-1.5 text-sm text-link">
      <ArrowLeft size={15} aria-hidden /> Back to {from.label}
    </Link>
  );
}

/** Address translation had pages of its own. An entry that the old address names still opens. */
function Translation() {
  const query = new URLSearchParams(useLocation().search);
  query.set("view", "addresses");
  return <Navigate to={`/policies?${query}`} replace />;
}

function Shell({ user }: { user: string }) {
  const cache = useQueryClient();
  // The menus of all pages show these.
  useServices();
  useDhcpOptions();
  useKnownAddresses();
  useKnownFileTypes();
  const status = useStatus();
  const { look, operate, manage } = useRights();
  const shown = menu.filter((m) => look && (manage || !m.manage) && (scope.kind !== "shared" || m.share));
  const { can, missing } = useHardware();
  // A page of the menu that is not offered still opens by its address. A commit then says what is missing.
  const offered = shown.filter((m) => !m.needs || can(m.needs) || missing.some((p) => m.of?.includes(p.path[0]!)));
  const maker = (kind: Kind) => {
    if (!operate) return null;
    // Lines belong to one firewall.
    if (scope.kind === "shared" && (kind === "sdwan.lines" || !menu.some((m) => m.of?.includes(kind.split(".")[0]!)))) return null;
    const m = shown.find((m) => m.to === makers[kind]);
    return m && <Around value={null}><Docs value={m.doc}>{m.page}</Docs></Around>;
  };
  const place = (path: string[]): Setting | undefined => {
    const { to, kind, at, from } = pageOf(path);
    const m = operate ? shown.find((m) => m.to === to) : undefined;
    // Also where the page shows more to others, only an administrator can change these.
    if (!manage && adminOnly.includes(path[0]!)) return undefined;
    // These settings are only a part of their page.
    const part: Record<string, ReactNode> = { reporting: <ReportSettings />, networkTranslations: <NetworkTranslation />, nat64: <NetworkTranslation /> };
    return m && { page: <Around value={null}><Docs value={m.doc}>{part[path[0]!] ?? m.page}</Docs></Around>, label: m.label, kind, at, from };
  };
  const leave = async () => {
    await take(home.DELETE("/session")).catch(() => {});
    await cache.resetQueries();
  };
  const assistant = usePanel();
  const [conversation, setConversation] = useState("");
  const discuss = (id: string) => {
    setConversation(id);
    assistant.open();
  };
  const { pathname } = useLocation();
  const terminal = usePanel();
  usePageClick(assistant.minimize, terminal.minimize);
  const [finding, setFinding] = useState(false);
  const openFind = useCallback(() => setFinding(true), []);
  const name = scope.kind === "own" ? (status.data?.hostname ?? "Kuvryn Guard") : scope.name;
  const desk = useDesk();
  const go = useNavigate();
  const trail = useTrail();
  const [adding, setAdding] = useState(false);
  // A configuration for several firewalls has no state to show.
  const boards: Place[] = look && scope.kind !== "shared" ? desk.dashboards.map((d) => ({ to: dashboardPage(desk.dashboards, d.id), label: d.name, icon: LayoutDashboard, group: "Dashboards", words: `dashboard overview ${d.cards.map((c) => c.title ?? "").join(" ")}` })) : [];
  const places: Place[] = [...boards];
  const sections: Section[] = [];
  const list = (title: string, page: Section["pages"][number]) => {
    const s = sections.find((x) => x.title === title);
    if (s) s.pages.push(page);
    else sections.push({ title, icon: groups[title] ?? LayoutDashboard, pages: [page] });
  };
  for (const b of boards) list(b.group, b);
  const tabsOf = (item?: string) => (item ? offered.filter((m) => m.item === item) : []);
  let group = "";
  for (const m of menu) {
    group = m.group ?? group;
    if (!offered.includes(m)) continue;
    places.push({ ...m, group: m.item ? `${group} › ${m.item}` : group });
    const tabs = tabsOf(m.item);
    if (!m.item) list(group, m);
    else if (tabs[0] === m) list(group, { to: m.to, label: m.item, icon: items[m.item], tabs: tabs.map((t) => t.to) });
  }
  if (boards.length && sections[0]) sections[0].add = { label: "New dashboard", run: () => setAdding(true) };
  // The first dashboard has a short address, which another one gets when they change places.
  const first = `/dashboards/${desk.dashboards[0]?.id}`;
  const kept = desk.favourites.map((f) => (f === first ? "/" : f));
  const favourites = kept.flatMap((to) => places.find((p) => p.to === to) ?? []);
  if (favourites.length) sections.unshift({ title: "Favourites", icon: Star, pages: favourites });
  const favour = (page: string) =>
    desk.change((d) => {
      const to = page === "/" ? first : page;
      d.favourites = d.favourites.includes(to) ? d.favourites.filter((f) => f !== to) : [...d.favourites, to];
    });
  const labelOf = (path: string) => places.find((p) => p.to === path)?.label ?? menu.find((m) => m.to === path)?.label ?? (path === "/account" ? "Your account" : "the page before");
  const stays = (to: Scope["kind"]) => pathname !== "/account" && (to === "shared" ? menu.some((m) => m.to === pathname && m.share) : true);
  // A view of a page, which the search finds by its own name.
  if (look) places.push({ to: "/policies?view=addresses", label: "NAT", icon: ArrowLeftRight, group: "Policies and objects", words: "address translation nat snat dnat masquerade network translation nat64 dns64 nptv6 netmap prefix ipv6" });
  // Only the search has it. In the bar it is a button.
  if (look) places.push({ to: terminalPage, label: "Terminal", icon: SquareTerminal, group: "Opens over the page", words: "cli console command line shell ssh commands", run: terminal.open });
  return (
    <div className="min-h-dvh md:flex">
      <MainMenu
        sections={sections} name={name} user={user} leave={() => void leave()}
        favourites={kept} onFavourite={desk.loaded && look ? favour : undefined}
        switcher={(slim) => <Switcher name={name} look={look} stays={stays} slim={slim} />}
      />
      <Makers value={maker}>
      <Places value={place}>
      <Asking value={manage && !assistant.shown ? assistant.open : null}>
      <Discussing value={manage ? discuss : null}>
      <div data-page className="flex min-w-0 flex-1 flex-col md:min-h-dvh">
        <Fresh keep={assistant.state !== "closed" || terminal.state !== "closed"} />
        <ScopeBanner />
        {look && (
          <div data-keeps-panels className="sticky top-0 z-20 flex min-h-[var(--bar)] flex-wrap items-center gap-x-4 gap-y-2 border-b border-line bg-panel px-4 py-1.5 md:px-6">
            <div className="flex min-w-0 flex-1 basis-64 items-center gap-2">
              <Trail trail={trail} label={labelOf} />
              <Waiting />
              <SearchButton onOpen={openFind} />
              {manage && (
                <Button aria-label="Assistant" aria-expanded={assistant.shown} onClick={assistant.toggle}>
                  <Sparkles size={15} aria-hidden /> <span className="max-md:hidden">Assistant</span>
                  <Minimized panel={assistant} />
                </Button>
              )}
              <Button aria-label="Terminal" aria-expanded={terminal.shown} onClick={terminal.toggle}>
                <SquareTerminal size={15} aria-hidden /> <span className="max-md:hidden">Terminal</span>
                <Minimized panel={terminal} />
              </Button>
            </div>
            <CommitBar />
          </div>
        )}
        {look && <News />}
        {finding && <Find places={places} recent={trail.recent} onClose={() => setFinding(false)} />}
        {adding && (
          <NameDashboard
            title="New dashboard"
            onClose={() => setAdding(false)}
            onSave={(name) => {
              const id = fresh();
              desk.change((d) => void d.dashboards.push({ id, name, cards: [] }));
              void go(`/dashboards/${id}`);
            }}
          />
        )}
        <main className="mx-auto w-full max-w-[1920px] p-4 md:px-6 md:py-4">
          <WayBack />
          <Pages>
            {shown.map((m) => (
              <Route
                key={m.to}
                path={m.to}
                element={
                  <Docs value={m.doc}>
                    <PageTabs item={m.item} tabs={tabsOf(m.item)} favourites={kept} onFavourite={desk.loaded ? favour : undefined} />
                    {m.of && <Global of={m.of} />}
                    <Around value={{ page: m.to, open: shown.map((x) => x.to) }}>{m.page}</Around>
                  </Docs>
                }
              />
            ))}
            {scope.kind === "own" && <Route path="/account" element={<Account />} />}
            {scope.kind !== "shared" && look && ["/", "/dashboards/:id"].map((p) => <Route key={p} path={p} element={<DashboardPage />} />)}
            {scope.kind === "shared" && look && <Route path="/" element={<Navigate to="/policies" replace />} />}
            {!look && <Route path="/" element={<Account />} />}
            {["/nat", "/network-translation"].map((p) => (
              <Route key={p} path={p} element={<Translation />} />
            ))}
            {["/published", "/policy-routes"].map((p) => (
              <Route key={p} path={p} element={<Navigate to="/policies" replace />} />
            ))}
            <Route path="/assistant-settings" element={<Navigate to="/assistant" replace />} />
            <Route path="/alerts" element={<Navigate to="/notifications" replace />} />
            {/* The screens of Fast LLM Proxy were here. */}
            <Route path="/ai-gateway/*" element={<Navigate to="/ai-usage" replace />} />
            <Route path="*" element={<PageHead title="Page not found" about="Choose a page from the menu." />} />
          </Pages>
        </main>
        {terminal.state !== "closed" && look && <TerminalPanel panel={terminal} beside={assistant.shown} />}
      </div>
      {assistant.state !== "closed" && manage && <AssistantPanel panel={assistant} page={labelOf(pathname)} chosen={conversation} choose={setConversation} />}
      </Discussing>
      </Asking>
      </Places>
      </Makers>
    </div>
  );
}

function App() {
  const session = useSession();
  const { look } = useRights();
  const { pathname } = useLocation();
  if (session.isPending) return null;
  if (!session.data) {
    keepConsent();
    return <SignIn />;
  }
  if (session.data.needsTwoFactor) {
    return (
      <main className="mx-auto max-w-xl space-y-5 p-5 md:p-8">
        <PageHead title="Set up your second factor" about="This firewall asks everyone with a password for a second factor." />
        <TwoFactor on={false} onDone={() => void cache.resetQueries()} />
        <Button look="quiet" onClick={() => void take(home.DELETE("/session")).finally(() => cache.resetQueries())}>
          <LogOut size={16} /> Sign out
        </Button>
      </main>
    );
  }
  if (backToConsent()) return null;
  if (pathname === consentPage) return <Consent />;
  if (pathname === terminalPage && look) return <TerminalWindow />;
  return <Shell user={session.data.username} />;
}

const cache: QueryClient = new QueryClient({
  defaultOptions: { queries: { retry: 1 } },
  queryCache: new QueryCache({
    // An ended session leads back to the sign-in page. Who is there already keeps what they typed.
    onError: (e, q) => {
      if (e instanceof ApiError && e.status === 401 && q.queryKey[0] !== "session" && cache.getQueryData(["session"])) cache.resetQueries({ queryKey: ["session"] });
      // The role changed, or a second factor became necessary.
      if (e instanceof ApiError && e.status === 403) void cache.invalidateQueries({ queryKey: ["session"] });
    },
  }),
});

applyTheme();

createRoot(document.getElementById("root") as HTMLElement).render(
  <StrictMode>
    <QueryClientProvider client={cache}>
      <BrowserRouter>
        <Pages>
          <Route path="/certificate" element={<InstallCertificate />} />
          <Route path="*" element={<App />} />
        </Pages>
      </BrowserRouter>
    </QueryClientProvider>
  </StrictMode>,
);
