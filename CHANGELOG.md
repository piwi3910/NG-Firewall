# Changelog

What is new in each version, newest first. A firewall shows this after an update, and `show changelog` prints it.
Before a release, `packaging/changelog.py VERSION` adds its part; make the text better by hand. The build adds
what is missing.

## [0.6.0](https://github.com/azrtydxb/Kuvryn-Guard/releases/tag/0.6.0), 2027-01-02

Quarantine gets rules that decide which events cut a device off, for how long and whether you approve it first. Domain lists are objects that the proxy, web filters, DNS filter, SSL inspection and malware scanning share. Containers and virtual machines can use USB and Bluetooth devices of the firewall and keep their disks on a NAS. Bridges speak RSTP, so that a loop no longer stops the network, and the other boot partition can be brought up to date at any time.

Good to know. Turning quarantine on for the first time adds starter rules to the draft, and `set quarantine reason` became `set quarantine rule NAME trigger`. Existing bridges stay without a spanning tree until you turn it on, and new ones made in the web interface get RSTP. Storage profiles were tested with storage servers in a lab, not yet with a real NAS.

- Quarantine rules with thresholds, approval, overrides, a preview and a history ([#283](https://github.com/azrtydxb/Kuvryn-Guard/pull/283))
- Domain lists as objects, for the proxy, web filters, DNS filtering, SSL inspection and malware scanning ([#285](https://github.com/azrtydxb/Kuvryn-Guard/pull/285))
- USB and Bluetooth devices for containers and virtual machines ([#274](https://github.com/azrtydxb/Kuvryn-Guard/pull/274))
- Storage profiles: disks of containers, apps and virtual machines on a NAS with NFS, SMB, iSCSI, NVMe over TCP or TrueNAS ([#278](https://github.com/azrtydxb/Kuvryn-Guard/pull/278))
- RSTP and STP on bridges, with BPDU guard, root guard and the state of each port ([#246](https://github.com/azrtydxb/Kuvryn-Guard/pull/246))
- Synchronize the other boot partition with the running version at any time ([#271](https://github.com/azrtydxb/Kuvryn-Guard/pull/271))
- The log says what the cleanup of deleted containers and virtual machines freed ([#287](https://github.com/azrtydxb/Kuvryn-Guard/pull/287))
- No false warnings about services open to the internet when only the settings of a network card change ([#290](https://github.com/azrtydxb/Kuvryn-Guard/pull/290))
- Docs: UniFi OS Server replaces the older UniFi Network app ([#289](https://github.com/azrtydxb/Kuvryn-Guard/pull/289))

## [0.5.0](https://github.com/azrtydxb/Kuvryn-Guard/releases/tag/0.5.0), 2027-01-02

The web interface and the API get a port of their own, 4443, so that 80 and 443 are free for published services, the SSL VPN portal and OpenVPN. Each threat feed has its own action, direction and zones, single addresses and domains can be allowed or blocked with a reason and an end, and a lookup tells which feed has an address. SD-WAN steers traffic by traffic tags and traffic shapers and keeps its priority in the tunnels between sites. The page Hardware shows what the network cards and processor accelerate, and each port has settings for MTU, flow control and XDP.

Good to know. Port 443 keeps leading to the web interface as long as nothing is published there, and policies for port 443 of the firewall count for the new port too. A firewall that uses 4443 for something else keeps the web interface on 443. Latency trouble shorter than 10 minutes is no longer an incident.

- The web interface and API have a port of their own, 4443, and 443 redirects there while nothing else uses it ([#245](https://github.com/azrtydxb/Kuvryn-Guard/pull/245))
- Threat feeds with an action, direction and zones of their own, overrides with an end date, and indicator lookup ([#280](https://github.com/azrtydxb/Kuvryn-Guard/pull/280))
- SD-WAN steering rules with traffic tags and traffic shapers, and QoS in the tunnels between sites ([#268](https://github.com/azrtydxb/Kuvryn-Guard/pull/268))
- Hardware acceleration, flow control, jumbo frames and XDP per port, and a low-latency power profile ([#239](https://github.com/azrtydxb/Kuvryn-Guard/pull/239))
- File types as objects, and web filters, applications and file types in the proxy ([#273](https://github.com/azrtydxb/Kuvryn-Guard/pull/273))
- Latency incidents with fewer false alarms and more real deviations ([#279](https://github.com/azrtydxb/Kuvryn-Guard/pull/279))
- An incident names the commit that caused it, not an older one ([#284](https://github.com/azrtydxb/Kuvryn-Guard/pull/284))

## [0.4.1](https://github.com/azrtydxb/Kuvryn-Guard/releases/tag/0.4.1), 2027-01-02

The firewall looks for incidents by itself: it notices measurements and log messages that are not as usual, puts what belongs together in one incident and names the probable cause. The threat center shows what every protection found in one live feed. Live traffic is a flow diagram from device to application to destination. The SSL VPN portal opens Windows computers with RDP, files and terminals in the browser. ZeroTier, Headscale, Pangolin and ngrok join the tunnels. IPAM and the address objects are one, the honeypot shows who came and what they tried, and DHCP can send any option and boot devices over the network.

Good to know. Incident detection is off after this update until you turn it on under Alerts and automation. Load balancers that reach their servers without encryption now show as a finding, so the score of Security posture can drop a little. Some settings moved to the page where they belong, and the search finds them under their old and new names. The package is about 65 MB larger, mostly because of Pangolin's connector.

- Incidents: live detection with the probable cause, and root cause analysis by the assistant ([#259](https://github.com/azrtydxb/Kuvryn-Guard/pull/259))
- Threat center: a live feed of all threats, and more free and paid sources for lists and signatures ([#266](https://github.com/azrtydxb/Kuvryn-Guard/pull/266))
- SSL VPN portal with remote desktop (RDP), files and shared terminals, and browser sign-in for SSH ([#258](https://github.com/azrtydxb/Kuvryn-Guard/pull/258))
- Connect with ZeroTier and Headscale, publish with Pangolin and ngrok ([#251](https://github.com/azrtydxb/Kuvryn-Guard/pull/251))
- Live traffic as a flow diagram from device to application to destination ([#256](https://github.com/azrtydxb/Kuvryn-Guard/pull/256))
- Design the login page of the captive portal by dragging blocks, with four templates ([#272](https://github.com/azrtydxb/Kuvryn-Guard/pull/272))
- Tenant restrictions per cloud service, each with its own switch and exceptions ([#269](https://github.com/azrtydxb/Kuvryn-Guard/pull/269))
- Honeypot: see who connected and what they tried, and block them with a policy ([#263](https://github.com/azrtydxb/Kuvryn-Guard/pull/263))
- IPAM is part of the address objects, and existing objects can be imported into it ([#264](https://github.com/azrtydxb/Kuvryn-Guard/pull/264))
- Live routing table first, apart from the configured routes, and its cards on every dashboard ([#261](https://github.com/azrtydxb/Kuvryn-Guard/pull/261))
- Any DHCP option, and network boot with a TFTP server ([#252](https://github.com/azrtydxb/Kuvryn-Guard/pull/252))
- Remote RADIUS servers as an alternative to the built-in one, with failover and a test ([#250](https://github.com/azrtydxb/Kuvryn-Guard/pull/250))
- Deleting a virtual machine or app can delete its data too, and orphaned volumes are listed ([#248](https://github.com/azrtydxb/Kuvryn-Guard/pull/248))
- A name is suggested wherever one is entered, also inside dialogs ([#270](https://github.com/azrtydxb/Kuvryn-Guard/pull/270))
- Warnings when backend servers, and screens with VNC on the SSL VPN portal, are reached without encryption ([#257](https://github.com/azrtydxb/Kuvryn-Guard/pull/257))
- Bufferbloat control (SQM) is under Traffic shaping and in the dialog of the interface ([#254](https://github.com/azrtydxb/Kuvryn-Guard/pull/254))
- DNS query tracing, traffic recommendations, external URL and Diagnostics are on the pages where they belong ([#265](https://github.com/azrtydxb/Kuvryn-Guard/pull/265))
- Add buttons say what they add, such as Add VPN server ([#262](https://github.com/azrtydxb/Kuvryn-Guard/pull/262))
- Complete help for load balancers, reverse proxies, containers and clusters ([#255](https://github.com/azrtydxb/Kuvryn-Guard/pull/255))
- Containers get shared memory in line with their memory limit ([#267](https://github.com/azrtydxb/Kuvryn-Guard/pull/267))
- The operator test waits until the website answers ([#260](https://github.com/azrtydxb/Kuvryn-Guard/pull/260))

## [0.4.0](https://github.com/azrtydxb/Kuvryn-Guard/releases/tag/0.4.0), 2027-01-02

The reverse proxy and the load balancer can do what people know from nginx and HAProxy: routes by host name and path, SNI, TLS passthrough, client certificates, HTTP/3, a cache, health checks, and live status of each frontend, backend and server. Both can follow the services and Ingresses of a Kubernetes cluster. Programs and AI agents can work with the firewall through API keys with limits, and through an MCP server that is off until you switch it on. A key can be limited to asking for changes, which a person then commits. Files for Docker Compose, Kubernetes and Helm can be imported. The SSH bastion plays recordings, shows sessions live and can ask for approval first. Pages have diagrams that show how a feature works, more help behind each question mark, and the network map can be dragged and zoomed.

Two things to know. The web interface, the API and the page for guests no longer accept old TLS 1.2 ciphers with AES-CBC, so very old clients cannot connect any more. OpenWrt devices that are linked need the new file kuvryn-guard.json from the documentation before their interfaces can be switched from here.

- Reverse proxy with routes, SNI, TLS passthrough, client certificates, HTTP/3, headers, limits and cache ([#220](https://github.com/azrtydxb/Kuvryn-Guard/pull/220))
- Load balancer with the features of HAProxy, live status, cards and a report ([#232](https://github.com/azrtydxb/Kuvryn-Guard/pull/232))
- Load balancers and the reverse proxy follow Kubernetes services, Ingresses and certificates ([#230](https://github.com/azrtydxb/Kuvryn-Guard/pull/230))
- API keys with limits, change requests and an MCP server ([#236](https://github.com/azrtydxb/Kuvryn-Guard/pull/236))
- Import Docker Compose files, Kubernetes manifests and Helm charts ([#234](https://github.com/azrtydxb/Kuvryn-Guard/pull/234))
- SSH bastion: play and watch sessions, approval, time ranges, certificates and a log of copied files ([#247](https://github.com/azrtydxb/Kuvryn-Guard/pull/247))
- Enable and disable interfaces of linked devices, and reboot them, also by the watchdog and schedules ([#240](https://github.com/azrtydxb/Kuvryn-Guard/pull/240))
- Diagrams on pages show how each feature works ([#243](https://github.com/azrtydxb/Kuvryn-Guard/pull/243))
- Comprehensive technical help behind the question marks ([#238](https://github.com/azrtydxb/Kuvryn-Guard/pull/238))
- Move the network map by dragging, and zoom it ([#244](https://github.com/azrtydxb/Kuvryn-Guard/pull/244))
- Warnings for weak encryption, and only strong TLS for the web interface ([#242](https://github.com/azrtydxb/Kuvryn-Guard/pull/242))
- Commands, OpenVPN settings and guide texts that were missing ([#241](https://github.com/azrtydxb/Kuvryn-Guard/pull/241))
- Ready-made image of the Kubernetes operator with each release ([#249](https://github.com/azrtydxb/Kuvryn-Guard/pull/249))
- Fix: after an update with a restart, the watchdog reported a start that nobody asked for ([#253](https://github.com/azrtydxb/Kuvryn-Guard/pull/253))

## [0.3.3](https://github.com/azrtydxb/Kuvryn-Guard/releases/tag/0.3.3), 2027-01-02

The web interface is denser: all pages have one layout with less scrolling, and buttons, switches and fields have one height. It uses the usual technical terms. Explanations are behind a question mark, which also opens with F1 and links to the documentation. The page Policies has a map of the zones that shows what is allowed between them. The light theme is the default, and you can still choose the dark one. System > API documents every request, and you can send them from there.

- One dense layout for all pages ([#222](https://github.com/azrtydxb/Kuvryn-Guard/pull/222))
- Policies page with a map of zones, colours and icons ([#226](https://github.com/azrtydxb/Kuvryn-Guard/pull/226))
- Explanations behind a question mark, with links into the documentation ([#229](https://github.com/azrtydxb/Kuvryn-Guard/pull/229))
- Technical terms instead of plain descriptions in the web interface ([#233](https://github.com/azrtydxb/Kuvryn-Guard/pull/233))
- Usual words on buttons, such as Refresh and Import ([#225](https://github.com/azrtydxb/Kuvryn-Guard/pull/225))
- API documentation in the web interface, with requests you can send ([#231](https://github.com/azrtydxb/Kuvryn-Guard/pull/231))
- Light theme by default ([#227](https://github.com/azrtydxb/Kuvryn-Guard/pull/227))
- Give controls next to each other the same height ([#228](https://github.com/azrtydxb/Kuvryn-Guard/pull/228))
- Show whose logos are in the app catalogue ([#221](https://github.com/azrtydxb/Kuvryn-Guard/pull/221))

## [0.3.2](https://github.com/azrtydxb/Kuvryn-Guard/releases/tag/0.3.2), 2027-01-02

The network map opens a switch or an access point with a plus and shows the devices on it. Live traffic has room for the connections, lists devices on a shared port, and hides what the firewall says to itself until you switch it on. The pages of the web interface have shorter texts and fewer headers. The assistant lies over the page instead of making it narrower, and a click on the page puts it away. The add-on for Splunk knows the entries again.

- Show the devices of each switch and access point on the map ([#218](https://github.com/azrtydxb/Kuvryn-Guard/pull/218))
- Live traffic: room for connections, devices on a shared port, own connections hidden ([#217](https://github.com/azrtydxb/Kuvryn-Guard/pull/217))
- Shorter texts and fewer headers in the web interface ([#219](https://github.com/azrtydxb/Kuvryn-Guard/pull/219))
- The assistant lies over the page, and a click on the page minimizes it and the terminal ([#223](https://github.com/azrtydxb/Kuvryn-Guard/pull/223))
- Fix: the Splunk add-on did not recognise entries after the change of names ([#216](https://github.com/azrtydxb/Kuvryn-Guard/pull/216))

## [0.3.1](https://github.com/azrtydxb/Kuvryn-Guard/releases/tag/0.3.1), 2027-01-02

The firewall has a new home on GitHub, azrtydxb/Kuvryn-Guard, and its docs moved along. Updates come from there. After a restart of the firewall, there is no false alarm any more that a virtual machine does not work. New UniFi OS Server machines download their installer only once.

- Move links and updates to azrtydxb/Kuvryn-Guard ([#214](https://github.com/azrtydxb/Kuvryn-Guard/pull/214))

## [0.3.0](https://github.com/piwi3910/NG-Firewall/releases/tag/0.3.0), 2027-01-02

The programs, services and folders of the firewall now have the name kvguard. This update needs a restart. The command ngfw and your API tokens go on working, and you can go back to the version before.

- Name programs, services and folders kvguard ([#202](https://github.com/piwi3910/NG-Firewall/pull/202))

## [0.2.18](https://github.com/piwi3910/NG-Firewall/releases/tag/0.2.18), 2027-01-02

OpenVPN, as a server for your users and as a client to a provider or another office. The server asks for a password and a second factor and gives each user a file for their device. The client reads the .ovpn file of a provider. The logo is smaller, and in the menu it stands beside the name of the firewall.

- Add OpenVPN as server and client, with .ovpn files ([#208](https://github.com/piwi3910/NG-Firewall/pull/208))

## [0.2.17](https://github.com/piwi3910/NG-Firewall/releases/tag/0.2.17), 2027-01-02

Users can have a portal of their own, over SSL, with the websites and services that are open to them. It asks for a second factor and never shows the firewall itself. DNS keeps answering while changes are applied. The pages for static routes, routing protocols and VRFs show the routes that are in use now, and so does show routes on the command line. The DNS filter answers from the address that was asked, also on a port with more than one.

- Keep DNS running during changes ([#197](https://github.com/piwi3910/NG-Firewall/pull/197))
- Add an SSL VPN portal for users ([#205](https://github.com/piwi3910/NG-Firewall/pull/205))
- Show the routing table on all routing pages and as a dashboard card ([#209](https://github.com/piwi3910/NG-Firewall/pull/209))

## [0.2.16](https://github.com/piwi3910/NG-Firewall/releases/tag/0.2.16), 2027-01-01

DNS answers again on a port with more than one address. Before, devices could get the answer from the wrong port and refuse it. The parts of a policy have their usual technical names, and a policy can name a reverse proxy, a web application firewall or a load balancer. VPN servers and VPN clients have a page each. DNS filtering and the AI gateway are under Protection. Interfaces show which network card they are. Apps and virtual machines get newer versions without an update of the firewall.

- Technical names in policies, and Port forward apart from Load balancer ([#198](https://github.com/piwi3910/NG-Firewall/pull/198))
- Reverse proxy, WAF and load balancer as parts of a policy, with their objects beside the policies ([#199](https://github.com/piwi3910/NG-Firewall/pull/199))
- Move DNS filtering and the AI gateway under Protection, as tabs ([#201](https://github.com/piwi3910/NG-Firewall/pull/201))
- Split VPN into servers and clients, and move Tailscale and Cloudflare to the interfaces ([#203](https://github.com/piwi3910/NG-Firewall/pull/203))
- Show which network card each interface is, such as Intel I226-V ([#204](https://github.com/piwi3910/NG-Firewall/pull/204))
- Apps and virtual machines get newer versions without a firewall update ([#206](https://github.com/piwi3910/NG-Firewall/pull/206))
- Fix: a restore of the only virtual machine could leave it off ([#207](https://github.com/piwi3910/NG-Firewall/pull/207))

## [0.2.15](https://github.com/piwi3910/NG-Firewall/releases/tag/0.2.15), 2027-01-01

The Kuvryn Guard logo is everywhere. Virtual machines, containers and pods have backups of their own, with times and places to keep them, under Apps and modules. The app catalogue says what is a container and what a virtual machine. A download for a virtual machine tries again by itself. On the command line, kvguard works beside ngfw.

- Type kvguard on the command line, ngfw goes on working ([#188](https://github.com/piwi3910/NG-Firewall/pull/188))
- Back up virtual machines, containers and pods with Velero ([#189](https://github.com/piwi3910/NG-Firewall/pull/189))
- Test that the sign-in page asks only for what needs no sign-in ([#191](https://github.com/piwi3910/NG-Firewall/pull/191))
- Docs: new front page for enterprise, homelab and home ([#192](https://github.com/piwi3910/NG-Firewall/pull/192))
- Tell virtual machines from containers in the app catalogue, and retry their downloads ([#194](https://github.com/piwi3910/NG-Firewall/pull/194))
- Show the real Kuvryn Guard logo everywhere ([#195](https://github.com/piwi3910/NG-Firewall/pull/195))

## [0.2.14](https://github.com/piwi3910/NG-Firewall/releases/tag/0.2.14), 2027-01-01

The sign-in page keeps what you type. It could start over again and again before, with empty fields. The log shows what every service did, such as DHCP and VPN. The firewall can follow a PTP server and be one, with time stamps in the network card where it can. The proxy passes on the answer of a server that closes early.

- Show what every service does in the log ([#185](https://github.com/piwi3910/NG-Firewall/pull/185))
- PTP client and server, with time stamps in hardware where the network card can ([#186](https://github.com/piwi3910/NG-Firewall/pull/186))
- Docs match the web interface again, with more pictures ([#190](https://github.com/piwi3910/NG-Firewall/pull/190))

## [0.2.13](https://github.com/piwi3910/NG-Firewall/releases/tag/0.2.13), 2027-01-01

The firewall is called Kuvryn Guard now. Interfaces, routes, DHCP servers and most other entries can be turned off without deleting them, also by schedules, monitors and the watchdog. The network map shows switches, access points and the cables between them. The menu is clearer: IPAM, Speedtest, Load balancer, Proxy, UPS and Network integrations have new names, the reverse proxy stands next to its web application firewall, and all address translation is under Policies. A UPS with its own network card works too.

- Rename the page Switches and Wi-Fi to Network integrations ([#176](https://github.com/piwi3910/NG-Firewall/pull/176))
- Find the reverse proxy and its web application firewall in one place ([#178](https://github.com/piwi3910/NG-Firewall/pull/178))
- Bring all address translation under Policies ([#179](https://github.com/piwi3910/NG-Firewall/pull/179))
- Clearer names and places in the menu, such as IPAM, Speedtest, Load balancer and UPS ([#180](https://github.com/piwi3910/NG-Firewall/pull/180))
- Turn interfaces, routes and everything else off without deleting them ([#181](https://github.com/piwi3910/NG-Firewall/pull/181))
- Watch a UPS with its own network card over SNMP ([#182](https://github.com/piwi3910/NG-Firewall/pull/182))
- Call the product Kuvryn Guard, with its logo ([#183](https://github.com/piwi3910/NG-Firewall/pull/183))
- Show the whole network on the map, from LLDP and linked controllers ([#184](https://github.com/piwi3910/NG-Firewall/pull/184))

## [0.2.12](https://github.com/piwi3910/NG-Firewall/releases/tag/0.2.12), 2027-01-01

Virtual machines join any network as a device of their own, and UniFi OS Server opens at its plain address. Deleting a machine, container or app also takes away what was only there for it. Before you use an address, the firewall asks the network whether a device already has it, and it offers free addresses behind another router too. Well-known networks such as private-networks and public-dns are ready to use in policies. Each protection page has a link to its log, and the log one back.

- Warn about addresses that a device on the network already uses ([#170](https://github.com/piwi3910/NG-Firewall/pull/170))
- Accept updates and connections under the next name of the product ([#171](https://github.com/piwi3910/NG-Firewall/pull/171))
- Give virtual machines their whole address, and clean up after them ([#172](https://github.com/piwi3910/NG-Firewall/pull/172))
- Ready-made address objects for private networks and other well-known ones ([#173](https://github.com/piwi3910/NG-Firewall/pull/173))
- Offer free addresses in networks behind another router ([#174](https://github.com/piwi3910/NG-Firewall/pull/174))
- Jump between protection settings and their log ([#175](https://github.com/piwi3910/NG-Firewall/pull/175))

## [0.2.11](https://github.com/piwi3910/NG-Firewall/releases/tag/0.2.11), 2027-01-01

All dropdowns look the same and can be searched, and those with interfaces show the zone and whether a cable is connected. New policies, objects and other entries get a suggested name.

- Give all dropdowns the same look, and show zone and link of interfaces in them ([#167](https://github.com/piwi3910/NG-Firewall/pull/167))
- Suggest a name for new policies and objects ([#168](https://github.com/piwi3910/NG-Firewall/pull/168))

## [0.2.10](https://github.com/piwi3910/NG-Firewall/releases/tag/0.2.10), 2027-01-01

After an update, everybody who signs in sees once what is new, with links to the changes. That includes our own programs for DNS filtering and AI services. The command line shows what modules, containers and virtual machines use at the first look too.

- Show what is new after an update, with links to the changes ([#165](https://github.com/piwi3910/NG-Firewall/pull/165))

## [0.2.9](https://github.com/piwi3910/NG-Firewall/releases/tag/0.2.9), 2027-01-01

Virtual machines run on the firewall, and Ubuntu, Debian, Home Assistant OS, UniFi OS Server and others are in the list of apps. Dynamic DNS knows 97 services by name. The AI gateway has routing rules, classes of prompts and tool servers.

- Run virtual machines with KubeVirt ([#157](https://github.com/piwi3910/NG-Firewall/pull/157))
- AI gateway: routing rules, prompt classes and tool servers ([#158](https://github.com/piwi3910/NG-Firewall/pull/158))
- List every common dynamic DNS service by its own name ([#160](https://github.com/piwi3910/NG-Firewall/pull/160))

## [0.2.8](https://github.com/piwi3910/NG-Firewall/releases/tag/0.2.8), 2027-01-01

All certificates are in one place, and each service chooses its own. Devices can use a proxy for web, SOCKS and FTP with the same policies. Traffic shaping defines bandwidths, and policies apply them; speed limits per device become such policies by themselves. A watchdog with your own rules restarts an interface, a container, a module or the firewall when something stops answering. Ports show whether they are copper, SFP or Wi-Fi. All connections of a device end when it goes into quarantine.

- Add a watchdog with rules that repair what stopped ([#148](https://github.com/piwi3910/NG-Firewall/pull/148))
- One place for all certificates, and each service chooses its own ([#149](https://github.com/piwi3910/NG-Firewall/pull/149))
- Filtering proxy for devices: HTTP, HTTPS, SOCKS and FTP ([#150](https://github.com/piwi3910/NG-Firewall/pull/150))
- Traffic shaping has only objects, and policies apply them ([#159](https://github.com/piwi3910/NG-Firewall/pull/159))
- Show copper, SFP and Wi-Fi ports with their own icons ([#162](https://github.com/piwi3910/NG-Firewall/pull/162))

## [0.2.7](https://github.com/piwi3910/NG-Firewall/releases/tag/0.2.7), 2027-01-01

DNS filtering and the AI gateway have pages of their own. Names can be changed everywhere, also where they are used. Apps and containers can use the address plan, the load balancer and the proxy. Time ranges know days of the month and dates, and everything with times can use them. Conversations with the assistant survive a restart.

Versions before this one cannot read its configuration once something was committed. Going back to one of them brings back the configuration from before that.

- Link everything by uuid, so a new name works everywhere ([#133](https://github.com/piwi3910/NG-Firewall/pull/133))
- Pods, addresses from the plan, our load balancer and proxy for apps and Kubernetes files ([#142](https://github.com/piwi3910/NG-Firewall/pull/142))
- Pages of our own for DNS filtering and the AI gateway ([#143](https://github.com/piwi3910/NG-Firewall/pull/143))
- Keep conversations with the assistant over a restart ([#151](https://github.com/piwi3910/NG-Firewall/pull/151))
- Time ranges by month and by date, for updates and everything else with times ([#153](https://github.com/piwi3910/NG-Firewall/pull/153))

## [0.2.6](https://github.com/piwi3910/NG-Firewall/releases/tag/0.2.6), 2027-01-01

Copies of the configuration can go to FTP, FTPS, SMB, NFS, Google Drive, OneDrive and Dropbox. Searches in the log, reports, live traffic and the audit record take and, or, not and brackets, and every list can be sorted.

- Store backups on FTP, SMB, NFS and in cloud drives ([#144](https://github.com/piwi3910/NG-Firewall/pull/144))
- Filter and sort every log, report and live traffic ([#152](https://github.com/piwi3910/NG-Firewall/pull/152))

## [0.2.5](https://github.com/piwi3910/NG-Firewall/releases/tag/0.2.5), 2027-01-01

Dashboards of your own, a new menu, a switcher between firewalls, and changes right in the policy list. A terminal with the command line in the web interface. Address fields know your networks and the address plan. The assistant can propose every setting. The security check knows a firewall behind another router.

- Dashboards, a new menu, a firewall switcher and changes in the policy list ([#136](https://github.com/piwi3910/NG-Firewall/pull/136))
- Open the command line in a terminal of the web interface ([#137](https://github.com/piwi3910/NG-Firewall/pull/137))
- Address fields that know the networks and the address plan ([#145](https://github.com/piwi3910/NG-Firewall/pull/145))
- Assistant proposes any change, and the security check knows a firewall behind a router ([#146](https://github.com/piwi3910/NG-Firewall/pull/146))

## [0.2.4](https://github.com/piwi3910/NG-Firewall/releases/tag/0.2.4), 2027-01-01

The assistant goes on when a model server cuts off an answer. A model on the own network has no daily limit. Open pages notice an update. Fields and checkboxes line up, and "Used in" opens each place. Apps can be at the address of the firewall. A UniFi API key is enough.

- Show which version of a module is newer ([#130](https://github.com/piwi3910/NG-Firewall/pull/130))
- Assistant goes on after a cut-off answer, open pages notice updates, settings line up ([#131](https://github.com/piwi3910/NG-Firewall/pull/131))
- Open the places where something is used, and return ([#132](https://github.com/piwi3910/NG-Firewall/pull/132))
- No daily limit by default for a model on the own network ([#135](https://github.com/piwi3910/NG-Firewall/pull/135))
- Let an app be at the address of the firewall, or at one of its own ([#138](https://github.com/piwi3910/NG-Firewall/pull/138))
- Web interface: fields that line up, and delete and save only what is still there ([#139](https://github.com/piwi3910/NG-Firewall/pull/139))
- Keep the daily limit of the assistant for the AI gateway ([#140](https://github.com/piwi3910/NG-Firewall/pull/140))
- UniFi: let the API key do everything where the console allows it ([#141](https://github.com/piwi3910/NG-Firewall/pull/141))

## [0.2.3](https://github.com/piwi3910/NG-Firewall/releases/tag/0.2.3), 2027-01-01

Harden sign-in, requests, names and services

Security: guesses of a password sent at the same time count towards the limit, requests of strangers are refused before they take memory, and names from the network can't control the terminal of the command line.

Thirteen services have tighter limits on what they may do, and libraries of others are newer. Names of zones, devices and time ranges allow only letters, digits, dashes and underscores. Kubernetes no longer changes the connection limit of the firewall. The version of the base OS shows the day of its newest package. The Wi-Fi page asks for a country first, when the card waits for one.

- Harden the firewall and look for weaknesses automatically ([#119](https://github.com/piwi3910/NG-Firewall/pull/119))
- Keep the connection limit, show Debian's updates, ask for a Wi-Fi country ([#120](https://github.com/piwi3910/NG-Firewall/pull/120))
- Tell when a Wi-Fi card only waits for a country ([#121](https://github.com/piwi3910/NG-Firewall/pull/121))
- Harden sign-in, requests, names and services ([#122](https://github.com/piwi3910/NG-Firewall/pull/122))
- Use the newer SFTP library for copies elsewhere ([#123](https://github.com/piwi3910/NG-Firewall/pull/123))

## [0.2.2](https://github.com/piwi3910/NG-Firewall/releases/tag/0.2.2), 2027-01-01

Web filters, malware scanning, Wi-Fi, and an assistant for any AI service

Policies can choose which kinds of websites they allow, and have downloads scanned for malware. A Wi-Fi card can be an access point, a client, or both. The assistant works with any OpenAI-compatible service, also in your own network, and opens as a panel on every page. All screens of the DNS filter Nexora are there, with zones, response policies, transfer keys and trust anchors. The firewall offers only what its hardware can do. Log entries about malware name their policy, and answers after large uploads are no longer cut off in opened connections.

- Scan downloads for malware ([#88](https://github.com/piwi3910/NG-Firewall/pull/88))
- Web filters in policies: which websites they allow ([#107](https://github.com/piwi3910/NG-Firewall/pull/107))
- Use a Wi-Fi card as an access point, a client, or both ([#109](https://github.com/piwi3910/NG-Firewall/pull/109))
- Open all of Nexora's settings on the DNS page ([#110](https://github.com/piwi3910/NG-Firewall/pull/110))
- Offer only what the hardware can do ([#111](https://github.com/piwi3910/NG-Firewall/pull/111))
- Assistant: any OpenAI-compatible service, in a panel on every page ([#113](https://github.com/piwi3910/NG-Firewall/pull/113))
- Tell about a new version only once ([#115](https://github.com/piwi3910/NG-Firewall/pull/115))
- Call the sensor of a Wi-Fi card by its name ([#116](https://github.com/piwi3910/NG-Firewall/pull/116))
- Name the policy also for malware in small files ([#117](https://github.com/piwi3910/NG-Firewall/pull/117))
- Do not cut off answers to uploads ([#118](https://github.com/piwi3910/NG-Firewall/pull/118))

## [0.2.1](https://github.com/piwi3910/NG-Firewall/releases/tag/0.2.1), 2027-01-01

One list for all policies, sign-in for visitors, an AI gateway

Access, address translation, routing, publishing and checks are now parts of one policy, on one page. The configuration file changes its format once, by itself; going back to an earlier version brings the old file back. Visitors can sign in at the firewall before they reach a published service. Requests to AI services can go through a gateway of the firewall. Policies can limit bandwidth, set priority, and stop floods and port scans of single senders. A security check gives a score and advice. Debian, modules and containers can be updated apart from the firewall. A PPPoE line gets its IPv6 route in all setups. The hardware page says why fans are missing. This version includes everything of 0.2.0, which was not published.

- One list of policies for NAT, routes and published services ([#74](https://github.com/piwi3910/NG-Firewall/pull/74))
- Ask visitors to sign in before a published service ([#84](https://github.com/piwi3910/NG-Firewall/pull/84))
- Limit bandwidth and set priority in policies ([#86](https://github.com/piwi3910/NG-Firewall/pull/86))
- Add an AI gateway, take API calls to it on their way, and allow only company accounts ([#89](https://github.com/piwi3910/NG-Firewall/pull/89))
- Update the base OS, modules and containers separately ([#99](https://github.com/piwi3910/NG-Firewall/pull/99))
- Update Fast LLM Proxy as a module of its own ([#103](https://github.com/piwi3910/NG-Firewall/pull/103))
- Choose the AI gateway and company accounts in the policy dialog ([#104](https://github.com/piwi3910/NG-Firewall/pull/104))
- Limit each sender in a policy, against floods and port scans ([#105](https://github.com/piwi3910/NG-Firewall/pull/105))
- Add a security check with a score, and advice on policies ([#106](https://github.com/piwi3910/NG-Firewall/pull/106))
- Say why fans are missing, and show the right temperature of a drive ([#108](https://github.com/piwi3910/NG-Firewall/pull/108))

## [0.1.5](https://github.com/piwi3910/NG-Firewall/releases/tag/0.1.5), 2026-12-31

Updates without a restart, switches and access points

An update that changes only the firewall's own programs now goes into the running system: traffic, connections and tunnels go on. If something does not work afterwards, the version before comes back by itself. Switches and access points of UniFi, Omada, MikroTik and others appear with their ports and the devices behind them. The list of recent alerts stays when the firewall starts again. This version includes everything of 0.1.4, which was not published.

- Connect switches and access points: UniFi, Omada, MikroTik, OpenWrt, SONiC, Meraki, Nebula and others ([#90](https://github.com/piwi3910/NG-Firewall/pull/90))
- Install updates without a restart when only our own programs change ([#92](https://github.com/piwi3910/NG-Firewall/pull/92))
- Notice unusual behaviour of devices ([#95](https://github.com/piwi3910/NG-Firewall/pull/95))
- Keep recent alerts after a restart ([#101](https://github.com/piwi3910/NG-Firewall/pull/101))

## [0.1.3](https://github.com/piwi3910/NG-Firewall/releases/tag/0.1.3), 2026-12-31

Speed test, history of the internet line and hardware health

Speed test and outages of internet lines, sensors, drive health and network cards, alerts on suspicious DNS and on unusual behaviour of a device.

- Find devices that hide data in DNS or try random names ([#83](https://github.com/piwi3910/NG-Firewall/pull/83))
- Add a speed test with history, and watch the delay and outages of internet lines ([#93](https://github.com/piwi3910/NG-Firewall/pull/93))
- Show the health of the hardware: sensors, drives, memory and network cards ([#94](https://github.com/piwi3910/NG-Firewall/pull/94))
- Notice at once that a time receiver was unplugged ([#96](https://github.com/piwi3910/NG-Firewall/pull/96))

## [0.1.2](https://github.com/piwi3910/NG-Firewall/releases/tag/0.1.2), 2026-12-31

Reports, notifications, quarantine and a map of your devices

Reports and policies made from the live log, notification rules with many channels, copies of the configuration elsewhere, quarantine and decoys, SSL inspection in more modes, devices recognised by themselves with a network map, update channels and set times, a time server, post-quantum VPN, and log formats for SIEM products.

- Explain SSL inspection, and add its other modes ([#68](https://github.com/piwi3910/NG-Firewall/pull/68))
- Find devices, recognise what they are and show them on a network map ([#73](https://github.com/piwi3910/NG-Firewall/pull/73))
- React to attacks: alerts, quarantine, decoys and automatic blocks ([#75](https://github.com/piwi3910/NG-Firewall/pull/75))
- Protect IPsec tunnels from quantum computers ([#76](https://github.com/piwi3910/NG-Firewall/pull/76))
- Add update channels, set times and nightly builds ([#79](https://github.com/piwi3910/NG-Firewall/pull/79))
- Write the log for Splunk, Sentinel, Elastic, QRadar and OCSF ([#80](https://github.com/piwi3910/NG-Firewall/pull/80))
- Report on all traffic, and turn what the log shows into rules ([#81](https://github.com/piwi3910/NG-Firewall/pull/81))
- Serve time to the network, from time servers, GPS receivers and clocks ([#85](https://github.com/piwi3910/NG-Firewall/pull/85))
- Add notification rules, more channels, Microsoft 365 sign-in and backups elsewhere ([#87](https://github.com/piwi3910/NG-Firewall/pull/87))

## [0.1.1](https://github.com/piwi3910/NG-Firewall/releases/tag/0.1.1), 2026-12-31

The first update of an installed firewall: graphs, a live log, certificates and mirrored drives.

- Add users, sign-in and policies by user ([#1](https://github.com/piwi3910/NG-Firewall/pull/1))
- Use the Azrty Design System in the web interface ([#2](https://github.com/piwi3910/NG-Firewall/pull/2))
- Add VPN: WireGuard, IPsec, Tailscale and Cloudflare Tunnel ([#3](https://github.com/piwi3910/NG-Firewall/pull/3))
- Publish services through a reverse proxy with automatic certificates ([#4](https://github.com/piwi3910/NG-Firewall/pull/4))
- Routing protocols, VRFs, policy routing and tunnels ([#5](https://github.com/piwi3910/NG-Firewall/pull/5))
- Add the network services a home needs ([#6](https://github.com/piwi3910/NG-Firewall/pull/6))
- Add intrusion prevention, service modules and containers ([#7](https://github.com/piwi3910/NG-Firewall/pull/7))
- Add a Kubernetes operator that fills dynamic objects ([#9](https://github.com/piwi3910/NG-Firewall/pull/9))
- Add an SSH bastion with recording ([#10](https://github.com/piwi3910/NG-Firewall/pull/10))
- Add central management of many firewalls ([#11](https://github.com/piwi3910/NG-Firewall/pull/11))
- Add an assistant that reads, explains and proposes fixes ([#13](https://github.com/piwi3910/NG-Firewall/pull/13))
- Export logs, flows and measurements to monitoring tools ([#14](https://github.com/piwi3910/NG-Firewall/pull/14))
- Make idle Kubernetes smaller, and do not wait for it to stop ([#16](https://github.com/piwi3910/NG-Firewall/pull/16))
- Add clusters of two firewalls ([#17](https://github.com/piwi3910/NG-Firewall/pull/17))
- Decrypt chosen connections for intrusion prevention ([#18](https://github.com/piwi3910/NG-Firewall/pull/18))
- Recognize apps, and let policies decide by them ([#19](https://github.com/piwi3910/NG-Firewall/pull/19))
- Filter DNS with Nexora, as a module ([#21](https://github.com/piwi3910/NG-Firewall/pull/21))
- Inspect faster: whole packets, and all processors ([#23](https://github.com/piwi3910/NG-Firewall/pull/23))
- Add SD-WAN ([#24](https://github.com/piwi3910/NG-Firewall/pull/24))
- Build disk images for small ARM boards ([#26](https://github.com/piwi3910/NG-Firewall/pull/26))
- Block addresses on lists of threats ([#27](https://github.com/piwi3910/NG-Firewall/pull/27))
- Update the firewall, and undo updates that do not work ([#28](https://github.com/piwi3910/NG-Firewall/pull/28))
- Remember servers that cannot be decrypted by their address too ([#29](https://github.com/piwi3910/NG-Firewall/pull/29))
- Add 4G and 5G backup, UPS support, LLDP and speed limits per device ([#30](https://github.com/piwi3910/NG-Firewall/pull/30))
- Send blocked threats to log servers and OpenTelemetry ([#33](https://github.com/piwi3910/NG-Firewall/pull/33))
- Never try a new version without a watchdog ([#34](https://github.com/piwi3910/NG-Firewall/pull/34))
- Add WAN acceleration between sites ([#35](https://github.com/piwi3910/NG-Firewall/pull/35))
- Add an easy phone VPN and a RADIUS server for Wi-Fi accounts ([#37](https://github.com/piwi3910/NG-Firewall/pull/37))
- Let SD-WAN and mobile connections work in a cluster ([#38](https://github.com/piwi3910/NG-Firewall/pull/38))
- Add an app catalogue for containers ([#39](https://github.com/piwi3910/NG-Firewall/pull/39))
- Add EVPN: networks over several sites ([#40](https://github.com/piwi3910/NG-Firewall/pull/40))
- Let mobile connections be SD-WAN lines, and keep strict traffic off them ([#41](https://github.com/piwi3910/NG-Firewall/pull/41))
- Install on partitions A and B, harden the system, and give shells only to root ([#42](https://github.com/piwi3910/NG-Firewall/pull/42))
- Add guest Wi-Fi login ([#43](https://github.com/piwi3910/NG-Firewall/pull/43))
- Complete IPv6 support, alone and beside IPv4 ([#44](https://github.com/piwi3910/NG-Firewall/pull/44))
- Accelerate connections between sites in a cluster, and keep connections when both members restart sharing ([#45](https://github.com/piwi3910/NG-Firewall/pull/45))
- Give VPN users IPv6 ([#47](https://github.com/piwi3910/NG-Firewall/pull/47))
- Start intrusion prevention faster and fix module, container and alert problems ([#49](https://github.com/piwi3910/NG-Firewall/pull/49))
- Give the documentation a website, and fill what was missing ([#50](https://github.com/piwi3910/NG-Firewall/pull/50))
- Fixes for the first real installation ([#51](https://github.com/piwi3910/NG-Firewall/pull/51))
- Fix routing, SD-WAN and central management problems ([#52](https://github.com/piwi3910/NG-Firewall/pull/52))
- Fix the dead ends of a home installation ([#53](https://github.com/piwi3910/NG-Firewall/pull/53))
- Plan and allocate IP addresses across all firewalls ([#54](https://github.com/piwi3910/NG-Firewall/pull/54))
- Fix security and access problems ([#55](https://github.com/piwi3910/NG-Firewall/pull/55))
- Tag traffic and routes, and let objects follow zones, devices, users and tags ([#56](https://github.com/piwi3910/NG-Firewall/pull/56))
- Edit every shared part in the web interface ([#57](https://github.com/piwi3910/NG-Firewall/pull/57))
- Use objects everywhere, by country too, and rename them in one step ([#59](https://github.com/piwi3910/NG-Firewall/pull/59))
- Tell the network again who has the shared addresses of a cluster ([#61](https://github.com/piwi3910/NG-Firewall/pull/61))
- Show every action in the web interface too, with pictures ([#63](https://github.com/piwi3910/NG-Firewall/pull/63))
- Mirror the firewall on two or more drives ([#64](https://github.com/piwi3910/NG-Firewall/pull/64))
- Make the web interface easier to work with ([#65](https://github.com/piwi3910/NG-Firewall/pull/65))
- Know over 200 common services ([#66](https://github.com/piwi3910/NG-Firewall/pull/66))
- Recognize over 1,400 apps in policies ([#67](https://github.com/piwi3910/NG-Firewall/pull/67))
- Show graphs, a live log and a search over everything ([#69](https://github.com/piwi3910/NG-Firewall/pull/69))
- Give IPv4 and IPv6 each their own address settings ([#70](https://github.com/piwi3910/NG-Firewall/pull/70))
- Prove domains with any DNS provider, upload certificates, and redesign the page ([#71](https://github.com/piwi3910/NG-Firewall/pull/71))
- One DNS page: what is for the network, and what for the firewall itself ([#72](https://github.com/piwi3910/NG-Firewall/pull/72))
- Start recognizing apps before the rules that depend on it ([#77](https://github.com/piwi3910/NG-Firewall/pull/77))
- Go back to an earlier version in one step ([#78](https://github.com/piwi3910/NG-Firewall/pull/78))
