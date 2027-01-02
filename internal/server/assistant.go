package server

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/assistant"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/traffic"
)

// UseAssistant connects the assistant to the status that it may read. Add new
// kinds of status here. They must only read, and hide secrets.
func (s *Server) UseAssistant(m *assistant.Manager) {
	s.assistant = m
	m.Decisions = func(text string, limit int) []api.Event {
		return s.Traffic.Find(traffic.Query{Search: text, Limit: limit})
	}
	m.Sources = map[string]assistant.Source{
		"firewall":         {About: "Uptime, load, memory, connections, running version and faults", Read: source(s.GetStatus, api.GetStatusRequestObject{})},
		"interfaces":       {About: "Network ports with link, addresses and traffic", Read: source(s.GetInterfaceStatus, api.GetInterfaceStatusRequestObject{})},
		"usage":            {About: "Devices, apps and destinations with the most traffic in the last 24 hours", Log: true, Read: source(s.GetUsage, api.GetUsageRequestObject{Params: api.GetUsageParams{Range: model.Ptr(api.HistoryRangeDay)}})},
		"policies":         {About: "How many connections each policy decided since the last commit and in total, and when it last did", Read: source(s.GetPolicyStatus, api.GetPolicyStatusRequestObject{})},
		"security":         {About: "Security check of the running configuration: score, what is not safe, and advice on policies", Read: source(s.GetSecurityCheck, api.GetSecurityCheckRequestObject{})},
		"incidents":        {About: "Incidents: deviations, events and messages that belong together, with the probable cause and the commit before them", Log: true, Read: source(s.GetIncidents, api.GetIncidentsRequestObject{})},
		"monitors":         {About: "Results of the monitors", Read: source(s.GetMonitorStatus, api.GetMonitorStatusRequestObject{})},
		"workload-backups": {About: "Backups of containers and virtual machines: what is stored where, when they run next and why one failed", Read: source(s.GetWorkloadBackups, api.GetWorkloadBackupsRequestObject{})},
		"watchdog":         {About: "Watchdog: what its rules see, what they restarted, and whether a hang is noticed", Read: source(s.GetWatchdogStatus, api.GetWatchdogStatusRequestObject{})},
		"objects":          {About: "Current contents of the address objects", Read: source(s.GetObjects, api.GetObjectsRequestObject{})},
		"address-plan":     {About: "Subnets in IPAM, how full they are, who uses them and what does not fit together", Read: source(s.GetAddressPlan, api.GetAddressPlanRequestObject{})},
		"leases":           {About: "Addresses handed out by the DHCP server", Read: source(s.GetLeases, api.GetLeasesRequestObject{})},
		"radius":           {About: "Who joined the network through the RADIUS server, and whom it refused and why", Read: source(s.GetRadiusStatus, api.GetRadiusStatusRequestObject{})},
		"devices":          {About: "Devices on the connected networks and whose they are", Read: source(s.GetDevices, api.GetDevicesRequestObject{})},
		"vpn":              {About: "VPN tunnels and who is connected", Read: source(s.GetVpnStatus, api.GetVpnStatusRequestObject{})},
		"published":        {About: "Health and traffic of published services", Read: source(s.GetPublishedStatus, api.GetPublishedStatusRequestObject{})},
		"certificates":     {About: "Certificates, when they expire and what went wrong", Read: source(s.GetCertificates, api.GetCertificatesRequestObject{})},
		"routes":           {About: "Routing tables in force", Read: source(s.GetRoutes, api.GetRoutesRequestObject{})},
		"neighbors":        {About: "Routers that BGP and OSPF talk to", Read: source(s.GetRoutingNeighbors, api.GetRoutingNeighborsRequestObject{})},
		"evpn":             {About: "Networks shared with other sites over EVPN, their far ends and where devices are", Read: source(s.GetEvpnStatus, api.GetEvpnStatusRequestObject{})},
		"connections":      {About: "The 100 largest connections now", Read: source(s.GetConnections, api.GetConnectionsRequestObject{Params: api.GetConnectionsParams{Limit: model.Ptr(100)}})},
		"flows":            {About: "Which device uses which app now, where that goes and how fast, the busiest first", Log: true, Read: source(s.GetFlows, api.GetFlowsRequestObject{})},
		"dynamic-dns":      {About: "Last update of each dynamic DNS name", Read: source(s.GetDynamicDns, api.GetDynamicDnsRequestObject{})},
		"sdwan":            {About: "SD-WAN: quality of each internet line, which line traffic uses, and connections to other sites", Read: source(s.GetSdwanStatus, api.GetSdwanStatusRequestObject{})},
		"capabilities":     {About: "What the hardware of this firewall can do and what not, with the reason, and settings that have no effect because hardware is missing", Read: source(s.GetCapabilities, api.GetCapabilitiesRequestObject{})},
		"hardware":         {About: "The machine: processor, memory, temperatures, fans, health of the drives, network cards, programs, and what needs attention", Read: source(s.GetHardware, api.GetHardwareRequestObject{})},
		"offloads":         {About: "What makes this firewall faster, such as the fast path, offloads of the network cards and encryption in the processor: which is there, which is in use, and why another is not", Read: source(s.GetHardwareAcceleration, api.GetHardwareAccelerationRequestObject{})},
		"drives":           {About: "Drives of the firewall, whether they are mirrored, and which one failed", Read: source(s.GetDrives, api.GetDrivesRequestObject{})},
		"updates":          {About: "Installed versions, newer ones, and how the last update ended", Read: source(s.GetUpdates, api.GetUpdatesRequestObject{})},
		"modules":          {About: "Optional features, whether they run and what they use", Read: source(s.GetModules, api.GetModulesRequestObject{})},
		"containers":       {About: "Containers of the administrator", Read: source(s.GetContainers, api.GetContainersRequestObject{})},
		"host-devices":     {About: "USB devices, Bluetooth adapters and GPUs that containers and virtual machines could use, which are connected and who has them", Read: source(s.GetHostDevices, api.GetHostDevicesRequestObject{})},
		"virtual-machines": {About: "Virtual machines on the firewall, whether they run and what they use", Read: source(s.GetVirtualMachines, api.GetVirtualMachinesRequestObject{})},
		"app-catalog":      {About: "Ready-made apps that can run as containers on the firewall", Read: source(s.describeApps, api.GetContainerAppsRequestObject{})},
		"ips":              {About: "Engines and signatures of intrusion prevention", Read: source(s.GetIpsStatus, api.GetIpsStatusRequestObject{})},
		"acceleration":     {About: "Accelerated connections to other sites, and which sites take part", Read: source(s.GetAccelerationStatus, api.GetAccelerationStatusRequestObject{})},
		"antivirus":        {About: "The malware scanner for downloads, and how much it found", Log: true, Read: source(s.GetAntivirusStatus, api.GetAntivirusStatusRequestObject{})},
		"proxy":            {About: "The proxy that devices can be set to use for web, SOCKS and FTP: whether it runs, and who uses it", Log: true, Read: source(s.GetProxyStatus, api.GetProxyStatusRequestObject{})},
		"decryption":       {About: "What is decrypted, and which sites refused it", Log: true, Read: source(s.GetDecryptionStatus, api.GetDecryptionStatusRequestObject{})},
		"threats":          {About: "Threat blocking: lists, what they stopped, and devices inside that tried to reach a listed address", Log: true, Read: source(s.GetThreatStatus, api.GetThreatStatusRequestObject{})},
		"threat-center":    {About: "All threats of the last day from every protection: totals, by source, device, country and name", Log: true, Read: source(s.GetThreatSummary, api.GetThreatSummaryRequestObject{})},
		"threat-events":    {About: "The newest threats from every protection, and whether each was stopped", Log: true, Read: source(s.GetThreatEvents, api.GetThreatEventsRequestObject{})},
		"threat-sources":   {About: "Signatures and lists of dangerous addresses and domains in use, with their number and age", Read: source(s.GetThreatSources, api.GetThreatSourcesRequestObject{})},
		"ai-gateway":       {About: "AI gateway: whether it works and has its settings", Read: source(s.GetAiGatewayStatus, api.GetAiGatewayStatusRequestObject{})},
		"ai-classes":       {About: "How well the AI gateway tells kinds of questions apart", Read: source(s.GetAiPromptClasses, api.GetAiPromptClassesRequestObject{})},
		"ai-usage":         {About: "What the AI gateway was used for in the last day: cost, tokens, people, models and budgets", Log: true, Read: source(s.GetAiUsage, api.GetAiUsageRequestObject{})},
		"dns-activity":     {About: "How many names devices asked for in the last hour, what was blocked and who asked most", Log: true, Read: source(s.GetDnsActivity, api.GetDnsActivityRequestObject{})},
		"dns-lists":        {About: "Lists of the DNS filter and how their download went", Read: source(s.GetDnsLists, api.GetDnsListsRequestObject{})},
		"dns-zones":        {About: "Zones that the DNS filter answers for", Read: source(s.GetDnsZones, api.GetDnsZonesRequestObject{})},
		"dns-finds":        {About: "Devices with suspicious DNS questions: tunnels and random names", Read: source(s.GetDnsFinds, api.GetDnsFindsRequestObject{})},
		"dns-filter":       {About: "DNS filter: whether it works and has its settings", Read: source(s.GetDnsFilterStatus, api.GetDnsFilterStatusRequestObject{})},
		"cluster":          {About: "Cluster: which member does what, and what failed", Read: source(s.GetClusterStatus, api.GetClusterStatusRequestObject{})},
		"mobile":           {About: "4G and 5G connections: state, signal and provider", Read: source(s.GetMobileStatus, api.GetMobileStatusRequestObject{})},
		"wifi":             {About: "Wi-Fi cards: what they can do, whether they work and which devices are connected", Read: source(s.GetWifiStatus, api.GetWifiStatusRequestObject{})},
		"ups":              {About: "UPS (battery backup): whether the power is out, and what is left", Read: source(s.GetUpsStatus, api.GetUpsStatusRequestObject{})},
		"time":             {About: "The clock: whether it is right, the time servers and receivers it follows, and who asks this firewall for the time", Read: source(s.GetTimeStatus, api.GetTimeStatusRequestObject{})},
		"portal":           {About: "SSL VPN portal: who is signed in and what is open", Read: source(s.GetPortalStatus, api.GetPortalStatusRequestObject{})},
		"bastion":          {About: "SSH bastion: open sessions and known servers", Read: source(s.GetBastionStatus, api.GetBastionStatusRequestObject{})},
		"guests":           {About: "Guest devices that are signed in", Read: s.guestsWithoutVouchers},
		"blocked":          {About: "Senders on the internet that are blocked for a while, and why", Log: true, Read: source(s.GetBlocked, api.GetBlockedRequestObject{})},
		"quarantine":       {About: "Devices that are cut off because they attacked others, and why", Log: true, Read: source(s.GetQuarantine, api.GetQuarantineRequestObject{})},
		"honeypot":         {About: "Who connected to the honeypot, to which services and what they tried", Log: true, Read: source(s.GetHoneypot, api.GetHoneypotRequestObject{})},
		"behaviour":        {About: "Devices that did something unusual for them, and what is usual for each device", Log: true, Read: source(s.GetBehaviour, api.GetBehaviourRequestObject{})},
		"lldp":             {About: "Switches and devices that say who they are on the ports with LLDP", Read: source(s.GetLinkNeighbors, api.GetLinkNeighborsRequestObject{})},
		"spanning-tree":    {About: "Spanning tree of the bridges: the root bridge, and which ports forward or keep a loop open", Read: source(s.GetSpanningTree, api.GetSpanningTreeRequestObject{})},
		"web-firewall":     {About: "Web application firewall: requests to published services that were inspected and stopped", Read: source(s.GetWebFirewallStatus, api.GetWebFirewallStatusRequestObject{})},
		"telemetry":        {About: "Whether log servers and collectors receive what is sent", Read: source(s.GetTelemetryStatus, api.GetTelemetryStatusRequestObject{})},
		"central":          {About: "Central management: managed firewalls, or the connection to the server", Read: source(s.GetCentralStatus, api.GetCentralStatusRequestObject{})},
		"events":           {About: "Recent events that can raise an alert", Log: true, Read: source(s.GetAlerts, api.GetAlertsRequestObject{})},
		"history":          {About: "Committed versions of the configuration", Read: source(s.GetHistory, api.GetHistoryRequestObject{})},
		"audit":            {About: "Who did what on the firewall, the newest 100", Log: true, Read: source(s.GetAudit, api.GetAuditRequestObject{})},

		"tenant-restrictions": {About: "Cloud services that only accept accounts of some tenants, and why one is not restricted", Read: source(s.GetTenantRestrictionStatus, api.GetTenantRestrictionStatusRequestObject{})},
	}
}

// guestsWithoutVouchers leaves out the codes, which sign anybody in.
func (s *Server) guestsWithoutVouchers(ctx context.Context) (any, error) {
	a, err := s.GetGuests(ctx, api.GetGuestsRequestObject{})
	if x, ok := a.(api.GetGuests200JSONResponse); ok {
		for i := range x.Devices {
			x.Devices[i].Voucher = nil
		}
		return x, err
	}
	return a, err
}

func source[Q, A any](f func(context.Context, Q) (A, error), q Q) func(context.Context) (any, error) {
	return func(ctx context.Context) (any, error) { return f(ctx, q) }
}

func assistantStatus(err error) int {
	switch {
	case errors.Is(err, assistant.ErrNotFound):
		return http.StatusNotFound
	case errors.Is(err, assistant.ErrOff), errors.Is(err, assistant.ErrBusy), errors.Is(err, assistant.ErrApplied), errors.Is(err, assistant.ErrOutdated), errors.Is(err, assistant.ErrNoService):
		return http.StatusConflict
	case errors.Is(err, assistant.ErrSpent):
		return http.StatusTooManyRequests
	}
	return 0
}

func question(q *api.Question) (string, error) {
	t := strings.TrimSpace(q.Text)
	if t == "" || len([]rune(t)) > 8000 {
		return "", fail(http.StatusUnprocessableEntity, "Ask something in at most 8000 characters")
	}
	if s := q.Screen; s != nil && (len(s.Page) > 500 || len(s.Title) > 500 || len([]rune(model.Str(s.Text))) > 20000) {
		return "", fail(http.StatusUnprocessableEntity, "The description of the page is too long")
	}
	return t, nil
}

func (s *Server) GetAssistantModels(ctx context.Context, _ api.GetAssistantModelsRequestObject) (api.GetAssistantModelsResponseObject, error) {
	m, err := s.assistant.Models(ctx)
	return api.GetAssistantModels200JSONResponse(m), err
}

func (s *Server) GetAssistant(context.Context, api.GetAssistantRequestObject) (api.GetAssistantResponseObject, error) {
	return api.GetAssistant200JSONResponse(s.assistant.Status()), nil
}

func (s *Server) AskAssistant(ctx context.Context, r api.AskAssistantRequestObject) (api.AskAssistantResponseObject, error) {
	t, err := question(r.Body)
	if err != nil {
		return nil, err
	}
	c, err := s.assistant.Ask(from(ctx).Name, t, r.Body.Screen)
	return api.AskAssistant200JSONResponse(c), err
}

func (s *Server) CheckWithAssistant(ctx context.Context, _ api.CheckWithAssistantRequestObject) (api.CheckWithAssistantResponseObject, error) {
	c, err := s.assistant.Check(from(ctx).Name)
	return api.CheckWithAssistant200JSONResponse(c), err
}

func (s *Server) GetConversation(_ context.Context, r api.GetConversationRequestObject) (api.GetConversationResponseObject, error) {
	c, err := s.assistant.Get(r.Id)
	return api.GetConversation200JSONResponse(c), err
}

func (s *Server) ContinueConversation(_ context.Context, r api.ContinueConversationRequestObject) (api.ContinueConversationResponseObject, error) {
	t, err := question(r.Body)
	if err != nil {
		return nil, err
	}
	c, err := s.assistant.Continue(r.Id, t, r.Body.Screen)
	return api.ContinueConversation200JSONResponse(c), err
}

func (s *Server) DeleteConversation(_ context.Context, r api.DeleteConversationRequestObject) (api.DeleteConversationResponseObject, error) {
	return api.DeleteConversation204Response{}, s.assistant.Delete(r.Id)
}

func (s *Server) ApplyProposal(ctx context.Context, r api.ApplyProposalRequestObject) (api.ApplyProposalResponseObject, error) {
	n := 0
	if r.Body.ConfirmMinutes != nil {
		n = *r.Body.ConfirmMinutes
	}
	if n < 0 || n > 60 {
		return nil, fail(http.StatusUnprocessableEntity, "The time to confirm must be between 0 and 60 minutes")
	}
	v, err := s.assistant.Apply(ctx, r.Id, r.Number, from(ctx).Name, minutes(&n), watch(ctx))
	if err == nil {
		s.OnSetup() // the addresses on the console can be others now
	}
	return api.ApplyProposal200JSONResponse(v), err
}
