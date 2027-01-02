package incident

import (
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// Where a signal comes from.
const (
	fromEvent    = "event"
	fromMetric   = "metric"
	fromLog      = "log"
	fromForecast = "forecast"
)

// How bad a signal is by itself.
const (
	weak = iota + 1
	strong
	severe
)

// Things that can be wrong or that others depend on are written as kind:name.
const (
	onInterface   = "interface"
	onLine        = "sdwan-line"
	onSite        = "sdwan-site"
	onMonitor     = "monitor"
	onDevice      = "device"
	onEquipment   = "equipment"
	onService     = "service"
	onBalancer    = "load-balancer"
	onModule      = "module"
	onContainer   = "container"
	onCertificate = "certificate"
	onSource      = "time-source"
	onBackup      = "backup"
	onMember      = "member"
	onFirewall    = "remote-firewall"
	// Internet is what many services need, and what the lines lead to.
	Internet = "internet"
	// Machine is the firewall itself: its processor, memory, drives and power.
	Machine = "firewall"
)

// On makes the name of something that a signal is about.
func On(kind, name string) string { return kind + ":" + name }

// meaning is what an event says.
type meaning struct {
	on       string // the kind of what it is about, or all of it with whole
	whole    bool
	severity int
	category api.IncidentCategory
	lasts    bool   // until an event says that it is over
	over     string // the event that this one ends
}

// meanings has the events that count, by their kind. Others, such as sign-ins of
// guests, say nothing about trouble. An event that is not here is left out.
var meanings = map[string]meaning{
	"link-down":                    {on: onInterface, severity: strong, category: api.IncidentCategoryNetwork, lasts: true},
	"link-up":                      {on: onInterface, over: "link-down"},
	"line-down":                    {on: onInterface, severity: severe, category: api.IncidentCategoryInternet, lasts: true},
	"line-up":                      {on: onInterface, over: "line-down"},
	"line-slow":                    {on: onInterface, severity: weak, category: api.IncidentCategoryInternet, lasts: true},
	"line-fast":                    {on: onInterface, over: "line-slow"},
	"sdwan-line-down":              {on: onLine, severity: strong, category: api.IncidentCategoryInternet, lasts: true},
	"sdwan-line-up":                {on: onLine, over: "sdwan-line-down"},
	"sdwan-site-down":              {on: onSite, severity: severe, category: api.IncidentCategoryNetwork, lasts: true},
	"sdwan-site-up":                {on: onSite, over: "sdwan-site-down"},
	"mobile-down":                  {on: Internet, whole: true, severity: strong, category: api.IncidentCategoryInternet, lasts: true},
	"mobile-up":                    {on: Internet, whole: true, over: "mobile-down"},
	"mobile-fault-down":            {on: onInterface, severity: strong, category: api.IncidentCategoryInternet, lasts: true},
	"mobile-fault-up":              {on: onInterface, over: "mobile-fault-down"},
	"monitor-down":                 {on: onMonitor, severity: strong, category: api.IncidentCategoryService, lasts: true},
	"monitor-up":                   {on: onMonitor, over: "monitor-down"},
	"service-down":                 {on: onService, severity: severe, category: api.IncidentCategoryService, lasts: true},
	"service-up":                   {on: onService, over: "service-down"},
	"load-balancer-down":           {on: onBalancer, severity: severe, category: api.IncidentCategoryService, lasts: true},
	"load-balancer-up":             {on: onBalancer, over: "load-balancer-down"},
	"load-balancer-server-down":    {on: onBalancer, severity: strong, category: api.IncidentCategoryService, lasts: true},
	"load-balancer-server-up":      {on: onBalancer, over: "load-balancer-server-down"},
	"module-fault":                 {on: onModule, severity: strong, category: api.IncidentCategoryService, lasts: true},
	"module-running":               {on: onModule, over: "module-fault"},
	"container-fault":              {on: onContainer, severity: strong, category: api.IncidentCategoryService, lasts: true},
	"container-running":            {on: onContainer, over: "container-fault"},
	"fault":                        {on: Machine, whole: true, severity: severe, category: api.IncidentCategoryConfiguration, lasts: true},
	"fault-over":                   {on: Machine, whole: true, over: "fault"},
	"storage-down":                 {on: Machine, whole: true, severity: severe, category: api.IncidentCategoryHardware, lasts: true},
	"storage-up":                   {on: Machine, whole: true, over: "storage-down"},
	"storage-drive-failed":         {on: Machine, whole: true, severity: severe, category: api.IncidentCategoryHardware, lasts: true},
	"storage-drive-back":           {on: Machine, whole: true, over: "storage-drive-failed"},
	"power-down":                   {on: Machine, whole: true, severity: severe, category: api.IncidentCategoryHardware, lasts: true},
	"power-up":                     {on: Machine, whole: true, over: "power-down"},
	"power-ups-down":               {on: Machine, whole: true, severity: weak, category: api.IncidentCategoryHardware, lasts: true},
	"power-ups-up":                 {on: Machine, whole: true, over: "power-ups-down"},
	"power-battery-down":           {on: Machine, whole: true, severity: strong, category: api.IncidentCategoryHardware, lasts: true},
	"power-battery-up":             {on: Machine, whole: true, over: "power-battery-down"},
	"time-receiver-down":           {on: onSource, severity: weak, category: api.IncidentCategoryService, lasts: true},
	"time-receiver-up":             {on: onSource, over: "time-receiver-down"},
	"time-down":                    {on: Machine, whole: true, severity: strong, category: api.IncidentCategoryService, lasts: true},
	"time-up":                      {on: Machine, whole: true, over: "time-down"},
	"certificate-failed":           {on: onCertificate, severity: strong, category: api.IncidentCategoryService, lasts: true},
	"certificate-expires":          {on: onCertificate, severity: strong, category: api.IncidentCategoryService, lasts: true},
	"certificate-received":         {on: onCertificate, over: "certificate-"},
	"signatures-fault":             {on: On(onService, "signatures"), whole: true, severity: weak, category: api.IncidentCategoryService, lasts: true},
	"signatures-over":              {on: On(onService, "signatures"), whole: true, over: "signatures-fault"},
	"backup-failed":                {on: onBackup, severity: strong, category: api.IncidentCategoryService, lasts: true},
	"backup-over":                  {on: onBackup, over: "backup-failed"},
	"workload-backup-failed":       {on: onBackup, severity: strong, category: api.IncidentCategoryService, lasts: true},
	"workload-backup-works":        {on: onBackup, over: "workload-backup-failed"},
	"cluster-member-away":          {on: onMember, severity: severe, category: api.IncidentCategoryNetwork, lasts: true},
	"cluster-member-back":          {on: onMember, over: "cluster-member-away"},
	"cluster-port":                 {on: onMember, severity: strong, category: api.IncidentCategoryNetwork},
	"cluster-conflict":             {on: onMember, severity: strong, category: api.IncidentCategoryConfiguration},
	"cluster-refused":              {on: Machine, whole: true, severity: strong, category: api.IncidentCategoryConfiguration},
	"firewall-offline":             {on: onFirewall, severity: strong, category: api.IncidentCategoryNetwork, lasts: true},
	"firewall-online":              {on: onFirewall, over: "firewall-offline"},
	"shared-configuration-refused": {on: Machine, whole: true, severity: strong, category: api.IncidentCategoryConfiguration},
	"update-undone":                {on: Machine, whole: true, severity: strong, category: api.IncidentCategoryService},
	"watchdog-repair":              {on: Machine, whole: true, severity: strong, category: api.IncidentCategoryService},
	"watchdog-gave-up":             {on: Machine, whole: true, severity: severe, category: api.IncidentCategoryService},
	"watchdog-restart":             {on: Machine, whole: true, severity: severe, category: api.IncidentCategoryService},
	"attack":                       {on: onDevice, severity: strong, category: api.IncidentCategorySecurity},
	"malware":                      {on: onDevice, severity: severe, category: api.IncidentCategorySecurity},
	"threat":                       {on: onDevice, severity: strong, category: api.IncidentCategorySecurity},
	"behaviour":                    {on: onDevice, severity: strong, category: api.IncidentCategorySecurity},
	"quarantine":                   {on: onDevice, severity: severe, category: api.IncidentCategorySecurity, lasts: true},
	"quarantine-over":              {on: onDevice, over: "quarantine"},
	"sign-in":                      {on: onDevice, severity: weak, category: api.IncidentCategorySecurity},
	"ssh-host-key":                 {on: On(onService, "bastion"), whole: true, severity: strong, category: api.IncidentCategorySecurity},
	"hardware-over":                {on: Machine, whole: true, over: "hardware-"},
}

// meant tells what an event of a kind means.
func meant(kind string) (meaning, bool) {
	if m, ok := meanings[kind]; ok {
		return m, true
	}
	if strings.HasPrefix(kind, "hardware-") {
		return meaning{on: Machine, whole: true, severity: strong, category: api.IncidentCategoryHardware, lasts: true}, true
	}
	return meaning{}, false
}

// ends reports whether the event that m is about ends a signal of a kind.
func (m meaning) ends(kind string) bool {
	return m.over != "" && (kind == m.over || strings.HasSuffix(m.over, "-") && strings.HasPrefix(kind, m.over))
}
