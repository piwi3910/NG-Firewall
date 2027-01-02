// Package decrypt opens encrypted connections for inspection. The proxy ends
// the client's TLS connection with a certificate of its own authority, makes
// another one to the server, and sends what it decrypted through the kernel in
// between, where intrusion prevention sees it like any other traffic.
package decrypt

import (
	"encoding/json"
	"os"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/apps"
	"github.com/azrtydxb/Kuvryn-Guard/internal/filetype"
	"github.com/azrtydxb/Kuvryn-Guard/internal/malware"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/websites"
)

// Mark is the bit of the packet mark on the connection between the two halves
// of the proxy.
const Mark = 0x00400000

// Zone keeps that connection apart from the client's in the connection table of
// the kernel, because both have the same addresses and ports.
const Zone = 1

// Settings is the configuration file of the proxy.
type Settings struct {
	// Detect and Block are the ports for clients, by the way their policy
	// inspects traffic. Clear is where the server's half waits.
	Detect int `json:"detect"`
	Block  int `json:"block"`
	Clear  int `json:"clear"`
	// Check is for clients whose connections stay closed after a look at the
	// certificate, and Servers for those of our own servers. Inside stands in
	// for the port of such a server between the two halves. ModeMask has the
	// bits of a connection mark that tell how to inspect these.
	Check    int    `json:"check"`
	Servers  int    `json:"servers"`
	Inside   int    `json:"inside"`
	ModeMask uint32 `json:"modeMask"`
	// The marks that tell the rules how to inspect.
	DetectMark uint32 `json:"detectMark"`
	BlockMark  uint32 `json:"blockMark"`

	// WayMask has the bits of a connection mark with the way out that a policy
	// route chose, and WayBack the one that says it is only for answers. They
	// are zero without policy routes.
	WayMask uint32 `json:"wayMask,omitempty"`
	WayBack uint32 `json:"wayBack,omitempty"`
	// TagMask has the bits with the tag of a connection, when there are tags.
	TagMask uint32 `json:"tagMask,omitempty"`

	// Policies are those that the app of a connection may choose, by label.
	// Apps are the user's own. Without policies about apps it is null, and
	// nothing looks for the app.
	Policies []Policy   `json:"policies,omitempty"`
	Apps     []apps.App `json:"apps"`

	// Scan is there while a policy has files scanned for malware.
	Scan       *malware.Settings `json:"scan,omitempty"`
	WebFilters []websites.Filter `json:"webFilters,omitempty"`

	// Tenants has what services have to be told so that they only accept
	// accounts of some tenants.
	Tenants []Restriction `json:"tenants,omitempty"`
	// Proxied is the label of connections through the proxy for devices, counted from
	// 1, and ProxyTenants the restriction for those whose policy has none.
	Proxied      int    `json:"proxied,omitempty"`
	ProxyTenants string `json:"proxyTenants,omitempty"`
	// AiGateway is the socket where the AI gateway takes requests that were not
	// sent to it, and StopAi says to refuse them while it is away.
	AiGateway string `json:"aiGateway,omitempty"`
	StopAi    bool   `json:"stopAi,omitempty"`

	ExceptHosts   []string `json:"exceptHosts"`
	DecryptAll    bool     `json:"decryptAll"`
	StopOnFailure bool     `json:"stopOnFailure"`
}

// Restriction says which accounts services may accept.
type Restriction struct {
	Name     string              `json:"name"`
	Services []model.HostHeaders `json:"services"`
}

// Policy is what the proxy has to know of a policy.
type Policy struct {
	// Label is on every connection that matches in all but the app.
	Label  int              `json:"label"`
	Name   string           `json:"name"`
	Apps   []string         `json:"apps,omitempty"`
	Action api.PolicyAction `json:"action"`
	Mark   uint32           `json:"mark"`
	Tag    uint32           `json:"tag,omitempty"` // replaces the one of the connection
	Tls    api.PolicyTls    `json:"tls,omitempty"`
	// Scan says whether files are scanned for malware, and then stopped.
	Scan api.AntivirusMode `json:"scan,omitempty"`
	// Files are the extensions of files that are not let through.
	Files filetype.List `json:"files,omitempty"`
	Log   bool          `json:"log"`
	// Ai and Tenants, the name of a restriction, say which requests are changed on their way.
	Ai      api.PolicyAi `json:"ai,omitempty"`
	Tenants string       `json:"tenants,omitempty"`
	// WebFilter is the name of the one that decides about websites, if any.
	WebFilter string `json:"webFilter,omitempty"`
	// Learn4 and Learn6 are the kernel's lists for the sources, if any.
	Learn4 string `json:"learn4,omitempty"`
	Learn6 string `json:"learn6,omitempty"`
}

// asksFirst reports whether p goes by the first data of a connection.
func (p *Policy) asksFirst() bool { return len(p.Apps) > 0 || p.WebFilter != "" }

// Load reads the settings from a file.
func Load(path string) (Settings, error) {
	var s Settings
	b, err := os.ReadFile(path)
	if err == nil {
		err = json.Unmarshal(b, &s)
	}
	return s, err
}

// Report says what happened to one connection.
type Report struct {
	Time       time.Time            `json:"time"`
	Source     string               `json:"source"`
	SourcePort int                  `json:"sourcePort"`
	Dest       string               `json:"destination"`
	DestPort   int                  `json:"destinationPort"`
	Host       string               `json:"host,omitempty"`
	Result     api.DecryptionResult `json:"result,omitempty"`
	Reason     string               `json:"reason,omitempty"`
	// Via is the address the firewall used towards the server.
	Via string `json:"via,omitempty"`
	App string `json:"app,omitempty"`
	// Inside is the port in place of the server's between the two halves, where
	// intrusion prevention sees the connection. Zero means the real one.
	Inside int `json:"inside,omitempty"`
	// Found is malware, or a file of a type that is not allowed. Such a report comes later than the one about the
	// connection, and says nothing else.
	Found *malware.Finding `json:"found,omitempty"`
	// Decision is there when the policy depended on the app.
	Decision *Decision `json:"decision,omitempty"`
}

// Decision is the policy that the app of a connection led to.
type Decision struct {
	Policy string           `json:"policy,omitempty"` // empty when none matched
	Action api.PolicyAction `json:"action"`
	Log    bool             `json:"log"`
}
