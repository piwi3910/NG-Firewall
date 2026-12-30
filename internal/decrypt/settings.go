// Package decrypt opens encrypted connections for inspection. The proxy ends
// the client's TLS connection with a certificate of its own authority, makes
// another one to the server, and sends what it decrypted through the kernel in
// between, where intrusion prevention sees it like any other traffic.
package decrypt

import (
	"encoding/json"
	"os"
	"time"

	"github.com/piwi3910/NG-Firewall/internal/api"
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
	// The marks that tell the rules how to inspect.
	DetectMark uint32 `json:"detectMark"`
	BlockMark  uint32 `json:"blockMark"`

	// WayMask has the bits of a connection mark with the way out that a policy
	// route chose, and WayBack the one that says it is only for answers. They
	// are zero without policy routes.
	WayMask uint32 `json:"wayMask,omitempty"`
	WayBack uint32 `json:"wayBack,omitempty"`

	ExceptHosts   []string `json:"exceptHosts"`
	DecryptAll    bool     `json:"decryptAll"`
	StopOnFailure bool     `json:"stopOnFailure"`
}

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
}
