// Package webfirewall looks for attacks in requests to published services. The
// inspection itself is in the package engine and runs in a program of its own,
// kvguard-webfirewall, between the two halves of the reverse proxy.
package webfirewall

import (
	"encoding/json"
	"os"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/filetype"
)

// The reverse proxy tells with these headers which service a request is for
// and who sent it. It removes them from what clients send.
const (
	HeaderService = "X-Ngfw-Service"
	HeaderSource  = "X-Ngfw-Source"
	// HeaderRoute is only for the proxy, which finds the servers by it afterwards.
	HeaderRoute = "X-Ngfw-Route"
)

// Settings is the configuration file of the program.
type Settings struct {
	// Listen is where requests come in, and Next where they go.
	Listen   string    `json:"listen"`
	Next     string    `json:"next"`
	Services []Service `json:"services"`
}

// Service is how to inspect the requests for one published service.
type Service struct {
	Name       string                         `json:"name"`
	Mode       api.WebFirewallMode            `json:"mode"`
	Level      int                            `json:"level"`
	Apps       []api.WebFirewallApp           `json:"apps,omitempty"`
	Exceptions []api.WebFirewallRuleException `json:"exceptions,omitempty"`
	// Files are extensions of files that nobody may upload.
	Files filetype.List `json:"files,omitempty"`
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

// Report says that a request looked like an attack.
type Report struct {
	Time     time.Time        `json:"time"`
	Service  string           `json:"service"`
	Action   api.EventAction  `json:"action"` // alert or block
	Source   string           `json:"source"`
	Method   string           `json:"method"`
	Host     string           `json:"host"`
	Path     string           `json:"path"` // without the query, which can hold secrets
	Findings []api.WebFinding `json:"findings"`
	// Reference is on the page that the visitor got.
	Reference string `json:"reference"`
}
