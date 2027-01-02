// Package portal is the service behind the SSL VPN portal: the page where users see
// what they may open, and the terminals and screens that run in the browser.
//
// It runs apart from the control service and without rights on the machine, because
// it talks to strangers. The proxy in front only lets people through who signed in,
// and passes on their token. The control service says whose that is and decides
// everything, see the package broker. Websites don't pass here: the proxy opens
// those itself.
package portal

import (
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/bastion"
)

// Kind is what an app on the page opens.
type Kind string

const (
	Website Kind = "website"
	VNC     Kind = "vnc"
	SSH     Kind = "ssh"
)

// Visitor asks /page what somebody sees.
type Visitor struct {
	Token string `json:"token"`
}

// Page is the answer, and what the browser gets.
type Page struct {
	Title string    `json:"title"`
	User  string    `json:"user"`
	Until time.Time `json:"until"`
	Apps  []App     `json:"apps"`
}

// App is something that the user may open.
type App struct {
	Kind        Kind   `json:"kind"`
	Name        string `json:"name"`
	Label       string `json:"label"`
	Description string `json:"description,omitempty"`
	Link        string `json:"link,omitempty"` // of a website
}

// Open asks /open to let somebody use a terminal or screen.
type Open struct {
	Token string `json:"token"`
	Kind  Kind   `json:"kind"`
	Name  string `json:"name"`
}

// Way is the answer.
type Way struct {
	Address string          `json:"address"` // of the user
	User    string          `json:"user"`
	SSH     bastion.Welcome `json:"ssh"`
	To      string          `json:"to,omitempty"` // host and port of a screen
}

// Session is an open terminal or screen.
type Session struct {
	ID      string    `json:"id"`
	Token   string    `json:"token"`
	Kind    Kind      `json:"kind"`
	Name    string    `json:"name"`
	User    string    `json:"user"`
	Address string    `json:"address"`
	Started time.Time `json:"started"`
}

// Report tells /report what is open.
type Report struct {
	Sessions []Session `json:"sessions"`
}

// Orders is the answer: sessions to end, with the reason to tell the user.
type Orders struct {
	End map[string]string `json:"end,omitempty"`
}
