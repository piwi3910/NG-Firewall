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
	RDP     Kind = "rdp"
	SSH     Kind = "ssh"
	// Files are those of a server with SSH. It is not an app of its own on the page.
	Files Kind = "files"
	// Join is the terminal of somebody else who shares it.
	Join Kind = "join"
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
	// SSH says that the user may also sign in to the SSH bastion with a code.
	SSH bool `json:"ssh,omitempty"`
}

// Code asks /code about the code that an SSH program shows to who wants to sign in.
type Code struct {
	Token string `json:"token"`
	Code  string `json:"code"`
	// Confirm lets the program in. Without it the answer only says where it is.
	Confirm bool `json:"confirm,omitempty"`
}

// Program is the answer.
type Program struct {
	User    string `json:"user"`
	Address string `json:"address"`
}

// App is something that the user may open.
type App struct {
	Kind        Kind   `json:"kind"`
	Name        string `json:"name"`
	Label       string `json:"label"`
	Description string `json:"description,omitempty"`
	Link        string `json:"link,omitempty"`  // of a website
	Files       bool   `json:"files,omitempty"` // whether files can be copied too
}

// Open asks /open to let somebody use a terminal, files or a screen.
type Open struct {
	Token string `json:"token"`
	Kind  Kind   `json:"kind"`
	Name  string `json:"name"`
	Of    string `json:"of,omitempty"` // the user who shares a terminal
}

// Way is the answer.
type Way struct {
	Address string          `json:"address"` // of the user
	User    string          `json:"user"`
	SSH     bastion.Welcome `json:"ssh"`
	To      string          `json:"to,omitempty"` // host and port of a screen
	// WithoutNLA lets RDP go on with a computer that has no network level authentication.
	WithoutNLA bool `json:"withoutNla,omitempty"`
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
