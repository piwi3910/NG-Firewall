// Package bastion lets users sign in with SSH and go on to the servers they
// may use. It runs apart from the control service and without rights on the
// machine, because it talks to strangers. The control service decides
// everything, see the package broker.
package bastion

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// Settings is the answer to /settings.
type Settings struct {
	HostKey []byte `json:"hostKey"` // private key in PEM
}

// Login asks /login to sign a user in.
type Login struct {
	Address  string `json:"address"`
	User     string `json:"user"`
	Password string `json:"password,omitempty"`
	Code     string `json:"code,omitempty"`
	// Key is a public key, used instead of a password.
	Key []byte `json:"key,omitempty"`
	// Proven says that the user has the private key. Without it the answer
	// only says whether the key would do.
	Proven bool `json:"proven,omitempty"`
}

// Welcome is the answer to Login. Only a ticket means that the user is in.
type Welcome struct {
	Ticket string `json:"ticket,omitempty"`
	User   string `json:"user,omitempty"`
	// Groups are those that an outside sign-in service gave the user.
	Groups     []string `json:"groups,omitempty"`
	CodeNeeded bool     `json:"codeNeeded,omitempty"`
	// Refused says why the user cannot sign in, when the user may know.
	Refused string `json:"refused,omitempty"`
}

// Browser asks /browser to let a user sign in on the SSL VPN portal instead, which is
// the only way for those of Google and other services. First it asks whether that is
// possible, then with Start for a code, and then with ID how it goes.
type Browser struct {
	Address string `json:"address"`
	User    string `json:"user"`
	Start   bool   `json:"start,omitempty"`
	ID      string `json:"id,omitempty"`
}

// Page is the answer: what the user has to do, or the Welcome once it is done.
type Page struct {
	Link string `json:"link,omitempty"` // nothing when there is no portal
	Code string `json:"code,omitempty"`
	ID   string `json:"id,omitempty"`
	Welcome
}

// Visitor names a signed-in user to /servers.
type Visitor struct {
	Ticket string `json:"ticket"`
}

// Choice is a server that a user can choose. /servers answers with a list.
type Choice struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

// Connect asks /connect to let a user go on to a server.
type Connect struct {
	Ticket  string             `json:"ticket"`
	Server  string             `json:"server"`
	Port    int                `json:"port,omitempty"` // for a tunnel, whose server can be an address
	Kind    api.SshSessionKind `json:"kind"`
	Command string             `json:"command,omitempty"`
	// Request is set to ask again about a session that waits for approval.
	Request string `json:"request,omitempty"`
}

// Target is the answer to Connect.
type Target struct {
	Server   string `json:"server"`
	Address  string `json:"address"` // with port
	Login    string `json:"login,omitempty"`
	Password string `json:"password,omitempty"`
	Key      []byte `json:"key,omitempty"`     // private key in PEM, when there is no password
	KeyType  string `json:"keyType,omitempty"` // of the key the server is known by
	Record   bool   `json:"record,omitempty"`
	// Certificate belongs to Key, when the server trusts the authority of the bastion.
	Certificate []byte `json:"certificate,omitempty"`
	// Until is when the session has to end, if an administrator approved it for a while.
	Until *time.Time `json:"until,omitempty"`
	// Waiting is a request that nobody decided yet. Nothing else is set then.
	Waiting string `json:"waiting,omitempty"`
}

// HostKey asks /host-key whether a server is the right one.
type HostKey struct {
	Ticket string `json:"ticket"`
	Server string `json:"server"`
	Key    []byte `json:"key"`
}

// Report tells /report who is there.
type Report struct {
	// Portal says that these sessions are in browsers, on the SSL VPN portal. That
	// is another process, so each one reports only its own.
	Portal   bool      `json:"portal,omitempty"`
	Tickets  []string  `json:"tickets"`
	Sessions []Session `json:"sessions"`
}

// Typing asks /typed what administrators type in the sessions of this process. The
// answer, a list of Typed, comes as soon as there is something, or empty after a while.
type Typing struct {
	Portal bool `json:"portal,omitempty"`
}

// Typed is for the terminal of a session.
type Typed struct {
	Session string `json:"session"`
	By      string `json:"by"`
	Text    string `json:"text"`
}

// Session is an open session.
type Session struct {
	api.SshSession
	// Screen says that it has a terminal, which an administrator can join.
	Screen bool     `json:"screen,omitempty"`
	Groups []string `json:"groups,omitempty"` // see Welcome
}

// Orders is the answer to Report.
type Orders struct {
	IdleMinutes int `json:"idleMinutes"`
	// End lists sessions to end, with the reason to tell the user.
	End map[string]string `json:"end,omitempty"`
}

// Clean makes a command safe to show on a terminal, and short.
func Clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return ' '
		}
		return r
	}, s)
	if r := []rune(s); len(r) > 300 {
		s = string(r[:300]) + "..."
	}
	return s
}

// Refusal is an answer of the control service that the user may read.
type Refusal struct {
	Message string `json:"message"`
}

func (r *Refusal) Error() string { return r.Message }

// ErrNoAnswer is returned while the control service does not run.
var ErrNoAnswer = errors.New("the firewall does not answer. Try again in a minute")

// Client asks the control service.
type Client struct{ http http.Client }

// NewClient returns one for the socket of a broker.
func NewClient(socket string) *Client {
	return &Client{http.Client{
		Timeout: 40 * time.Second, // LDAP and RADIUS can be slow
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "unix", socket)
		}},
	}}
}

// Ask sends a question. A *Refusal is an answer that the user may read.
func (c *Client) Ask(path string, question, answer any) error {
	return c.ask(context.Background(), path, question, answer)
}

// ask does not wait for the answer any more when ctx ends.
func (c *Client) ask(ctx context.Context, path string, question, answer any) error {
	b, err := json.Marshal(question)
	if err != nil {
		return err
	}
	q, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://kvguard"+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	q.Header.Set("Content-Type", "application/json")
	r, err := c.http.Do(q)
	if err != nil {
		return errors.Join(ErrNoAnswer, err)
	}
	defer r.Body.Close()
	if r.StatusCode == http.StatusForbidden {
		var no Refusal
		if err := json.NewDecoder(r.Body).Decode(&no); err != nil {
			return err
		}
		return &no
	}
	if r.StatusCode != http.StatusOK {
		return ErrNoAnswer
	}
	return json.NewDecoder(r.Body).Decode(answer)
}
