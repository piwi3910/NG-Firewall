package broker

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/bastion"
	"github.com/azrtydxb/Kuvryn-Guard/internal/events"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

const (
	// patience is how long a user can wait for approval.
	patience = 15 * time.Minute
	// left is how long a request stays when nobody asks about it any more.
	left = 15 * time.Second
	// maxWaiting limits the requests of one user.
	maxWaiting = 5
)

// ErrOwnRequest is returned to somebody who approves their own session.
var ErrOwnRequest = errors.New("somebody else has to approve your own session")

// request is a session that waits for approval.
type request struct {
	api.SshRequest
	ticket  string
	seen    time.Time
	decided bool
	approve bool
	until   *time.Time
}

// grant is what an administrator approved for a while.
type grant struct{ user, server string }

// tidy forgets requests whose user is gone. b.mu is held.
func (b *Broker) tidy(now time.Time) {
	for id, r := range b.waiting {
		if now.Sub(r.seen) > left {
			delete(b.waiting, id)
		}
	}
	for g, until := range b.granted {
		if now.After(until) {
			delete(b.granted, g)
		}
	}
}

// approved reports whether a session may start. Otherwise it returns the request that waits.
func (b *Broker) approved(q bastion.Connect, t ticket, s api.SshServer) (string, *time.Time, error) {
	now := time.Now()
	b.mu.Lock()
	defer b.mu.Unlock()
	b.tidy(now)
	if q.Request == "" {
		if until, ok := b.granted[grant{t.login.User, s.Name}]; ok {
			return "", &until, nil
		}
		n := 0
		for _, r := range b.waiting {
			if r.User == t.login.User {
				n++
			}
		}
		if n >= maxWaiting {
			return "", nil, refuse("too many of your sessions wait for approval")
		}
		r := &request{ticket: q.Ticket, seen: now, SshRequest: api.SshRequest{
			Id: strings.ToLower(rand.Text()[:12]), User: t.login.User, Address: t.addr, Server: s.Name, Kind: api.SshRequestKind(q.Kind), Asked: now.UTC()}}
		if c := bastion.Clean(q.Command); c != "" {
			r.Command = &c
		}
		b.waiting[r.Id] = r
		go events.Publish("ssh-request", s.Name, fmt.Sprintf("%s asks for an SSH session on %s and waits for approval, under Remote access, SSH bastion.", r.User, s.Name))
		return r.Id, nil, nil
	}
	r := b.waiting[q.Request]
	if r == nil || r.ticket != q.Ticket || r.Server != s.Name || string(r.Kind) != string(q.Kind) || model.Str(r.Command) != bastion.Clean(q.Command) {
		return "", nil, refuse("the request for approval is over. Connect again")
	}
	r.seen = now
	switch {
	case r.decided && r.approve:
		delete(b.waiting, r.Id)
		return "", r.until, nil
	case r.decided:
		delete(b.waiting, r.Id)
		return "", nil, refuse("an administrator denied this session")
	case now.Sub(r.Asked) > patience:
		delete(b.waiting, r.Id)
		return "", nil, refuse("nobody approved this session in time")
	}
	return r.Id, nil, nil
}

// Decide approves or denies a request in the name of an administrator. It returns what
// it was about.
func (b *Broker) Decide(id, by string, d api.SshDecision) (string, error) {
	now := time.Now()
	b.mu.Lock()
	defer b.mu.Unlock()
	b.tidy(now)
	r := b.waiting[id]
	if r == nil || r.decided {
		return "", ErrNotFound
	}
	about := r.User + " on " + r.Server
	if d.Approve && r.User == by {
		return about, ErrOwnRequest
	}
	r.decided, r.approve = true, d.Approve
	if !d.Approve {
		return about + ", denied", nil
	}
	if d.Minutes == nil {
		return about + ", approved once", nil
	}
	until := now.Add(time.Duration(*d.Minutes) * time.Minute).UTC()
	r.until = &until
	b.granted[grant{r.User, r.Server}] = until
	return fmt.Sprintf("%s, approved for %d minutes", about, *d.Minutes), nil
}

// requests lists who waits. b.mu is held.
func (b *Broker) requests() *[]api.SshRequest {
	b.tidy(time.Now())
	out := []api.SshRequest{}
	for _, r := range b.waiting {
		if !r.decided {
			out = append(out, r.SshRequest)
		}
	}
	slices.SortFunc(out, func(x, y api.SshRequest) int { return x.Asked.Compare(y.Asked) })
	return &out
}

// certificate makes a key and a certificate for one connection of a user to an account.
func certificate(authority []byte, user, account string) (key, cert []byte, err error) {
	ca, err := ssh.ParsePrivateKey(authority)
	if err != nil {
		return nil, nil, err
	}
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	p, err := ssh.NewPublicKey(pub)
	if err != nil {
		return nil, nil, err
	}
	block, err := ssh.MarshalPrivateKey(private, "")
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	c := &ssh.Certificate{
		Key: p, CertType: ssh.UserCert, KeyId: user, ValidPrincipals: []string{account},
		// The clock of the server can be wrong by some minutes.
		ValidAfter: uint64(now.Add(-5 * time.Minute).Unix()), ValidBefore: uint64(now.Add(5 * time.Minute).Unix()),
		Permissions: ssh.Permissions{Extensions: map[string]string{"permit-pty": ""}},
	}
	if err := c.SignCert(rand.Reader, ca); err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(block), c.Marshal(), nil
}

// following is a recording that goes on. It waits at the end until the session is over.
type following struct {
	*os.File
	live func() bool
}

func (f following) Read(p []byte) (int, error) {
	for {
		// What came before the end of the session has to be read after it.
		live := f.live()
		n, err := f.File.Read(p)
		if n > 0 || !live || err != nil && !errors.Is(err, io.EOF) {
			return n, err
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// live reports whether a session is open. A new one shows up in a moment.
func (b *Broker) live(id string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, r := range b.reports {
		if time.Since(r.at) < silence && slices.ContainsFunc(r.sessions, func(s bastion.Session) bool { return s.Id == id }) {
			return true
		}
	}
	return false
}

// Follow opens a recording that goes on until its session ends.
func (b *Broker) Follow(id string) (*following, error) {
	f, err := b.open(id)
	if err != nil {
		return nil, err
	}
	return &following{f, func() bool { return b.live(id) }}, nil
}
