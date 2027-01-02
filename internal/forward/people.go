package forward

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"sync"
	"time"
)

const (
	// provenFor is how long a password counts before kvguardd checks it again.
	provenFor = 4 * time.Minute
	// PersonFor is how long kvguardd takes an address for that of a person who
	// was not checked again. It is longer, so there is no gap.
	PersonFor = 3 * provenFor
	// answerWithin includes the time that an LDAP or RADIUS service takes.
	answerWithin = 25 * time.Second
)

var (
	errSignIn   = errors.New("sign in with your account of this firewall first")
	errNobody   = errors.New("this name and password are not right")
	errNoAnswer = errors.New("nobody can sign in at the moment")
)

// Question asks kvguardd whether a password is right.
type Question struct {
	ID       uint64 `json:"id"`
	Address  string `json:"address"`
	User     string `json:"user"`
	Password string `json:"password"`
}

// Answer is what kvguardd says to it.
type Answer struct {
	ID uint64 `json:"id"`
	OK bool   `json:"ok"`
	// Wrong says that the person may not use the proxy. Otherwise it was not
	// possible to find out.
	Wrong bool `json:"wrong,omitempty"`
}

// person is who signed in at an address. The password stays in memory as long
// as the address is in use, to notice when the account is turned off.
type person struct {
	user, password string
	proven         time.Time
	of             netip.Addr // the address that the device uses for the proxy
}

// people knows who is behind which address.
type people struct {
	questions chan Question

	mu      sync.Mutex
	known   map[netip.Addr]person
	waiting map[uint64]chan Answer
	last    uint64
	key     [32]byte
}

func newPeople() *people {
	p := &people{questions: make(chan Question, 64), known: map[netip.Addr]person{}, waiting: map[uint64]chan Answer{}}
	_, _ = rand.Read(p.key[:])
	return p
}

// same compares without telling by the time it takes how much is right.
func (p *people) same(a, b string) bool {
	sum := func(s string) []byte {
		h := hmac.New(sha256.New, p.key[:])
		h.Write([]byte(s))
		return h.Sum(nil)
	}
	return hmac.Equal(sum(a), sum(b))
}

func (p *people) name(a netip.Addr) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.known[a].user
}

// here reports whether somebody signed in at a and was checked lately.
func (p *people) here(a netip.Addr) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	k, ok := p.known[a]
	return ok && time.Since(k.proven) < PersonFor
}

// check signs a person in at an address.
func (p *people) check(ctx context.Context, a netip.Addr, user, password string) error {
	return p.checkFor(ctx, a, a, user, password)
}

func (p *people) checkFor(ctx context.Context, a, of netip.Addr, user, password string) error {
	if user == "" || len(user) > 256 || len(password) > 1024 {
		return errNobody
	}
	p.mu.Lock()
	k, ok := p.known[a]
	p.mu.Unlock()
	if ok && k.user == user && p.same(k.password, password) && time.Since(k.proven) < provenFor {
		return nil
	}
	return p.ask(ctx, a, of, user, password)
}

func (p *people) ask(ctx context.Context, a, of netip.Addr, user, password string) error {
	answer := make(chan Answer, 1)
	p.mu.Lock()
	p.last++
	id := p.last
	p.waiting[id] = answer
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		delete(p.waiting, id)
		p.mu.Unlock()
	}()
	ctx, cancel := context.WithTimeout(ctx, answerWithin)
	defer cancel()
	select {
	case p.questions <- Question{ID: id, Address: a.String(), User: user, Password: password}:
	case <-ctx.Done():
		return errNoAnswer
	}
	select {
	case r := <-answer:
		switch {
		case r.OK:
			p.mu.Lock()
			p.known[a] = person{user, password, time.Now(), of}
			p.mu.Unlock()
			return nil
		case r.Wrong:
			return errNobody
		}
	case <-ctx.Done():
	}
	return errNoAnswer
}

// also signs the person at a in at another address of the same device.
func (p *people) also(ctx context.Context, a, other netip.Addr) error {
	p.mu.Lock()
	k, ok := p.known[a]
	p.mu.Unlock()
	if !ok {
		return nil
	}
	return p.checkFor(ctx, other, a, k.user, k.password)
}

// again checks everybody who has open connections once more, and forgets the
// others. Who may not use the proxy any longer loses them.
func (p *people) again(ctx context.Context, wanted bool, busy func(netip.Addr) bool, drop func(netip.Addr)) {
	p.mu.Lock()
	due := map[netip.Addr]person{}
	for a, k := range p.known {
		if !wanted || !busy(k.of) && time.Since(k.proven) > PersonFor {
			delete(p.known, a)
		} else if busy(k.of) && time.Since(k.proven) > provenFor-time.Minute {
			due[a] = k
		}
	}
	p.mu.Unlock()
	for a, k := range due {
		if errors.Is(p.ask(ctx, a, k.of, k.user, k.password), errNobody) {
			p.mu.Lock()
			delete(p.known, a)
			p.mu.Unlock()
			drop(k.of)
		}
	}
}

// handler answers kvguardd, which is the only one that can open the socket.
func (p *Proxy) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, _ *http.Request) { _ = json.NewEncoder(w).Encode(p.Status()) })
	mux.HandleFunc("GET /questions", func(w http.ResponseWriter, r *http.Request) { stream(w, r, p.people.questions) })
	mux.HandleFunc("GET /refusals", func(w http.ResponseWriter, r *http.Request) { stream(w, r, p.refusals) })
	mux.HandleFunc("POST /answer", func(w http.ResponseWriter, r *http.Request) {
		var a Answer
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&a); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		p.people.mu.Lock()
		if c := p.people.waiting[a.ID]; c != nil {
			select {
			case c <- a:
			default:
			}
		}
		p.people.mu.Unlock()
	})
	return mux
}

// stream writes one line for each value of c until the other side is gone.
func stream[T any](w http.ResponseWriter, r *http.Request, c <-chan T) {
	out, flush := json.NewEncoder(w), http.NewResponseController(w)
	_ = flush.Flush()
	for {
		select {
		case <-r.Context().Done():
			return
		case x := <-c:
			if out.Encode(x) != nil || flush.Flush() != nil {
				return
			}
		}
	}
}
