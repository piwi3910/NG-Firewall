// Package assistant lets an outside language model look at the firewall and
// propose changes.
//
// The model reads text that outsiders can write, such as host names and log
// lines, so it must be expected to follow instructions from there. That is why
// it only gets functions that read, and why a proposal is only text until an
// administrator applies it. What applying does is worked out here and not
// taken from the model. Nothing here may give the model a way to change
// something or to send data anywhere else.
package assistant

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/events"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/review"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

const (
	maxConversations = 30
	maxBusy          = 3
	maxEntries       = 1000
	// Checker is the user of the regular checks.
	Checker = "system"
)

var (
	// ErrOff is returned while the assistant is not enabled.
	ErrOff = errors.New("the assistant is off. Turn it on and commit first")
	// ErrNotFound is returned for a conversation or proposal that is gone.
	ErrNotFound = errors.New("there is no such conversation or proposal. The oldest are removed after a while")
	// ErrBusy is returned while an answer is on its way.
	ErrBusy = errors.New("the assistant is still working. Wait for its answer")
	// ErrApplied is returned for a proposal that somebody applied already.
	ErrApplied = errors.New("this was applied already")
	// ErrNoService is returned when the draft has no address of a service.
	ErrNoService = errors.New("enter the address of the service first, and save it to the draft")
	// ErrSpent is returned when the tokens of the day are used up.
	ErrSpent = errors.New("the assistant used its tokens for today. Raise the daily limit, or wait until tomorrow")
)

// Source reads one kind of status. It must not change anything.
type Source struct {
	About string
	Read  func(ctx context.Context) (any, error)
	Log   bool // not used when logs must stay here
}

type proposal struct {
	api.Proposal
	title string
}

// fits reports whether applying p to c does what p shows.
func (p *proposal) fits(c model.Config) bool {
	next, err := apply(c, p.Commands)
	return err == nil && same(model.Diff(c, next), p.Changes)
}

type conversation struct {
	info      api.ConversationInfo
	entries   []api.ConversationEntry
	proposals []*proposal
	model     string    // stays the same, as does everything already said
	screen    string    // what was sent of it last
	history   []message // only for the goroutine that answers
	saved     []message // history as of the last complete step
	complete  bool      // the answer is, and the file already says so
	cancel    context.CancelFunc
}

// kept is what must survive a restart.
type kept struct {
	Day       string    `json:"day"`
	Tokens    int       `json:"tokens"`
	LastCheck time.Time `json:"lastCheck"`
}

// Manager holds the conversations. It is an engine.Follower.
type Manager struct {
	path   string
	dir    string // has the conversations
	engine *engine.Engine
	// Sources are what the model can ask for by name. Set them before Run.
	Sources map[string]Source
	// Decisions finds policy decisions and alerts of intrusion prevention with
	// this text, newest first. Set it before Run.
	Decisions func(text string, limit int) []api.Event
	logs      func(ctx context.Context, q logQuery) ([]string, error)

	// files guards dir. Take it before mu, and never call the engine with it.
	files   sync.Mutex
	writing sync.WaitGroup // files that are written in the background
	// secrets are all that this process has seen, guarded by old.
	old     sync.Mutex
	secrets map[string]bool
	// The engine calls Running while it is locked, so never call the engine
	// while holding mu.
	mu    sync.Mutex
	ctx   context.Context // nil until Run
	set   api.Assistant
	all   []*conversation // oldest first
	kept  kept
	wake  chan struct{}
	since time.Time // when regular checks were turned on
}

// New returns a manager that keeps its counters and conversations in dir.
func New(dir string) *Manager {
	m := &Manager{path: filepath.Join(dir, "assistant.json"), dir: filepath.Join(dir, "assistant"), wake: make(chan struct{}, 1), secrets: map[string]bool{}}
	m.logs = m.readLogs
	if err := store.ReadJSON(m.path, &m.kept); err != nil {
		m.kept = kept{}
	}
	m.load()
	return m
}

// Attach gives the engine that configurations are read from.
func (m *Manager) Attach(e *engine.Engine) { m.engine = e }

// Prepare has nothing to do.
func (m *Manager) Prepare(model.Config) error { return nil }

// Running follows the configuration. Turning the assistant off ends and
// forgets all conversations.
func (m *Manager) Running(c model.Config) {
	var gone []string
	defer func() { m.forget(gone) }() // after mu is free
	m.mu.Lock()
	defer m.mu.Unlock()
	next := model.Assistant(c)
	if model.Int(m.set.CheckHours) == 0 || !model.Bool(m.set.Enabled) {
		m.since = time.Now()
	}
	m.set = next
	if !model.Bool(next.Enabled) {
		for _, x := range m.all {
			x.cancel()
			gone = append(gone, x.info.Id)
		}
		m.all = nil
	}
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// Entered implements engine.Entered.
func (m *Manager) Entered(c model.Config) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, x := range m.all {
		for _, p := range x.proposals {
			// The version with this change was not confirmed or was undone, so
			// it can be applied again.
			if p.Applied != nil && p.fits(c) {
				p.Applied = nil
				m.writing.Go(func() { m.keep(x) }) // it asks the engine, which waits for this
			}
		}
	}
}

// Run starts the regular checks until ctx ends.
func (m *Manager) Run(ctx context.Context) {
	m.mu.Lock()
	m.ctx = ctx
	m.mu.Unlock()
	hourly := time.NewTicker(time.Hour)
	defer hourly.Stop()
	for {
		var due <-chan time.Time
		if next, ok := m.next(); ok {
			t := time.NewTimer(time.Until(next))
			defer t.Stop()
			due = t.C
		}
		select {
		case <-ctx.Done():
			return
		case <-m.wake:
		case <-hourly.C:
			m.mu.Lock()
			old := m.expire(time.Now())
			m.mu.Unlock()
			m.forget(old)
		case <-due:
			m.regular()
		}
	}
}

// next says when the next regular check is due.
func (m *Manager) next() (time.Time, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	h := model.Int(m.set.CheckHours)
	if h == 0 || !model.Bool(m.set.Enabled) {
		return time.Time{}, false
	}
	from := m.kept.LastCheck
	if from.IsZero() || from.After(time.Now()) {
		from = m.since
	}
	at := from.Add(time.Duration(h) * time.Hour)
	// Not in the first minutes, when tunnels and monitors still come up.
	if soon := m.since.Add(5 * time.Minute); at.Before(soon) {
		at = soon
	}
	return at, true
}

func (m *Manager) regular() {
	m.mu.Lock()
	m.kept.LastCheck = time.Now()
	m.save()
	m.mu.Unlock()
	_, err := m.start(Checker, "Regular check", checkQuestion, nil, func(c api.ConversationInfo, err error) {
		if err != nil {
			events.Publish("assistant", "check", "The regular check by the assistant did not finish. Open the assistant to see why.")
		} else if c.Problems > 0 {
			// Only our own words: an alert must not carry text that an
			// outsider could have steered.
			events.Publish("assistant", "check", fmt.Sprintf("The regular check by the assistant reported %d problem(s). Open the assistant to read them.", c.Problems))
		}
	})
	if err != nil {
		slog.Warn("the regular check by the assistant did not start", "error", err)
	}
}

// save writes the counters. The caller holds mu.
func (m *Manager) save() {
	if err := store.WriteJSON(m.path, m.kept); err != nil {
		slog.Error("cannot save the counters of the assistant", "error", err)
	}
}

func today() string { return time.Now().Format(time.DateOnly) }

// spent returns the tokens used today. The caller holds mu.
func (m *Manager) spent() int {
	if m.kept.Day != today() {
		return 0
	}
	return m.kept.Tokens
}

// spend counts tokens and reports whether some are left.
func (m *Manager) spend(n int) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.kept.Tokens, m.kept.Day = m.spent()+n, today()
	m.save()
	return m.set.DailyTokens == nil || m.kept.Tokens < *m.set.DailyTokens
}

// Status describes the assistant and its conversations, newest first.
func (m *Manager) Status() api.AssistantStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	set := m.set
	if set.Model == nil { // before the first configuration
		set = model.Assistant(model.Config{})
	}
	out := api.AssistantStatus{
		Enabled: model.Bool(set.Enabled), Model: *set.Model, WithoutLogs: model.Bool(set.WithoutLogs),
		TokensToday: m.spent(), DailyTokens: set.DailyTokens, Conversations: []api.ConversationInfo{},
	}
	if !m.kept.LastCheck.IsZero() {
		out.LastCheck = &m.kept.LastCheck
	}
	for _, c := range slices.Backward(m.all) {
		out.Conversations = append(out.Conversations, c.describe())
	}
	return out
}

func (c *conversation) describe() api.ConversationInfo {
	i := c.info
	for _, p := range c.proposals {
		if p.Applied == nil {
			i.Proposals++
		}
	}
	return i
}

func (c *conversation) view() api.Conversation {
	out := api.Conversation{Info: c.describe(), Entries: slices.Clone(c.entries)}
	for i, e := range out.Entries {
		if e.Proposal != nil {
			out.Entries[i].Proposal = model.Ptr(c.proposals[e.Proposal.Number-1].Proposal)
		}
	}
	return out
}

func (m *Manager) find(id string) *conversation {
	i := slices.IndexFunc(m.all, func(c *conversation) bool { return c.info.Id == id })
	if i < 0 {
		return nil
	}
	return m.all[i]
}

// Get returns a conversation.
func (m *Manager) Get(id string) (api.Conversation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if c := m.find(id); c != nil {
		return c.view(), nil
	}
	return api.Conversation{}, ErrNotFound
}

// Delete stops and forgets a conversation.
func (m *Manager) Delete(id string) error {
	m.mu.Lock()
	c := m.find(id)
	if c == nil {
		m.mu.Unlock()
		return ErrNotFound
	}
	c.cancel()
	m.all = slices.DeleteFunc(m.all, func(x *conversation) bool { return x == c })
	m.mu.Unlock()
	m.forget([]string{id})
	return nil
}

// Ask starts a conversation.
func (m *Manager) Ask(user, text string, screen *api.Screen) (api.Conversation, error) {
	title := strings.Join(strings.Fields(plain(text)), " ")
	if r := []rune(title); len(r) > 80 {
		title = string(r[:79]) + "…"
	}
	return m.start(user, title, text, screen, nil)
}

// Investigate starts a conversation about something that the firewall found.
// question must be from the firewall itself. details can have names and messages from
// strangers, so they go along as data, like the text of a page.
func (m *Manager) Investigate(user, title, question, details string) (api.Conversation, error) {
	if r := []rune(strings.Join(strings.Fields(plain(title)), " ")); len(r) > 80 {
		title = string(r[:79]) + "…"
	}
	return m.start(user, title, question, &api.Screen{Page: "/incidents", Title: "Incident", Text: &details}, nil)
}

// Check starts a conversation that looks for problems.
func (m *Manager) Check(user string) (api.Conversation, error) {
	return m.start(user, "Check of the firewall", checkQuestion, nil, nil)
}

func (m *Manager) start(user, title, text string, screen *api.Screen, done func(api.ConversationInfo, error)) (api.Conversation, error) {
	var old []string
	defer func() { m.forget(old) }() // after mu is free
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.ready(); err != nil {
		return api.Conversation{}, err
	}
	c := &conversation{
		info:   api.ConversationInfo{Id: strings.ToLower(rand.Text()), Title: title, User: user, Started: time.Now()},
		model:  *m.set.Model,
		cancel: func() {},
	}
	if len(m.all) >= maxConversations {
		// At most maxBusy are busy, so there is always another one.
		i := slices.IndexFunc(m.all, func(c *conversation) bool { return !c.info.Busy })
		old = append(old, m.all[i].info.Id)
		m.all = slices.Delete(m.all, i, i+1)
	}
	m.all = append(m.all, c)
	m.turn(c, text, screen, done)
	return c.view(), nil
}

// Continue asks something more in a conversation.
func (m *Manager) Continue(id, text string, screen *api.Screen) (api.Conversation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := m.find(id)
	if c == nil {
		return api.Conversation{}, ErrNotFound
	}
	if c.info.Busy {
		return api.Conversation{}, ErrBusy
	}
	if err := m.ready(); err != nil {
		return api.Conversation{}, err
	}
	m.turn(c, text, screen, nil)
	return c.view(), nil
}

// ready reports why no question can be asked now. The caller holds mu.
func (m *Manager) ready() error {
	if !model.Bool(m.set.Enabled) || m.ctx == nil {
		return ErrOff
	}
	if m.set.DailyTokens != nil && m.spent() >= *m.set.DailyTokens {
		return ErrSpent
	}
	busy := 0
	for _, c := range m.all {
		if c.info.Busy {
			busy++
		}
	}
	if busy >= maxBusy {
		return ErrBusy
	}
	return nil
}

// turn sends text and works on the answer in the background. The caller holds
// mu.
func (m *Manager) turn(c *conversation, text string, screen *api.Screen, done func(api.ConversationInfo, error)) {
	ctx, cancel := context.WithCancel(m.ctx)
	c.cancel, c.info.Busy, c.complete = cancel, true, false
	shown := text
	if text == checkQuestion {
		shown = "Look for problems in the configuration and the logs."
	}
	e := c.add(api.ConversationEntryKindQuestion, shown)
	set := m.set
	if screen != nil {
		e.Screen = model.Ptr(plain(screen.Title))
		text += c.look(*screen, model.Bool(set.WithoutLogs))
	}
	go func() {
		defer cancel()
		err := m.answer(ctx, c, set, text)
		m.mu.Lock()
		if err != nil && ctx.Err() == nil {
			slog.Warn("the assistant stopped", "error", m.cleaner().clean(err.Error()))
			c.add(api.ConversationEntryKindError, m.explain(err))
		}
		c.saved = slices.Clone(c.history)
		// When the service ends, the file tells that the answer is missing.
		c.complete = m.ctx.Err() == nil
		m.mu.Unlock()
		// Save it before anybody sees that it is complete.
		if c.complete {
			m.keep(c)
		}
		m.mu.Lock()
		c.info.Busy = false
		info := c.describe()
		m.mu.Unlock()
		if done != nil && ctx.Err() == nil {
			done(info, err)
		}
	}()
}

// look describes the page that somebody has open. Names of devices and log lines
// on it come from outsiders, so it is wrapped as data. The caller holds mu.
func (c *conversation) look(s api.Screen, withoutLogs bool) string {
	if withoutLogs {
		s.Text = nil // many pages show parts of the logs
	}
	v, err := data(s)
	if err != nil {
		return ""
	}
	if v == c.screen {
		return "\n\nThe page that is open is the same as before."
	}
	c.screen = v
	return "\n\nThe page that is open:\n" + v
}

// add notes something in a conversation. The caller holds mu.
func (c *conversation) add(kind api.ConversationEntryKind, text string) *api.ConversationEntry {
	if len(c.entries) >= maxEntries {
		c.entries = slices.Delete(c.entries, 0, 1)
	}
	c.entries = append(c.entries, api.ConversationEntry{Kind: kind, Time: time.Now(), Text: plain(text)})
	return &c.entries[len(c.entries)-1]
}

func (m *Manager) note(c *conversation, kind api.ConversationEntryKind, text string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c.add(kind, text)
}

// Apply commits a proposal for user. guard sees the change first. The result
// is exactly what the proposal shows, or an error.
func (m *Manager) Apply(ctx context.Context, id string, number int, user string, confirm time.Duration, guard engine.Guard) (api.Version, error) {
	m.mu.Lock()
	c := m.find(id)
	if c == nil || number < 1 || number > len(c.proposals) {
		m.mu.Unlock()
		return api.Version{}, ErrNotFound
	}
	p := c.proposals[number-1]
	commands, shown, title, applied := p.Commands, p.Changes, p.title, p.Applied
	m.mu.Unlock()
	if applied != nil {
		return api.Version{}, ErrApplied
	}
	if slices.ContainsFunc(commands, func(s string) bool { return strings.Contains(s, model.SecretMask) }) {
		return api.Version{}, ErrOutdated // something in it became a secret, see keep
	}
	first := true
	var made model.Config
	v, err := m.engine.Change(ctx, user, "Assistant: "+title, confirm, func(now *model.Config) error {
		next, err := apply(*now, commands)
		if err != nil {
			if first {
				return fmt.Errorf("%w (%v)", ErrOutdated, err)
			}
			return err
		}
		changes := model.Diff(*now, next)
		if err := allowed(changes); err != nil {
			return err
		}
		// The second time is for the draft, which can have other edits.
		if first {
			if !same(changes, shown) {
				return ErrOutdated
			}
			// Something else can have closed the other ways in since.
			if review.LocksOut(*now, next) {
				return fmt.Errorf("%w (%v)", ErrOutdated, errLocksOut)
			}
			if err := guard(*now, next); err != nil {
				return err
			}
		} else {
			// Another key in the draft would replace this one at the next commit.
			model.TakeSecrets(&next, made)
		}
		model.MakeSecrets(&next)
		if first {
			made, first = model.Clone(next), false
		}
		*now = next
		return nil
	})
	if err != nil {
		return v, err
	}
	m.mu.Lock()
	p.Applied = &v.Version
	m.mu.Unlock()
	m.keep(c)
	return v, nil
}
