package assistant

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

// Conversations survive a restart, because every update restarts the service.
// Each has a file of its own that only root can read. Secrets are replaced in
// it, as in what goes to the service. The files are not part of the
// configuration, so they are in no backup and go to no other firewall.

const (
	maxAge  = 30 * 24 * time.Hour // since the last entry
	maxFile = 4 << 20             // of what the model has read, in bytes
)

// file is a conversation on the disk.
type file struct {
	Info      api.ConversationInfo    `json:"info"`
	Entries   []api.ConversationEntry `json:"entries"`
	Proposals []fileProposal          `json:"proposals"`
	Model     string                  `json:"model"`
	History   []message               `json:"history"`
}

type fileProposal struct {
	api.Proposal
	Title string `json:"title"`
}

func (m *Manager) file(id string) string { return filepath.Join(m.dir, id+".json") }

// load reads the conversations from before a restart.
func (m *Manager) load() {
	es, err := os.ReadDir(m.dir)
	if err != nil {
		if !os.IsNotExist(err) {
			slog.Error("cannot read the conversations with the assistant", "error", err)
		}
		return
	}
	for _, e := range es {
		path := filepath.Join(m.dir, e.Name())
		var f file
		err := store.ReadJSON(path, &f)
		if err == nil {
			err = f.check(strings.TrimSuffix(e.Name(), ".json"))
		}
		if err != nil {
			// Also what a power cut left of a file.
			slog.Warn("a conversation with the assistant cannot be read and is removed", "file", e.Name(), "error", err)
			_ = os.Remove(path)
			continue
		}
		c := &conversation{info: f.Info, entries: f.Entries, model: f.Model, history: f.History, cancel: func() {}}
		for _, p := range f.Proposals {
			c.proposals = append(c.proposals, &proposal{p.Proposal, p.Title})
		}
		if len(c.history) > 0 {
			c.history[0].Content = instructions // an update can have newer ones
		}
		c.saved = slices.Clone(c.history)
		if c.info.Busy {
			c.info.Busy = false
			last := c.entries[len(c.entries)-1].Time // a restart is no use of it
			c.add(api.ConversationEntryKindError, "The firewall restarted before this answer was complete. Ask again to go on.").Time = last
		}
		m.all = append(m.all, c)
	}
	slices.SortFunc(m.all, func(a, b *conversation) int { return a.info.Started.Compare(b.info.Started) })
	old := m.expire(time.Now())
	for len(m.all) > maxConversations {
		old, m.all = append(old, m.all[0].info.Id), m.all[1:]
	}
	m.forget(old)
}

// check reports what would not fit together later.
func (f *file) check(id string) error {
	if f.Info.Id != id || id == "" || len(f.Entries) == 0 {
		return fmt.Errorf("it is not a conversation")
	}
	for i, p := range f.Proposals {
		if p.Number != i+1 {
			return fmt.Errorf("proposal %d is missing", i+1)
		}
	}
	for _, e := range f.Entries {
		if e.Proposal != nil && (e.Proposal.Number < 1 || e.Proposal.Number > len(f.Proposals)) {
			return fmt.Errorf("proposal %d is missing", e.Proposal.Number)
		}
	}
	return nil
}

// expire drops what nobody used for long, and returns the ids. The caller holds
// mu and then calls forget without it.
func (m *Manager) expire(now time.Time) (old []string) {
	m.all = slices.DeleteFunc(m.all, func(c *conversation) bool {
		if c.info.Busy || now.Sub(c.entries[len(c.entries)-1].Time) < maxAge {
			return false
		}
		old = append(old, c.info.Id)
		return true
	})
	return old
}

// forget removes the files of conversations that are not in m.all any more. The
// caller must not hold mu.
func (m *Manager) forget(ids []string) {
	m.files.Lock()
	defer m.files.Unlock()
	for _, id := range ids {
		if err := os.Remove(m.file(id)); err != nil && !os.IsNotExist(err) {
			slog.Error("cannot remove a conversation with the assistant", "error", err)
		}
	}
}

// keep writes c to the disk. The caller holds neither mu nor a lock of the
// engine.
func (m *Manager) keep(c *conversation) {
	// This asks the engine, which can be waiting for files in Running.
	clean := m.cleaner()
	m.files.Lock()
	defer m.files.Unlock()
	m.mu.Lock()
	if !slices.Contains(m.all, c) {
		m.mu.Unlock()
		return // deleted meanwhile
	}
	f := file{Info: c.info, Entries: slices.Clone(c.entries), Model: c.model, History: slices.Clone(c.saved)}
	f.Info.Busy = f.Info.Busy && !c.complete
	for _, p := range c.proposals {
		f.Proposals = append(f.Proposals, fileProposal{p.Proposal, p.title})
	}
	m.mu.Unlock()
	f.clean(clean)
	for size(f.History) > maxFile {
		if !makeRoom(f.History) {
			f.History = nil // the text stays for people, and the model starts anew
		}
	}
	b, err := json.Marshal(f)
	if err == nil {
		err = os.MkdirAll(m.dir, 0o700)
	}
	if err == nil {
		err = store.Write(m.file(f.Info.Id), b, 0o600)
	}
	if err != nil {
		slog.Error("cannot save a conversation with the assistant", "error", err)
	}
}

func size(history []message) int {
	n := 0
	for _, x := range history {
		if s, ok := x.Content.(string); ok {
			n += len(s)
		}
		for _, c := range x.Calls {
			n += len(c)
		}
		n += len(x.Reasoning) + len(x.ReasoningDetails)
	}
	return n
}

// clean replaces the secrets. It must not change what f shares with the
// conversation.
func (f *file) clean(c cleaner) {
	all := func(l []string) []string {
		out := make([]string, len(l))
		for i, s := range l {
			out[i] = c.clean(s)
		}
		return out
	}
	maybe := func(s *string) *string {
		if s == nil {
			return nil
		}
		return model.Ptr(c.clean(*s))
	}
	f.Info.Title = c.clean(f.Info.Title)
	for i := range f.Entries {
		e := &f.Entries[i]
		e.Text, e.Screen = c.clean(e.Text), maybe(e.Screen)
		if e.Proposal != nil {
			e.Proposal = &api.Proposal{Number: e.Proposal.Number} // the rest is in Proposals
		}
	}
	for i := range f.Proposals {
		p := &f.Proposals[i]
		p.Title, p.Reason, p.Commands, p.Warnings = c.clean(p.Title), c.clean(p.Reason), all(p.Commands), all(p.Warnings)
		p.Changes = slices.Clone(p.Changes)
		for j := range p.Changes {
			x := &p.Changes[j]
			x.Path, x.Before, x.After = all(x.Path), maybe(x.Before), maybe(x.After)
		}
	}
	for i := range f.History {
		x := &f.History[i]
		if s, ok := x.Content.(string); ok {
			x.Content = c.clean(s)
		}
		x.Calls = slices.Clone(x.Calls)
		for j := range x.Calls {
			x.Calls[j] = c.cleanJSON(x.Calls[j], true)
		}
		x.Reasoning, x.ReasoningDetails = c.cleanJSON(x.Reasoning, false), c.cleanJSON(x.ReasoningDetails, false)
	}
}

// cleanJSON cleans the texts in b, also those in the arguments of a call, which
// are JSON in a text. Of a call it leaves the names alone that join it to its
// function and its result. It keeps b as it is when there is nothing to replace.
func (c cleaner) cleanJSON(b json.RawMessage, call bool) json.RawMessage {
	if len(b) == 0 {
		return b
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var v any
	if d.Decode(&v) != nil {
		return nil
	}
	var walk func(v any) any
	walk = func(v any) any {
		switch v := v.(type) {
		case string:
			if t := strings.TrimSpace(v); (strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[")) && json.Valid([]byte(t)) {
				return string(c.cleanJSON(json.RawMessage(v), false))
			}
			return c.clean(v)
		case []any:
			for i := range v {
				v[i] = walk(v[i])
			}
		case map[string]any:
			for k := range v {
				if s, ok := v[k].(string); ok && len(s) >= 3 && secretName.MatchString(k) {
					v[k] = model.SecretMask
				} else {
					v[k] = walk(v[k])
				}
			}
		}
		return v
	}
	before, _ := json.Marshal(v)
	if x, ok := v.(map[string]any); ok && call {
		id, kind := x["id"], x["type"]
		f, _ := x["function"].(map[string]any)
		name := f["name"]
		walk(v)
		for k, was := range map[string]any{"id": id, "type": kind} {
			if was != nil {
				x[k] = was
			}
		}
		if name != nil {
			f["name"] = name
		}
	} else {
		v = walk(v)
	}
	after, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	if bytes.Equal(before, after) {
		return b
	}
	return after
}
