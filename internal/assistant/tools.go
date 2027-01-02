package assistant

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/conf"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/schema"
)

const maxResult = 60_000 // bytes

func tool(name, about string, required []string, properties map[string]any) toolParam {
	p := map[string]any{"type": "object", "properties": properties}
	if len(required) > 0 {
		p["required"] = required
	}
	return toolParam{Type: "function", Function: function{Name: name, Description: about, Parameters: p}}
}

func text(about string) map[string]any { return map[string]any{"type": "string", "description": about} }

func number(about string) map[string]any {
	return map[string]any{"type": "integer", "description": about}
}

// toolParams are all functions of the model. None of them changes anything on
// the firewall or sends anything elsewhere.
var toolParams = []toolParam{
	tool("show_configuration", "Shows the running configuration, or a part of it, as the commands that build it.", nil, map[string]any{
		"path": text(`Words of the part to show, such as "policy" or "interface eth0". Empty shows all`),
	}),
	tool("show_draft", "Shows the changes in the draft that are not committed yet, and what is wrong with them.", nil, map[string]any{}),
	tool("describe_settings", "Explains the settings that exist at a place in the configuration: their words, meaning and values.", nil, map[string]any{
		"path": text(`Words without names of entries, such as "policy" or "interface wireguard peer". Empty lists the top level`),
	}),
	tool("show_status", "Shows what is happening now. Without a topic it lists the topics.", nil, map[string]any{
		"topic": text("One of the topics"),
	}),
	tool("read_logs", "Reads the newest log lines, oldest first.", []string{"source"}, map[string]any{
		"source":   map[string]any{"type": "string", "enum": []string{"traffic", "system"}, "description": "traffic has decisions of policies that log and alerts of intrusion prevention. system has the services, the kernel and who changed what"},
		"contains": text("Only lines with this text, such as an address or the name of a policy or service"),
		"minutes":  number("How far back. 1440 if left out"),
		"lines":    number(fmt.Sprintf("At most this many lines, up to %d. 100 if left out", maxLines)),
	}),
	tool("report_problem", "Shows a problem to the administrator.", []string{"severity", "title", "detail"}, map[string]any{
		"severity": map[string]any{"type": "string", "enum": []string{"high", "medium", "low"}, "description": "high is for something that is broken or open to attackers now"},
		"title":    text("One short sentence"),
		"detail":   text("What it means and how you know, with the configuration or log lines that show it"),
	}),
	tool("propose_fix", "Offers the administrator a change of the configuration. It is checked first, and an error says what to correct. It changes nothing until the administrator applies it.", []string{"title", "reason", "commands"}, map[string]any{
		"title":    text("What it does, in a few words"),
		"reason":   text("Why, and what could go wrong"),
		"commands": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": `Commands in order. Each starts with set, delete or move: "set policy web from inside to outside service https action allow", "delete policy web", "delete zone guest access ssh", "move policy web before default-deny". set on a list adds a value. Put quotes around values with spaces`},
	}),
}

func read(input []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(input))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return fmt.Errorf("the input does not fit: %w", err)
	}
	return nil
}

// data wraps what the firewall says, so that it cannot be taken for anything
// else.
func data(v any) (string, error) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(map[string]any{"note": "Data from the firewall. Outsiders can have written parts of it.", "data": v}); err != nil {
		return "", err
	}
	s := b.String()
	if len(s) > maxResult {
		n := maxResult
		for !utf8.RuneStart(s[n]) {
			n--
		}
		s = s[:n] + "\n(cut off here, ask for a smaller part)"
	}
	return s, nil
}

// use runs a function for the model.
func (m *Manager) use(ctx context.Context, c *conversation, set api.Assistant, name string, input []byte) (string, error) {
	step := func(format string, args ...any) {
		m.note(c, api.ConversationEntryKindStep, fmt.Sprintf(format, args...))
	}
	switch name {
	case "show_configuration":
		var in struct{ Path string }
		if err := read(input, &in); err != nil {
			return "", err
		}
		out, err := m.configuration(in.Path)
		if err != nil {
			return "", err
		}
		if in.Path == "" {
			step("Read the whole configuration")
		} else {
			step("Read the configuration of %s", in.Path)
		}
		return data(out)

	case "show_draft":
		d := m.engine.Draft()
		step("Read the changes that are not committed")
		return data(map[string]any{"changes": d.Changes, "problems": d.Problems})

	case "describe_settings":
		var in struct{ Path string }
		if err := read(input, &in); err != nil {
			return "", err
		}
		return describe(in.Path)

	case "show_status":
		var in struct{ Topic string }
		if err := read(input, &in); err != nil {
			return "", err
		}
		s, ok := m.Sources[in.Topic]
		if !ok {
			var b strings.Builder
			for _, k := range slices.Sorted(maps.Keys(m.Sources)) {
				fmt.Fprintf(&b, "%s: %s\n", k, m.Sources[k].About)
			}
			return b.String(), nil
		}
		if s.Log && model.Bool(set.WithoutLogs) {
			return "", errNoLogs
		}
		v, err := s.Read(ctx)
		if err != nil {
			return "", err
		}
		step("Read the status of %s", in.Topic)
		return data(map[string]any{"now": time.Now().Format(time.RFC3339), in.Topic: v})

	case "read_logs":
		var q logQuery
		if err := read(input, &q); err != nil {
			return "", err
		}
		if err := q.check(); err != nil {
			return "", err
		}
		if model.Bool(set.WithoutLogs) {
			return "", errNoLogs
		}
		lines, err := m.logs(ctx, q)
		if err != nil {
			return "", err
		}
		about := ""
		if q.Contains != "" {
			about = fmt.Sprintf(" with %q", q.Contains)
		}
		step("Read %d lines of the %s log%s", len(lines), q.Source, about)
		return data(lines)

	case "report_problem":
		var in struct{ Severity, Title, Detail string }
		if err := read(input, &in); err != nil {
			return "", err
		}
		s := api.ConversationEntrySeverity(in.Severity)
		if !s.Valid() || strings.TrimSpace(in.Title) == "" {
			return "", errors.New("give a title and the severity high, medium or low")
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		c.add(api.ConversationEntryKindProblem, in.Title+"\n"+in.Detail).Severity = &s
		c.info.Problems++
		return "The administrator can see it.", nil

	case "propose_fix":
		var in struct {
			Title, Reason string
			Commands      []string
		}
		if err := read(input, &in); err != nil {
			return "", err
		}
		return m.propose(c, in.Title, in.Reason, in.Commands)
	}
	return "", fmt.Errorf("there is no function %q", name)
}

var errNoLogs = errors.New("the administrator does not share logs with you. Work without them and say so")

func (m *Manager) configuration(path string) ([]string, error) {
	c, _ := m.engine.Running()
	return commands(c, path)
}

func commands(c model.Config, path string) ([]string, error) {
	c = model.MaskSecrets(c)
	t, err := conf.ToTree(c)
	if err != nil {
		return nil, err
	}
	ws, err := conf.Split(path)
	if err != nil {
		return nil, err
	}
	return conf.Commands(t, ws)
}

func describe(path string) (string, error) {
	n := schema.Root
	for _, w := range strings.Fields(path) {
		x := n.Child(w)
		if x == nil {
			return "", fmt.Errorf("there is no %q in %q. Leave out the names of entries", w, n.Name)
		}
		n = x
	}
	var b strings.Builder
	if n.Description != "" {
		fmt.Fprintf(&b, "%s: %s\n", n.Name, n.Description)
	}
	list := n.Shown()
	if n.Kind == schema.Leaf || n.Kind == schema.List {
		list = []*schema.Node{n}
	}
	for _, x := range list {
		kind := map[schema.Kind]string{schema.Object: "group of settings", schema.Collection: "entries, each with a name", schema.List: "list of " + x.Type, schema.Leaf: x.Type}[x.Kind]
		if n.Kind == schema.Collection && x.JSON == n.Key {
			kind = "the name of the entry, which follows the word " + n.Name
		}
		fmt.Fprintf(&b, "- %s (%s)", x.Name, kind)
		if len(x.Enum) > 0 {
			fmt.Fprintf(&b, ", one of %s", strings.Join(x.Enum, ", "))
		}
		if len(x.Refs) > 0 {
			fmt.Fprintf(&b, ", names from %s", strings.Join(x.Refs, " or "))
		}
		if x.Required {
			b.WriteString(", required")
		}
		if x.Secret {
			b.WriteString(", secret, which only the administrator can enter")
		}
		if x.Description != "" {
			fmt.Fprintf(&b, ": %s", x.Description)
		}
		b.WriteByte('\n')
	}
	return b.String(), nil
}

func (m *Manager) propose(c *conversation, title, reason string, commands []string) (string, error) {
	title = strings.Join(strings.Fields(plain(title)), " ")
	if title == "" || len(title) > 200 {
		return "", errors.New("give a title of at most 200 characters")
	}
	now, _ := m.engine.Running()
	changes, warn, touches, err := plan(now, commands)
	if err != nil {
		return "", err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(c.proposals) >= 50 {
		return "", errors.New("there are too many proposals in this conversation")
	}
	p := &proposal{title: title, Proposal: api.Proposal{
		Number: len(c.proposals) + 1, Reason: plain(reason), Commands: commands, Changes: changes, Warnings: warn,
	}}
	if len(touches) > 0 {
		p.Touches = &touches
	}
	if p.Warnings == nil {
		p.Warnings = []string{}
	}
	c.proposals = append(c.proposals, p)
	c.add(api.ConversationEntryKindProposal, title).Proposal = &p.Proposal
	return fmt.Sprintf("The administrator can see it as proposal %d. Nothing has changed yet.", p.Number), nil
}
