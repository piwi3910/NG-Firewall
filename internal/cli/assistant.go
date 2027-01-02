package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/conf"
)

func questionArg(*CLI, []string) []Option { return []Option{{"<text>", "Your question"}} }

func (c *CLI) assistantStatus(ctx context.Context) (api.AssistantStatus, error) {
	var s api.AssistantStatus
	r, err := c.Client.GetAssistant(ctx)
	return s, read(r, err, &s)
}

// current finds the conversation that reply and apply are about.
func (c *CLI) current(ctx context.Context) (string, error) {
	if c.conversation != "" {
		return c.conversation, nil
	}
	s, err := c.assistantStatus(ctx)
	if err != nil {
		return "", err
	}
	if len(s.Conversations) == 0 {
		return "", errors.New("there is no conversation yet. Start with: assistant ask <text>")
	}
	return s.Conversations[0].Id, nil
}

func (c *CLI) assistant(ctx context.Context, ws []string) error {
	op, err := conf.Pick(arg(ws, 0), []string{"ask", "reply", "check", "apply", "models", "delete"})
	if err != nil {
		return errors.New("use: assistant ask|reply|check|apply|models|delete")
	}
	q := api.Question{Text: strings.Join(ws[1:], " ")}
	var v api.Conversation
	seen := 0
	switch op {
	case "models":
		return c.assistantModels(ctx)
	case "delete":
		return c.deleteConversation(ctx, arg(ws, 1))
	case "ask":
		r, err := c.Client.AskAssistant(ctx, q)
		if err := read(r, err, &v); err != nil {
			return err
		}
	case "check":
		r, err := c.Client.CheckWithAssistant(ctx)
		if err := read(r, err, &v); err != nil {
			return err
		}
	case "reply":
		id, err := c.current(ctx)
		if err != nil {
			return err
		}
		r, err := c.Client.ContinueConversation(ctx, id, q)
		if err := read(r, err, &v); err != nil {
			return err
		}
		// What was there before the question is on the screen already.
		for seen = len(v.Entries); seen > 0 && v.Entries[seen-1].Kind != api.ConversationEntryKindQuestion; seen-- {
		}
	case "apply":
		n, err := strconv.Atoi(arg(ws, 1))
		m := 5
		if err == nil && len(ws) > 2 {
			m, err = strconv.Atoi(ws[2])
		}
		if err != nil {
			return errors.New("use: assistant apply <number> [minutes to confirm, 0 for none]")
		}
		id, err := c.current(ctx)
		if err != nil {
			return err
		}
		var v api.Version
		r, err := c.Client.ApplyProposal(ctx, id, n, api.ApplyRequest{ConfirmMinutes: &m})
		if err := read(r, err, &v); err != nil {
			return err
		}
		fmt.Fprintf(c.Out, "Version %d is running\n", v.Version)
		if v.ConfirmBy != nil {
			fmt.Fprintf(c.Out, "Type confirm before %s, or the previous version returns\n", v.ConfirmBy.Local().Format("15:04:05"))
		}
		return nil
	}
	return c.follow(ctx, v, seen)
}

// follow shows a conversation until the assistant is done. Of it, seen entries are
// on the screen already.
func (c *CLI) follow(ctx context.Context, v api.Conversation, seen int) error {
	c.conversation = v.Info.Id
	for start := time.Now(); ; {
		c.entries(v.Entries[min(seen, len(v.Entries)):])
		seen = max(seen, len(v.Entries))
		if !v.Info.Busy {
			return nil
		}
		if time.Since(start) > 5*time.Minute {
			fmt.Fprintln(c.Out, "It is still working. Look again later with: show assistant 1")
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
		r, err := c.Client.GetConversation(ctx, v.Info.Id)
		v = api.Conversation{}
		if err := read(r, err, &v); err != nil {
			return err
		}
	}
}

func (c *CLI) showAssistant(ctx context.Context, which string) error {
	s, err := c.assistantStatus(ctx)
	if err != nil {
		return err
	}
	if which != "" {
		n, err := strconv.Atoi(which)
		if err != nil || n < 1 || n > len(s.Conversations) {
			return errors.New("use: show assistant [number]")
		}
		var v api.Conversation
		r, err := c.Client.GetConversation(ctx, s.Conversations[n-1].Id)
		if err := read(r, err, &v); err != nil {
			return err
		}
		c.conversation = v.Info.Id
		c.entries(v.Entries)
		return nil
	}
	if !s.Enabled {
		fmt.Fprintln(c.Out, "The assistant is off. To use it: set assistant enabled url <address> api-key <key> model <name>")
		return nil
	}
	limit := ""
	if s.DailyTokens != nil {
		limit = fmt.Sprintf(" of %d", *s.DailyTokens)
	}
	fmt.Fprintf(c.Out, "Model %s, %d%s tokens used today\n", s.Model, s.TokensToday, limit)
	if s.LastCheck != nil {
		fmt.Fprintf(c.Out, "Last regular check at %s\n", stamp(*s.LastCheck))
	}
	if len(s.Conversations) == 0 {
		return nil
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "\tSTARTED\tUSER\tPROBLEMS\tOPEN FIXES\tSUBJECT")
		for i, x := range s.Conversations {
			fmt.Fprintf(w, "%d\t%s\t%s\t%d\t%d\t%s\n", i+1, stamp(x.Started), x.User, x.Problems, x.Proposals, x.Title)
		}
	})
	return nil
}

// quote marks every line from the outside service, so that its words cannot
// look like those of the firewall. The firewall already removed characters
// that could control the terminal.
func quote(s string) string { return "| " + strings.ReplaceAll(s, "\n", "\n| ") }

// entries prints a conversation.
func (c *CLI) entries(es []api.ConversationEntry) {
	for _, e := range es {
		switch e.Kind {
		case api.ConversationEntryKindQuestion:
			fmt.Fprintf(c.Out, "? %s\n", e.Text)
		case api.ConversationEntryKindStep:
			fmt.Fprintf(c.Out, "  . %s\n", e.Text)
		case api.ConversationEntryKindAnswer:
			fmt.Fprintf(c.Out, "\n%s\n\n", quote(e.Text))
		case api.ConversationEntryKindError:
			fmt.Fprintf(c.Out, "\nStopped: %s\n", e.Text)
		case api.ConversationEntryKindProblem:
			severity := ""
			if e.Severity != nil {
				severity = string(*e.Severity)
			}
			fmt.Fprintf(c.Out, "\nPROBLEM (%s)\n%s\n", severity, quote(e.Text))
		case api.ConversationEntryKindProposal:
			if e.Proposal == nil {
				continue
			}
			p := *e.Proposal
			fmt.Fprintf(c.Out, "\nPROPOSAL %d\n%s\nIt changes:\n", p.Number, quote(e.Text+"\n"+p.Reason))
			c.compare(p.Changes)
			if p.Touches == nil {
				p.Touches = &[]api.ProposalTouches{}
			}
			for _, t := range *p.Touches {
				fmt.Fprintln(c.Out, map[api.ProposalTouches]string{
					api.ProposalTouchesAccess: "! LOOK TWICE: this changes who gets in",
					api.ProposalTouchesData:   "! LOOK TWICE: this changes where data of this firewall goes",
				}[t])
			}
			for _, w := range p.Warnings {
				fmt.Fprintf(c.Out, "! %s\n", w)
			}
			if p.Applied != nil {
				fmt.Fprintf(c.Out, "Applied as version %d\n\n", *p.Applied)
			} else {
				fmt.Fprintf(c.Out, "To use it: assistant apply %d\n\n", p.Number)
			}
		}
	}
}
