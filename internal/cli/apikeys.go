package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/conf"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// Words that limit an API key, each followed by its value.
var keyWords = []Option{
	{"approval", "Its changes wait until a person applies them"},
	{"section", "It may only change this part of the configuration. Can be there more than once"},
	{"source", "It works only from this address, network or address object. Can be there more than once"},
	{"rate", "At most this many requests in a minute"},
	{"description", "What it is for, in quotes"},
}

func (c *CLI) tokenOptions(ws []string) []Option {
	switch len(ws) {
	case 0:
		return c.userNames(nil)
	case 1:
		return []Option{{"<name>", "What the API key is for"}}
	}
	switch ws[len(ws)-1] {
	case "section":
		var out []Option
		for _, x := range model.Sections() {
			out = append(out, Option{x.Word, ""})
		}
		return out
	case "source":
		return []Option{{"<address>", "Address, network or address object"}}
	case "rate":
		return []Option{{"<number>", "Requests in a minute"}}
	case "description":
		return []Option{{"<text>", "What it is for"}}
	}
	var out []Option
	for _, r := range roleNames {
		out = append(out, Option{r, "Allow no more than this role"})
	}
	return append(append(out, Option{"<days>", "How long it works"}), keyWords...)
}

func (c *CLI) tokenChanges(ws []string) []Option {
	if len(ws) < 2 {
		return c.tokenOptions(ws)
	}
	if ws[len(ws)-1] == "no" {
		return []Option{{"approval", "Its changes work at once"}, {"section", "It may change all parts"}, {"source", "It works from everywhere"}, {"rate", "No limit"}, {"expiry", "It works until it is withdrawn"}}
	}
	out := c.tokenOptions(ws)
	if slices.Contains([]string{"section", "source", "rate", "description"}, ws[len(ws)-1]) {
		return out
	}
	return append(out, Option{"no", "Take a limit away"}, Option{"off", "Refuse it without deleting it"}, Option{"on", "Accept it again"})
}

func sectionNamed(word string) (string, error) {
	var all []string
	for _, x := range model.Sections() {
		if x.Word == word || x.Name == word {
			return x.Name, nil
		}
		all = append(all, x.Word)
	}
	return "", fmt.Errorf("an API key cannot be limited to %q. Use one of %s", word, strings.Join(all, ", "))
}

func (c *CLI) token(ctx context.Context, ws []string) error {
	const use = "use: token add <user> <name> [role] [days] [approval] [section <part>] [source <address>] [rate <number>] [description <text>], token change <user> <name> with the same words, no <limit>, off or on, token rotate <user> <name> [hours the old secret still works], or token delete <user> <name>"
	op, err := conf.Pick(arg(ws, 0), []string{"add", "change", "rotate", "delete"})
	if err != nil || len(ws) < 3 {
		return errors.New(use)
	}
	user, name := ws[1], ws[2]
	var made api.NewToken
	switch op {
	case "delete":
		r, err := c.Client.DeleteToken(ctx, user, name)
		if err := read(r, err, nil); err != nil {
			return err
		}
		fmt.Fprintln(c.Out, "The API key no longer works")
		return nil
	case "change":
		if len(ws) < 4 {
			return errors.New(use)
		}
		if err := c.changeToken(ctx, user, name, ws[3:]); err != nil {
			return err
		}
		fmt.Fprintln(c.Out, "The API key has the new limits")
		return nil
	case "rotate":
		hours := 0
		if len(ws) > 3 {
			if hours, err = strconv.Atoi(ws[3]); err != nil {
				return errors.New(use)
			}
		}
		r, err := c.Client.RotateToken(ctx, user, name, api.TokenRotation{GraceHours: &hours})
		if err := read(r, err, &made); err != nil {
			return err
		}
	default:
		req, err := keyRequest(name, ws[3:])
		if err != nil {
			return fmt.Errorf("%w\n%s", err, use)
		}
		r, err := c.Client.CreateToken(ctx, user, req)
		if err := read(r, err, &made); err != nil {
			return err
		}
	}
	fmt.Fprintf(c.Out, "This is shown only once:\n\n  %s\n\n", made.Token)
	if made.Expires != nil {
		fmt.Fprintf(c.Out, "It works until %s\n", stamp(*made.Expires))
	}
	return nil
}

// changeToken changes only the limits that ws names.
func (c *CLI) changeToken(ctx context.Context, user, name string, ws []string) error {
	var us []api.UserStatus
	r, err := c.Client.GetUsers(ctx)
	if err := read(r, err, &us); err != nil {
		return err
	}
	for _, u := range us {
		for _, t := range u.Tokens {
			if u.Name != user || t.Name != name {
				continue
			}
			n, err := changedLimits(t, ws, time.Now())
			if err != nil {
				return err
			}
			r, err := c.Client.UpdateToken(ctx, user, name, n)
			return read(r, err, nil)
		}
	}
	return fmt.Errorf("%s has no API key %s", user, name)
}

func changedLimits(t api.TokenStatus, ws []string, now time.Time) (api.TokenSettings, error) {
	n := api.TokenSettings{Description: t.Description, Role: t.Role, Approval: t.Approval, Sections: t.Sections, Sources: t.Sources,
		RequestsPerMinute: t.RequestsPerMinute, Expires: t.Expires, Disabled: t.Disabled}
	var rest []string
	for i := 0; i < len(ws); i++ {
		switch w := ws[i]; w {
		case "on", "off":
			n.Disabled = model.Ptr(w == "off")
		case "no":
			i++
			switch arg(ws, i) {
			case "approval":
				n.Approval = nil
			case "section":
				n.Sections = nil
			case "source":
				n.Sources = nil
			case "rate":
				n.RequestsPerMinute = nil
			case "expiry":
				n.Expires = nil
			default:
				return n, errors.New("use no with approval, section, source, rate or expiry")
			}
		case "section", "source", "rate", "description":
			// The value can be any word.
			rest = append(rest, ws[i:min(i+2, len(ws))]...)
			i++
		default:
			rest = append(rest, w)
		}
	}
	req, err := keyRequest(t.Name, rest)
	if err != nil {
		return n, err
	}
	n.Role, n.Approval, n.Sections, n.Sources = first(req.Role, n.Role), first(req.Approval, n.Approval), first(req.Sections, n.Sections), first(req.Sources, n.Sources)
	n.RequestsPerMinute, n.Description = first(req.RequestsPerMinute, n.RequestsPerMinute), first(req.Description, n.Description)
	if req.Days != nil {
		n.Expires = model.Ptr(now.AddDate(0, 0, *req.Days))
	}
	return n, nil
}

func first[T any](a, b *T) *T {
	if a != nil {
		return a
	}
	return b
}

func keyRequest(name string, ws []string) (api.TokenRequest, error) {
	req := api.TokenRequest{Name: name}
	var sections, sources []string
	for i := 0; i < len(ws); i++ {
		w := ws[i]
		if n, err := strconv.Atoi(w); err == nil {
			req.Days = &n
			continue
		}
		if slices.Contains(roleNames, w) {
			role := api.Role(w)
			req.Role = &role
			continue
		}
		if w == "approval" {
			req.Approval = model.Ptr(true)
			continue
		}
		if i++; i >= len(ws) {
			return req, fmt.Errorf("%q needs a value", w)
		}
		switch v := ws[i]; w {
		case "section":
			s, err := sectionNamed(v)
			if err != nil {
				return req, err
			}
			sections = append(sections, s)
		case "source":
			sources = append(sources, v)
		case "rate":
			n, err := strconv.Atoi(v)
			if err != nil {
				return req, fmt.Errorf("%q is not a number", v)
			}
			req.RequestsPerMinute = &n
		case "description":
			req.Description = &v
		default:
			return req, fmt.Errorf("%q is not a limit", w)
		}
	}
	if sections != nil {
		req.Sections = &sections
	}
	if sources != nil {
		req.Sources = &sources
	}
	return req, nil
}

func keyLimits(t api.TokenStatus) string {
	var out []string
	if t.Role != nil {
		out = append(out, string(*t.Role))
	}
	if model.Bool(t.Disabled) {
		out = append(out, "off")
	}
	if model.Bool(t.Approval) {
		out = append(out, "approval")
	}
	if l := model.List(t.Sections); len(l) > 0 {
		out = append(out, "only "+strings.Join(l, ", "))
	}
	if l := model.List(t.Sources); len(l) > 0 {
		out = append(out, "from "+strings.Join(l, ", "))
	}
	return strings.Join(out, ", ")
}

func (c *CLI) showAPI(ctx context.Context) error {
	var s api.ApiStatus
	r, err := c.Client.GetApiStatus(ctx)
	if err := read(r, err, &s); err != nil {
		return err
	}
	c.table(func(w io.Writer) {
		fmt.Fprintf(w, "REST API\ton port %d\n", s.Port)
		if z := model.List(s.Zones); len(z) > 0 {
			fmt.Fprintf(w, "API without web interface\t%s\n", strings.Join(z, ", "))
		}
		mcp := "off"
		if s.Mcp {
			mcp = "on, at " + model.Str(s.McpPath)
		}
		fmt.Fprintf(w, "MCP server\t%s\n", mcp)
	})
	return nil
}

// ---- change requests ----

func requestNumber(_ *CLI, ws []string) []Option {
	if len(ws) > 0 {
		return nil
	}
	return []Option{{"<number>", "Number from show change-requests"}}
}

func asker(r api.ChangeRequest) string {
	if r.Token != nil {
		return r.User + " (API key " + *r.Token + ")"
	}
	return r.User
}

func (c *CLI) changeRequests(ctx context.Context) error {
	var l []api.ChangeRequest
	r, err := c.Client.GetChangeRequests(ctx)
	if err := read(r, err, &l); err != nil {
		return err
	}
	if len(l) == 0 {
		fmt.Fprintln(c.Out, "There are no change requests")
		return nil
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "NUMBER\tSTATE\tASKED\tBY\tCHANGES\tTITLE")
		for _, x := range l {
			state := string(x.State)
			if model.Bool(x.Outdated) {
				state += ", outdated"
			}
			fmt.Fprintf(w, "%d\t%s\t%s\t%s\t%d\t%s\n", x.Id, state, stamp(x.Created), asker(x), len(x.Changes), x.Title)
		}
	})
	return nil
}

func (c *CLI) changeRequest(ctx context.Context, ws []string) error {
	const use = "use: change-request show <number>, change-request apply <number> [minutes to confirm, 5 if left out and 0 for none], or change-request reject <number> [reason]"
	op, err := conf.Pick(arg(ws, 0), []string{"show", "apply", "reject"})
	id, bad := strconv.Atoi(arg(ws, 1))
	if err != nil || bad != nil {
		return errors.New(use)
	}
	switch op {
	case "apply":
		m := 5
		if len(ws) > 2 {
			if m, err = strconv.Atoi(ws[2]); err != nil {
				return errors.New(use)
			}
		}
		var v api.Version
		r, err := c.Client.ApplyChangeRequest(ctx, id, api.ApplyChangeRequestJSONRequestBody{ConfirmMinutes: &m})
		if err := read(r, err, &v); err != nil {
			return err
		}
		fmt.Fprintf(c.Out, "Version %d is running\n", v.Version)
		if v.ConfirmBy != nil {
			fmt.Fprintf(c.Out, "Type confirm before %s, or the previous version returns\n", v.ConfirmBy.Local().Format("15:04:05"))
		}
		return nil
	case "reject":
		var body api.RejectChangeRequestJSONRequestBody
		if why := strings.Join(ws[2:], " "); why != "" {
			body.Reason = &why
		}
		r, err := c.Client.RejectChangeRequest(ctx, id, body)
		if err := read(r, err, nil); err != nil {
			return err
		}
		fmt.Fprintln(c.Out, "The change request is closed")
		return nil
	}
	var x api.ChangeRequest
	r, err := c.Client.GetChangeRequest(ctx, id)
	if err := read(r, err, &x); err != nil {
		return err
	}
	fmt.Fprintf(c.Out, "%s\nAsked by %s at %s, %s\n", x.Title, asker(x), stamp(x.Created), x.State)
	if x.Reason != nil {
		fmt.Fprintf(c.Out, "\n%s\n", *x.Reason)
	}
	fmt.Fprintln(c.Out)
	for _, s := range x.Commands {
		fmt.Fprintln(c.Out, "  "+s)
	}
	for _, s := range x.Warnings {
		fmt.Fprintln(c.Out, "Warning: "+s)
	}
	if model.Bool(x.Outdated) {
		fmt.Fprintln(c.Out, "The configuration changed since, so this can no longer be applied")
	}
	if x.Answer != nil {
		fmt.Fprintln(c.Out, "Answer: "+*x.Answer)
	}
	return nil
}
