package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/conf"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func (c *CLI) securityReport(ctx context.Context, draft bool) (api.SecurityReport, error) {
	var s api.SecurityReport
	r, err := c.Client.GetSecurityCheck(ctx, &api.GetSecurityCheckParams{Draft: &draft})
	return s, read(r, err, &s)
}

var importances = map[api.Importance]string{api.ImportanceHigh: "important", api.ImportanceMedium: "look at it", api.ImportanceLow: "good to know"}

func (c *CLI) showSecurityCheck(ctx context.Context, ws []string) error {
	what := ""
	if len(ws) > 0 && !strings.Contains(ws[0], "/") {
		w, err := conf.Pick(ws[0], []string{"accepted", "checks", "draft", "policies"})
		if err != nil {
			return err
		}
		what, ws = w, ws[1:]
	}
	// A finding can also be one that only the draft has.
	s, err := c.securityReport(ctx, what == "draft" || what == "accepted" || len(ws) > 0)
	if err != nil {
		return err
	}
	if len(ws) > 0 {
		i := slices.IndexFunc(s.Findings, func(f api.SecurityFinding) bool { return f.Id == ws[0] })
		if i < 0 {
			return fmt.Errorf("the check has no finding %q now", ws[0])
		}
		c.finding(s.Findings[i])
		return nil
	}
	if what != "policies" && what != "accepted" {
		passed := 0
		for _, x := range s.Checks {
			if x.State == api.SecurityCheckResultStatePassed {
				passed++
			}
		}
		of := ""
		if what == "draft" {
			of = " of the draft"
		}
		fmt.Fprintf(c.Out, "Score%s: %d of 100. %d of %d checks passed\n", of, s.Score, passed, len(s.Checks))
	}
	if what == "checks" {
		c.table(func(w io.Writer) {
			fmt.Fprintln(w, "RESULT\tWEIGHT\tCHECK")
			for _, x := range s.Checks {
				fmt.Fprintf(w, "%s\t%s\t%s\n", x.State, x.Importance, x.Title)
			}
		})
		return nil
	}
	if what == "accepted" {
		c.table(func(w io.Writer) {
			fmt.Fprintln(w, "ACCEPTED\tFINDING\tREASON")
			for _, f := range s.Findings {
				if model.Bool(f.Accepted) {
					fmt.Fprintf(w, "%s\t%s\t%s\n", f.Id, f.Title, or(f.Reason, "-"))
				}
			}
		})
		return nil
	}
	if what != "policies" {
		c.findings("SECURITY", s.Findings, api.SecurityFindingKindSecurity)
	}
	c.findings("POLICIES", s.Findings, api.SecurityFindingKindPolicy)
	if what == "policies" && s.PoliciesSince != nil {
		fmt.Fprintf(c.Out, "The use of policies is on record since %s\n", stamp(*s.PoliciesSince))
	}
	return nil
}

func (c *CLI) findings(title string, l []api.SecurityFinding, kind api.SecurityFindingKind) {
	accepted := 0
	l = slices.DeleteFunc(slices.Clone(l), func(f api.SecurityFinding) bool {
		if f.Kind == kind && model.Bool(f.Accepted) {
			accepted++
		}
		return f.Kind != kind || model.Bool(f.Accepted)
	})
	if len(l) > 0 {
		c.table(func(w io.Writer) {
			fmt.Fprintf(w, "%s\tWEIGHT\tFINDING\tFIX\n", title)
			for _, f := range l {
				text := f.Title
				if model.Bool(f.New) {
					text += " (new)"
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", f.Id, importances[f.Importance], text, or(f.Fix, "-"))
			}
		})
	}
	if accepted > 0 {
		fmt.Fprintf(c.Out, "%d accepted. See them with: show security-check accepted\n", accepted)
	}
	if len(l) == 0 && accepted == 0 {
		fmt.Fprintf(c.Out, "%s: nothing to do\n", title[:1]+strings.ToLower(title[1:]))
	}
}

func (c *CLI) finding(f api.SecurityFinding) {
	fmt.Fprintf(c.Out, "%s (%s)\n%s\n", f.Title, importances[f.Importance], f.Text)
	if f.Path != nil {
		fmt.Fprintf(c.Out, "Where: %s\n", strings.Join(*f.Path, " "))
	}
	if model.Bool(f.Accepted) {
		fmt.Fprintf(c.Out, "Accepted: %s\n", cmp.Or(model.Str(f.Reason), "no reason given"))
		return
	}
	if f.Fix != nil {
		fmt.Fprintf(c.Out, "%s: security-check fix %s\n", *f.Fix, f.Id)
	}
	fmt.Fprintf(c.Out, "Leave it as it is: security-check accept %s \"Reason\"\n", f.Id)
}

func (c *CLI) securityCheck(ctx context.Context, ws []string) error {
	op, err := conf.Pick(arg(ws, 0), []string{"fix", "accept"})
	if err != nil || len(ws) < 2 || op == "fix" && len(ws) > 2 {
		return errors.New(`use: security-check fix <finding>, or security-check accept <finding> ["Reason"]`)
	}
	if op == "accept" {
		s, err := c.securityReport(ctx, true)
		if err != nil {
			return err
		}
		if !slices.ContainsFunc(s.Findings, func(f api.SecurityFinding) bool { return f.Id == ws[1] }) {
			return fmt.Errorf("the check has no finding %q now", ws[1])
		}
		words := []string{"security-check", "accepted", ws[1]}
		if len(ws) > 2 {
			words = append(words, "reason", strings.Join(ws[2:], " "))
		}
		if err := c.edit(ctx, func(t conf.Tree) error { return conf.Set(t, words) }); err != nil {
			return err
		}
		fmt.Fprintln(c.Out, "The draft accepts it. Type commit to use it")
		return nil
	}
	var d api.Draft
	r, err := c.Client.ApplyAdvice(ctx, api.ApplyAdviceJSONRequestBody{Finding: ws[1]})
	if err := read(r, err, &d); err != nil {
		return err
	}
	if err := c.keep(d); err != nil {
		return err
	}
	fmt.Fprintln(c.Out, "The change is in the draft. Look at it with show | compare, and type commit to use it")
	return nil
}

// worse lists what the draft makes less safe. It never stands in the way.
func (c *CLI) worse(ctx context.Context) []api.SecurityFinding {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	s, err := c.securityReport(ctx, true)
	if err != nil {
		return nil
	}
	return slices.DeleteFunc(s.Findings, func(f api.SecurityFinding) bool {
		return !model.Bool(f.New) || model.Bool(f.Accepted) || f.Kind == api.SecurityFindingKindPolicy && f.Importance == api.ImportanceLow
	})
}

func (c *CLI) sayWorse(l []api.SecurityFinding) {
	for _, f := range l {
		fmt.Fprintf(c.Out, "Note: %s. See run show security-check %s\n", f.Title, f.Id)
	}
}

func findingNames(only func(api.SecurityFinding) bool) func(*CLI, []string) []Option {
	return func(c *CLI, ws []string) []Option {
		if len(ws) > 0 {
			return nil
		}
		var out []Option
		if s, err := c.securityReport(context.Background(), true); err == nil {
			for _, f := range s.Findings {
				if !model.Bool(f.Accepted) && only(f) {
					out = append(out, Option{f.Id, f.Title})
				}
			}
		}
		return out
	}
}
