package assistant

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

type logQuery struct {
	Source   string `json:"source"`
	Contains string `json:"contains"`
	Minutes  int    `json:"minutes"`
	Lines    int    `json:"lines"`
}

const (
	maxLines  = 300
	lineChars = 600
)

func (q *logQuery) check() error {
	if q.Source != "traffic" && q.Source != "system" {
		return fmt.Errorf("source must be traffic or system")
	}
	if q.Minutes == 0 {
		q.Minutes = 24 * 60
	}
	if q.Lines == 0 {
		q.Lines = 100
	}
	if q.Minutes < 1 || q.Minutes > 30*24*60 || q.Lines < 1 || q.Lines > maxLines || len(q.Contains) > 200 {
		return fmt.Errorf("use at most 43200 minutes, %d lines and 200 characters to look for", maxLines)
	}
	return nil
}

// readLogs returns the newest lines that fit q, oldest first.
func (m *Manager) readLogs(ctx context.Context, q logQuery) ([]string, error) {
	if q.Source == "system" {
		return journal(ctx, q)
	}
	if m.Decisions == nil {
		return nil, errors.New("there is no traffic log")
	}
	return decisions(m.Decisions(q.Contains, 1000), q, time.Now())
}

func decisions(events []api.Event, q logQuery, now time.Time) ([]string, error) {
	out := []string{}
	for _, e := range events {
		if len(out) == q.Lines || now.Sub(e.Time) > time.Duration(q.Minutes)*time.Minute {
			break
		}
		if e.Kind == api.EventKindSystem {
			continue // these are in the journal
		}
		b, err := json.Marshal(e)
		if err != nil {
			return nil, err
		}
		out = append(out, short(string(b)))
	}
	slices.Reverse(out)
	return out, nil
}

func short(l string) string {
	if len(l) > lineChars {
		l = strings.ToValidUTF8(l[:lineChars], "") + "..."
	}
	return l
}

// journal reads the newest lines of the system journal that fit q, oldest
// first.
func journal(ctx context.Context, q logQuery) ([]string, error) {
	// The time must not run out on a quiet firewall with a long journal.
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	args := []string{"--no-pager", "--quiet", "--reverse", "--output=short-iso", fmt.Sprintf("--since=-%dmin", q.Minutes)}
	cmd := exec.CommandContext(ctx, "journalctl", args...)
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("the journal cannot be read: %w", err)
	}
	// Ends the program when there are enough lines.
	defer func() { cancel(); _ = cmd.Wait() }()
	out := pick(bufio.NewScanner(pipe), q)
	slices.Reverse(out)
	return out, nil
}

func pick(sc *bufio.Scanner, q logQuery) []string {
	sc.Buffer(nil, 1<<20)
	want := strings.ToLower(q.Contains)
	out := []string{}
	for sc.Scan() && len(out) < q.Lines {
		l := sc.Text()
		if strings.Contains(strings.ToLower(l), want) {
			out = append(out, short(l))
		}
	}
	return out
}
