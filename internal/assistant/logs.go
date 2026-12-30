package assistant

import (
	"bufio"
	"context"
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"time"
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

// journal reads the newest lines of the system journal that fit q, oldest
// first.
func journal(ctx context.Context, q logQuery) ([]string, error) {
	// The time must not run out on a quiet firewall with a long journal.
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	args := []string{"--no-pager", "--quiet", "--reverse", "--output=short-iso", fmt.Sprintf("--since=-%dmin", q.Minutes)}
	if q.Source == "traffic" {
		args = append(args, "--dmesg", "--boot=all")
	}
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
		if (q.Source == "traffic") != strings.Contains(l, "ngfw policy=") || !strings.Contains(strings.ToLower(l), want) {
			continue
		}
		if len(l) > lineChars {
			l = strings.ToValidUTF8(l[:lineChars], "") + "..."
		}
		out = append(out, l)
	}
	return out
}
