package cli

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

type shown struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *shown) Write(b []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(b)
}

func (s *shown) wait(t *testing.T, what string) {
	t.Helper()
	for range 500 {
		s.mu.Lock()
		ok := strings.Contains(s.b.String(), what)
		s.mu.Unlock()
		if ok {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no %q in %q", what, s.b.String())
}

func TestCtrlC(t *testing.T) {
	following := make(chan struct{})
	started, stopped := make(chan struct{}), make(chan struct{})
	h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/session":
			_, _ = io.WriteString(w, `{"username":"ann"}`)
		case "/events":
			close(following)
			<-r.Context().Done()
		case "/status":
			close(started)
			<-r.Context().Done()
			close(stopped)
		default:
			t.Error("asked for", r.Method, r.URL.Path)
		}
	}))
	defer h.Close()
	client, err := api.NewClient(h.URL)
	if err != nil {
		t.Fatal(err)
	}
	in, typed := io.Pipe()
	out := &shown{}
	done := make(chan error, 1)
	c := &CLI{Client: client, Out: out, OnFirewall: true}
	go func() {
		done <- c.Interactive(context.Background(), struct {
			io.Reader
			io.Writer
		}{in, out}, "fw")
	}()
	kind := func(s string) { _, _ = io.WriteString(typed, s) }
	out.wait(t, "fw> ")
	// It empties the line, and does not leave.
	kind("nonsense\x03")
	// It stops a command, and drops what was typed meanwhile.
	kind("show status\r")
	<-started
	kind("garbage\r\x03")
	<-stopped
	out.wait(t, "Stopped.")
	// It leaves a question for a password, and nothing changes.
	kind("password\r")
	out.wait(t, "Current password: ")
	kind("abc\x03")
	for range 500 {
		if out.mu.Lock(); strings.Count(out.b.String(), "Stopped.") == 2 {
			out.mu.Unlock()
			break
		}
		out.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	// It stops following the log, also while the firewall does not answer. What
	// comes next is for the command line again.
	kind("show log follow\r")
	<-following
	kind("\x03")
	kind("backup x\r")
	out.wait(t, "files are not available here")
	kind("exit\r")
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("exit does not leave")
	}
	s := out.b.String()
	for _, bad := range []string{"New password", "garbage", `"nonsense`} {
		if strings.Contains(s, bad) {
			t.Errorf("shows %q: %q", bad, s)
		}
	}
	if n := strings.Count(s, "Stopped."); n != 2 {
		t.Errorf("stopped %d times: %q", n, s)
	}
}

func TestTooMuchPasted(t *testing.T) {
	stopped := false
	in := &typing{}
	in.more = sync.NewCond(&in.mu)
	big := bytes.Repeat([]byte("x"), maxAhead)
	if !in.add(big, nil, nil) {
		t.Error("refused what fits")
	}
	if in.add([]byte("yy"), nil, func() string { stopped = true; return "" }) || !stopped {
		t.Error("took more than fits, or the command goes on")
	}
	if n, err := in.Read(make([]byte, 9)); n != 0 || err == nil {
		t.Error("something is left:", n, err)
	}
}

// The service of the firewall runs these commands for terminals in a browser.
// It may open every file, so nothing may open one without asking.
func TestFilesHaveOneDoor(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	door := regexp.MustCompile(`\bos\.(Open|Create|Read|Write|Remove|Rename|Mkdir|Symlink|Link|Chmod|Root|DirFS|CopyFS|Truncate|Start)|\bexec\.|\bioutil\.`)
	found := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for n, l := range strings.Split(string(b), "\n") {
			if !door.MatchString(l) {
				continue
			}
			if found++; f != "terminal.go" {
				t.Errorf("%s:%d: use openFile", f, n+1)
			}
		}
	}
	if found != 1 {
		t.Errorf("%d places open files", found)
	}
}
