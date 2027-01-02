package system

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

// Questions during a restart of the DNS server all get an answer. It runs in a
// network of its own.
func TestNoQuestionIsRefused(t *testing.T) {
	if os.Getenv("KVGUARD_HOLD") == "" {
		if os.Getuid() != 0 {
			t.Skip("needs root")
		}
		for _, n := range []string{"unshare", "nft", "ip", "dnsmasq"} {
			if _, err := exec.LookPath(n); err != nil {
				t.Skip("no " + n + " here")
			}
		}
		cmd := exec.Command("unshare", "-n", os.Args[0], "-test.run=^TestNoQuestionIsRefused$", "-test.v")
		cmd.Env = append(os.Environ(), "KVGUARD_HOLD=yes")
		out, err := cmd.CombinedOutput()
		if strings.Contains(string(out), "SKIP") {
			t.Skip(string(out))
		}
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		t.Logf("%s", out)
		return
	}
	if out, err := exec.Command("ip", "link", "set", "lo", "up").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if out, err := run(t.Context(), "table inet x { chain c { type filter hook input priority 0; udp dport 1 queue flags bypass to 1; }; }\n", "nft", "-f", "-"); err != nil {
		t.Skip("this kernel has no queues: ", out, err)
	}
	conf := filepath.Join(t.TempDir(), "dnsmasq.conf")
	if err := os.WriteFile(conf, []byte("user=root\nno-hosts\nno-resolv\nbind-dynamic\ninterface=lo\nhost-record=nas,192.0.2.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var names *exec.Cmd
	start := func() {
		names = exec.Command("dnsmasq", "-k", "--pid-file=", "-C", conf)
		if err := names.Start(); err != nil {
			t.Error(err)
		}
	}
	stop := func() { _ = names.Process.Kill(); _ = names.Wait() }
	start()
	defer func() { stop() }()
	for end := time.Now().Add(5 * time.Second); !replies(render.Dnsmasq.Answers); {
		if time.Now().After(end) {
			t.Fatal("dnsmasq does not answer")
		}
		time.Sleep(10 * time.Millisecond)
	}

	question := []byte("\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03nas\x00\x00\x01\x00\x01")
	over := make(chan struct{})
	var wg sync.WaitGroup
	for _, proto := range []string{"udp", "udp", "tcp"} {
		wg.Go(func() {
			asked, slowest := 0, time.Duration(0)
			for {
				select {
				case <-over:
					t.Logf("%s: %d questions, the slowest took %s", proto, asked, slowest.Round(time.Millisecond))
					return
				default:
				}
				began := time.Now()
				c, err := net.Dial(proto, "127.0.0.1:53")
				if err != nil {
					t.Errorf("%s: %v", proto, err)
					return
				}
				_ = c.SetDeadline(began.Add(3 * time.Second))
				q := question
				if proto == "tcp" {
					q = append([]byte{0, byte(len(q))}, q...)
				}
				_, err = c.Write(q)
				if err == nil {
					_, err = c.Read(make([]byte, 512))
				}
				c.Close()
				if err != nil {
					t.Errorf("%s: %v", proto, err)
					return
				}
				asked++
				slowest = max(slowest, time.Since(began))
				time.Sleep(time.Millisecond)
			}
		})
	}
	for range 5 {
		time.Sleep(100 * time.Millisecond)
		holding(t.Context(), render.Dnsmasq, func() {
			stop()
			time.Sleep(200 * time.Millisecond) // slower than any real one
			start()
		})
	}
	close(over)
	wg.Wait()
	if out, err := run(t.Context(), "", "nft", "list", "chain", "inet", "kvguard_hold", "input"); err != nil || strings.Contains(out, "queue") {
		t.Errorf("questions still wait: %v %s", err, out)
	}
}
