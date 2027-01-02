package certs

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/dnsproviders"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

// nobody is the user without rights of Debian.
const nobody = 65534

// dnsProof is the program that talks to the DNS provider, while it runs. It is a
// program of its own, because the code for all providers is large and comes from
// many sources.
type dnsProof struct {
	cmd    *exec.Cmd
	in     io.WriteCloser
	out    *json.Decoder
	dir    string
	stderr tail
	ended  sync.Once
	keep   func() // stores what the provider wants to find again

	mu   sync.Mutex
	info proofAnswer
}

type proofRequest struct {
	Action  string `json:"action"`
	Domain  string `json:"domain"`
	Token   string `json:"token"`
	KeyAuth string `json:"keyAuth"`
}

type proofAnswer struct {
	Error      string  `json:"error"`
	Timeout    float64 `json:"timeout"`
	Interval   float64 `json:"interval"`
	Sequential float64 `json:"sequential"`
}

// proofEnv returns the settings of an account the way that the provider reads them.
// Contents that it wants as files come back in files, by the variable for the path.
func proofEnv(a api.DnsAccount, p dnsproviders.Provider) (env, files map[string]string) {
	env, files = map[string]string{}, map[string]string{}
	if p.Token != nil {
		env[p.Token.Env] = strings.TrimSpace(model.Str(a.Token))
	}
	for _, s := range model.Items(a.Settings) {
		known, ok := p.Setting(s.Name)
		v := cmp.Or(model.Str(s.Value), model.Str(s.Secret))
		if !ok || v == "" {
			continue
		}
		if known.File {
			files[known.Env] = v
		} else {
			env[known.Env] = v
		}
	}
	switch a.Provider {
	case "rfc2136":
		server := model.Str(a.Server)
		if _, _, err := net.SplitHostPort(server); err != nil {
			server = net.JoinHostPort(server, "53")
		}
		alg := "hmac-sha256."
		if a.KeyAlgorithm != nil && *a.KeyAlgorithm != "" {
			alg = string(*a.KeyAlgorithm) + "."
		}
		env["DNSUPDATE_NAMESERVER"], env["DNSUPDATE_TSIG_KEY"], env["DNSUPDATE_TSIG_ALGORITHM"] = server, model.Str(a.KeyName), alg
	case "route53", "lightsail":
		env["AWS_EC2_METADATA_DISABLED"] = "true" // the firewall has its own keys or none
		env["AWS_REGION"] = cmp.Or(env["AWS_REGION"], "us-east-1")
	}
	return env, files
}

func (a ACME) dnsProvider(ctx context.Context, account api.DnsAccount) (_ *dnsProof, err error) {
	p, ok := dnsproviders.Find(account.Provider)
	if !ok {
		return nil, fmt.Errorf("%q is not a supported provider", account.Provider)
	}
	d := &dnsProof{}
	if d.dir, err = os.MkdirTemp("", "kvguard-dnsproof-"); err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			d.Close()
		}
	}()
	env, files := proofEnv(account, p)
	own := []string{d.dir}
	for name, content := range files {
		path := filepath.Join(d.dir, strings.ToLower(name))
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			return nil, err
		}
		env[name] = path
		own = append(own, path)
	}
	if p.State != "" {
		// The certificates of a cluster go to both members, and this with them.
		path, kept := filepath.Join(d.dir, "state"), filepath.Join(a.Dir, "dns-"+account.Name+".state")
		if b, err := os.ReadFile(kept); err == nil {
			if err := os.WriteFile(path, b, 0o600); err != nil {
				return nil, err
			}
			own = append(own, path)
		}
		env[p.State] = path
		d.keep = func() {
			// The program could have put a link there.
			f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
			if err != nil {
				return
			}
			defer f.Close()
			if b, err := io.ReadAll(io.LimitReader(f, 1<<20)); err == nil && len(b) > 0 {
				_ = store.Write(kept, b, 0o600)
			}
		}
	}
	d.cmd = exec.Command(a.DNSProof, cmp.Or(p.Lego, p.Code))
	d.cmd.Dir = d.dir
	d.cmd.Env = []string{"HOME=" + d.dir, "TMPDIR=" + d.dir, "PATH=/usr/bin:/bin"}
	for _, n := range []string{"SSL_CERT_FILE", "SSL_CERT_DIR"} {
		if v := os.Getenv(n); v != "" {
			env[n] = v
		}
	}
	for n, v := range env {
		d.cmd.Env = append(d.cmd.Env, n+"="+v)
	}
	if os.Geteuid() == 0 {
		d.cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: nobody, Gid: nobody}}
		for _, path := range own {
			if err := os.Chown(path, nobody, nobody); err != nil {
				return nil, err
			}
		}
	}
	d.cmd.Stderr = &d.stderr
	d.cmd.WaitDelay = time.Second
	if d.in, err = d.cmd.StdinPipe(); err != nil {
		return nil, err
	}
	out, err := d.cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	d.out = json.NewDecoder(out)
	if err := d.cmd.Start(); err != nil {
		return nil, err
	}
	d.info, err = d.answer(ctx)
	return d, err
}

// answer waits for the next line of the program.
func (d *dnsProof) answer(ctx context.Context) (proofAnswer, error) {
	type result struct {
		a   proofAnswer
		err error
	}
	done := make(chan result, 1)
	go func() {
		var r result
		r.err = d.out.Decode(&r.a)
		done <- r
	}()
	select {
	case <-ctx.Done():
		_ = d.cmd.Process.Kill()
		<-done
		return proofAnswer{}, fmt.Errorf("the DNS provider takes too long: %w", ctx.Err())
	case r := <-done:
		if r.err != nil {
			return r.a, d.stopped(r.err)
		}
		if r.a.Error != "" {
			return r.a, errors.New(r.a.Error)
		}
		return r.a, nil
	}
}

// stopped says why the program ended. Its last words can arrive after the end of
// its answers, so this waits for them.
func (d *dnsProof) stopped(err error) error {
	d.wait(time.Second)
	return fmt.Errorf("the program for DNS providers stopped: %w. %s", err, d.stderr.String())
}

// wait lets the program end by itself, but not for longer than this.
func (d *dnsProof) wait(atMost time.Duration) {
	d.ended.Do(func() {
		_ = d.in.Close()
		end := time.AfterFunc(atMost, func() { _ = d.cmd.Process.Kill() })
		_ = d.cmd.Wait()
		end.Stop()
	})
}

func (d *dnsProof) ask(ctx context.Context, action, domain, token, keyAuth string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := json.NewEncoder(d.in).Encode(proofRequest{action, domain, token, keyAuth}); err != nil {
		return d.stopped(err)
	}
	_, err := d.answer(ctx)
	return err
}

// Present implements challenge.Provider.
func (d *dnsProof) Present(ctx context.Context, domain, token, keyAuth string) error {
	return d.ask(ctx, "present", domain, token, keyAuth)
}

// CleanUp implements challenge.Provider. The record goes also when the request took
// too long.
func (d *dnsProof) CleanUp(ctx context.Context, domain, token, keyAuth string) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
	defer cancel()
	return d.ask(ctx, "cleanup", domain, token, keyAuth)
}

func seconds(s float64) time.Duration { return time.Duration(s * float64(time.Second)) }

// Timeout implements challenge.ProviderTimeout.
func (d *dnsProof) Timeout() (timeout, interval time.Duration) {
	// Two minutes at least, because changes reach some name servers slowly.
	return max(seconds(d.info.Timeout), 2*time.Minute), max(seconds(d.info.Interval), 2*time.Second)
}

// inTurn is for providers that can hold only one record at a time.
type inTurn struct{ *dnsProof }

// Sequential makes the library prove one name after the other.
func (d inTurn) Sequential() time.Duration { return seconds(d.info.Sequential) }

// Close ends the program.
func (d *dnsProof) Close() {
	if d.cmd != nil && d.cmd.Process != nil {
		d.wait(5 * time.Second)
	}
	if d.keep != nil {
		d.keep()
	}
	_ = os.RemoveAll(d.dir)
}

// tail keeps the end of what a program says.
type tail struct {
	mu sync.Mutex
	b  []byte
}

func (t *tail) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.b = append(t.b, p...)
	if n := len(t.b) - 2000; n > 0 {
		t.b = t.b[n:]
	}
	return len(p), nil
}

func (t *tail) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return string(bytes.TrimSpace(t.b))
}
