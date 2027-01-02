// Package helm makes files for Kubernetes of Helm charts. The program kvguard-helm does
// the work, because a chart is a program that somebody else wrote.
package helm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

// KubeVersion is what charts are told. It has to be that of packaging/modules/Dockerfile.
const KubeVersion = "v1.36.8"

// Request says which chart, and with what. See helm/main.go.
type Request struct {
	Archive                    []byte
	Chart, Repository, Version string
	Name                       string
	Values                     string
	KubeVersion                string
}

// Result is what the chart became.
type Result struct {
	Text           string // the file for Kubernetes
	Again          string // the same of a second time, if the chart makes up passwords
	Chart, Version string
	Name           string
	Error          string
}

const (
	nobody  = 65534
	atMost  = 2 * time.Minute
	maxText = 16 << 20
)

// limits keep a chart that never ends, or that grows, from slowing the firewall down.
var limits = []string{"--as=4294967296", "--cpu=60", "--fsize=134217728", "--nofile=256", "--"}

// Render asks program for the file that a chart makes.
func Render(ctx context.Context, program string, q Request) (Result, error) {
	if _, err := os.Stat(program); err != nil {
		return Result{}, errors.New("the program for Helm charts is not installed")
	}
	ctx, cancel := context.WithTimeout(ctx, atMost)
	defer cancel()
	q.KubeVersion = KubeVersion
	in, err := json.Marshal(q)
	if err != nil {
		return Result{}, err
	}
	home, err := os.MkdirTemp("", "kvguard-helm-")
	if err != nil {
		return Result{}, err
	}
	defer func() { _ = os.RemoveAll(home) }()
	cmd := exec.CommandContext(ctx, program)
	if p, err := exec.LookPath("prlimit"); err == nil {
		cmd = exec.CommandContext(ctx, p, append(limits, program)...)
	}
	cmd.Dir, cmd.WaitDelay = home, time.Second
	cmd.Env = []string{"HOME=" + home, "TMPDIR=" + home, "PATH=/usr/bin:/bin", "GOMAXPROCS=2", "GOMEMLIMIT=512MiB"}
	for _, n := range []string{"SSL_CERT_FILE", "SSL_CERT_DIR", "HTTPS_PROXY", "NO_PROXY"} {
		if v := os.Getenv(n); v != "" {
			cmd.Env = append(cmd.Env, n+"="+v)
		}
	}
	if os.Geteuid() == 0 {
		if err := os.Chown(home, nobody, nobody); err != nil {
			return Result{}, err
		}
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: nobody, Gid: nobody}}
	}
	out, bad := &limited{max: maxText}, &limited{max: 4 << 10}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = bytes.NewReader(in), out, bad
	err = cmd.Run()
	var r Result
	switch {
	case ctx.Err() != nil:
		return r, errors.New("the chart takes too long")
	case out.over:
		return r, errors.New("the chart makes a file that is too large")
	case err != nil:
		return r, fmt.Errorf("the program for Helm charts stopped: %w. %s", err, strings.TrimSpace(bad.buf.String()))
	}
	if err := json.Unmarshal(out.buf.Bytes(), &r); err != nil {
		return r, err
	}
	if r.Error != "" {
		return r, errors.New(r.Error)
	}
	return r, nil
}

// limited keeps the first bytes that somebody writes. The buffer has a name, because
// io.Copy would fill it directly otherwise, past the limit.
type limited struct {
	buf  bytes.Buffer
	max  int
	over bool
}

func (l *limited) Write(p []byte) (int, error) {
	if room := l.max - l.buf.Len(); len(p) > room {
		l.over = true
		l.buf.Write(p[:room])
		return len(p), nil
	}
	return l.buf.Write(p)
}
