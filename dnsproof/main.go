// Command kvguard-dnsproof adds the DNS records that prove a domain to a certificate
// authority, and removes them. The control service starts it for one request, as a
// user without rights, because it contains the code of over two hundred DNS providers.
//
// It is started as: kvguard-dnsproof PROVIDER, with the settings of the provider in the
// environment. It writes a line about itself, and then answers each line it reads.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"time"

	"github.com/go-acme/lego/v5/challenge"
	legolog "github.com/go-acme/lego/v5/log"
	"github.com/go-acme/lego/v5/providers/dns"
)

type request struct {
	Action  string `json:"action"` // present or cleanup
	Domain  string `json:"domain"`
	Token   string `json:"token"`
	KeyAuth string `json:"keyAuth"`
}

type answer struct {
	Error string `json:"error,omitempty"`
	// Only in the first line, in seconds.
	Timeout    float64 `json:"timeout,omitempty"`
	Interval   float64 `json:"interval,omitempty"`
	Sequential float64 `json:"sequential,omitempty"`
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: kvguard-dnsproof PROVIDER. The control service starts it.")
		os.Exit(2)
	}
	// Some providers print. Only answers may go to the control service.
	out := json.NewEncoder(os.Stdout)
	os.Stdout = os.Stderr
	legolog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if err := run(os.Args[1], os.Stdin, out); err != nil {
		_ = out.Encode(answer{Error: err.Error()})
		os.Exit(1)
	}
}

func run(code string, in io.Reader, out *json.Encoder) error {
	p, err := dns.NewDNSChallengeProviderByName(code)
	if err != nil {
		return err
	}
	var hello answer
	if t, ok := p.(challenge.ProviderTimeout); ok {
		timeout, interval := t.Timeout()
		hello.Timeout, hello.Interval = timeout.Seconds(), interval.Seconds()
	}
	if s, ok := p.(interface{ Sequential() time.Duration }); ok {
		hello.Sequential = max(s.Sequential().Seconds(), 0.001)
	}
	if err := out.Encode(hello); err != nil {
		return err
	}
	for d := json.NewDecoder(in); ; {
		var r request
		if err := d.Decode(&r); err == io.EOF {
			return nil
		} else if err != nil {
			return err
		}
		f := p.Present
		if r.Action == "cleanup" {
			f = p.CleanUp
		}
		var a answer
		if err := f(context.Background(), r.Domain, r.Token, r.KeyAuth); err != nil {
			a.Error = err.Error()
		}
		if err := out.Encode(a); err != nil {
			return err
		}
	}
}
