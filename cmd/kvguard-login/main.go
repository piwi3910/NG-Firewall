// Command kvguard-login answers sshd and login about users of the firewall. Both
// run it as root.
//
//	kvguard-login password    for pam_exec, with the password on standard input
//	kvguard-login keys USER   for AuthorizedKeysCommand
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/console"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	switch {
	case len(args) == 1 && args[0] == "password":
		// The end of the setup of a session is not a question about a password.
		if t := os.Getenv("PAM_TYPE"); t != "auth" {
			return fmt.Errorf("nothing to do for %q", t)
		}
		b, err := io.ReadAll(io.LimitReader(os.Stdin, 4096))
		if err != nil {
			return err
		}
		return ask("password", console.Question{User: os.Getenv("PAM_USER"), Address: os.Getenv("PAM_RHOST"), Password: strings.TrimRight(string(b), "\x00\n")})
	case len(args) == 2 && args[0] == "keys":
		return ask("keys", console.Question{User: args[1]})
	}
	return fmt.Errorf("usage: kvguard-login password | keys USER")
}

func ask(what string, q console.Question) error {
	b, err := json.Marshal(q)
	if err != nil {
		return err
	}
	c := http.Client{Timeout: time.Minute, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "unix", "/run/kvguard/"+console.Socket)
	}}}
	a, err := c.Post("http://kvguard/"+what, "application/json", bytes.NewReader(b))
	if err != nil {
		return err
	}
	defer a.Body.Close()
	if a.StatusCode != http.StatusOK {
		return fmt.Errorf("refused")
	}
	_, err = io.Copy(os.Stdout, a.Body)
	return err
}
