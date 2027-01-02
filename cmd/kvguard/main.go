// Command kvguard is the command line of Kuvryn Guard. Its earlier name, kvguard,
// goes on working.
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/term"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/cli"
	"github.com/azrtydxb/Kuvryn-Guard/internal/console"
)

var version = "development"

func main() {
	if strings.TrimPrefix(filepath.Base(os.Args[0]), "-") == filepath.Base(console.Shell) {
		if err := shell(os.Args[1:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	remote := flag.String("connect", "", "address of a firewall to manage over the network")
	user := flag.String("user", "admin", "user name, with -connect. Set KVGUARD_TOKEN to use an API token instead")
	firewall := flag.String("firewall", "", "name of a firewall that this one manages, to work on that one")
	insecure := flag.Bool("insecure", false, "accept any certificate, with -connect")
	socket := flag.String("socket", "/run/kvguard/api.sock", "local socket of the firewall service")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "Usage: kvguard [options] [command]\n\nWithout a command, kvguard reads commands from the terminal or from its input.\n\n")
		flag.PrintDefaults()
	}
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}
	if err := run(*remote, *user, *socket, *firewall, *insecure, flag.Args()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// env reads a variable such as KVGUARD_TOKEN. Scripts from before the product had
// its name have NGFW_TOKEN.
func env(name string) (string, bool) {
	if v, ok := os.LookupEnv("KVGUARD_" + name); ok {
		return v, true
	}
	return os.LookupEnv("NGFW_" + name)
}

func askPassword(prompt string) (string, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return "", errors.New("a password can only be typed on a terminal")
	}
	defer tty.Close()
	fmt.Fprint(tty, prompt)
	b, err := term.ReadPassword(int(tty.Fd()))
	fmt.Fprintln(tty)
	return string(b), err
}

func connect(ctx context.Context, remote, user, socket, firewall string, insecure bool) (*api.Client, error) {
	path := "/api/v1"
	if firewall != "" {
		path += "/central/firewalls/" + url.PathEscape(firewall) + "/api"
	}
	if remote == "" {
		tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "unix", socket)
		}}
		return api.NewClient("http://kvguard"+path, api.WithHTTPClient(&http.Client{Transport: tr}))
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: insecure}
	hc := &http.Client{Transport: tr}
	base := "https://" + remote + "/api/v1"
	with := func(token string) (*api.Client, error) {
		return api.NewClient("https://"+remote+path, api.WithHTTPClient(hc), api.WithRequestEditorFn(func(_ context.Context, r *http.Request) error {
			r.Header.Set("Authorization", "Bearer "+token)
			return nil
		}))
	}
	if token, _ := env("TOKEN"); token != "" {
		return with(token)
	}
	password, ok := env("PASSWORD")
	if !ok {
		var err error
		if password, err = askPassword("Password for " + user + ": "); err != nil {
			return nil, err
		}
	}
	c, err := api.NewClient(base, api.WithHTTPClient(hc))
	if err != nil {
		return nil, err
	}
	token, err := signIn(ctx, c, api.Credentials{Username: user, Password: password})
	if err != nil {
		return nil, err
	}
	return with(token)
}

// signIn asks for the code of the second factor if the user has one.
func signIn(ctx context.Context, c *api.Client, who api.Credentials) (token string, err error) {
	for {
		r, err := c.CreateSession(ctx, who)
		if err != nil {
			var ce *tls.CertificateVerificationError
			if errors.As(err, &ce) {
				return "", fmt.Errorf("%w\nThe firewall starts with a certificate it made itself. Use -insecure if you trust the network in between", err)
			}
			return "", err
		}
		var s struct {
			api.Session
			api.Error
		}
		err = json.NewDecoder(r.Body).Decode(&s)
		r.Body.Close()
		if err == nil && s.Reason != nil && *s.Reason == api.ErrorReasonCodeNeeded && who.Code == nil {
			code, err := askPassword("Code from your authenticator app: ")
			if err != nil {
				return "", err
			}
			who.Code = &code
			continue
		}
		if err != nil || s.Token == nil {
			return "", fmt.Errorf("sign-in failed: %s", s.Message)
		}
		return *s.Token, nil
	}
}

func run(remote, user, socket, firewall string, insecure bool, args []string) error {
	ctx := context.Background()
	client, err := connect(ctx, remote, user, socket, firewall, insecure)
	if err != nil {
		return err
	}
	host := firewall
	if host == "" {
		host = remote
	}
	return talk(ctx, &cli.CLI{Client: client, Out: os.Stdout, ReadPassword: askPassword}, host, strings.Join(args, " "))
}

// shell is what a user of the firewall gets on the console and with SSH instead
// of a shell of Linux. sshd and login start it as that user, after they checked
// the password or key.
func shell(args []string) error {
	// There is nothing to go back to, and nobody needs a trace of the program.
	signal.Ignore(syscall.SIGTSTP, syscall.SIGQUIT)
	command := ""
	switch {
	case len(args) == 2 && args[0] == "-c":
		command = args[1]
	case len(args) > 0:
		return errors.New("this account has only the command line of the firewall")
	}
	ctx := context.Background()
	hc := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "unix", "/run/kvguard/"+console.Socket)
	}}}
	from, _, _ := strings.Cut(os.Getenv("SSH_CONNECTION"), " ")
	token := ""
	client, err := api.NewClient("http://kvguard/api/v1", api.WithHTTPClient(hc), api.WithRequestEditorFn(func(_ context.Context, r *http.Request) error {
		r.Header.Set(console.AddressHeader, from)
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		return nil
	}))
	if err != nil {
		return err
	}
	// The firewall knows from the kernel who asks.
	if token, err = signIn(ctx, client, api.Credentials{}); err != nil {
		return err
	}
	defer func() {
		if r, err := client.DeleteSession(ctx); err == nil {
			_ = r.Body.Close()
		}
	}()
	return talk(ctx, &cli.CLI{Client: client, Out: os.Stdout, ReadPassword: askPassword, OnFirewall: true}, "", command)
}

func talk(ctx context.Context, c *cli.CLI, host, command string) error {
	if command != "" {
		_, err := c.Run(ctx, command)
		return err
	}
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		// Commands from a file or pipe stop at the first error.
		sc := bufio.NewScanner(os.Stdin)
		for n := 1; sc.Scan(); n++ {
			line := strings.TrimSpace(sc.Text())
			if strings.HasPrefix(line, "#") {
				continue
			}
			more, err := c.Run(ctx, line)
			if err != nil {
				return fmt.Errorf("line %d: %w", n, err)
			}
			if !more {
				return nil
			}
		}
		return sc.Err()
	}
	if host == "" {
		host, _ = os.Hostname()
	}
	old, err := term.MakeRaw(fd)
	if err != nil {
		return err
	}
	defer func() { _ = term.Restore(fd, old) }()
	return c.Interactive(ctx, struct {
		io.Reader
		io.Writer
	}{os.Stdin, os.Stdout}, host)
}
