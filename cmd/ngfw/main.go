// Command ngfw is the command line of NG Firewall.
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
	"strings"

	"golang.org/x/term"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/cli"
)

var version = "development"

func main() {
	remote := flag.String("connect", "", "address of a firewall to manage over the network")
	user := flag.String("user", "admin", "user name, with -connect. Set NGFW_TOKEN to use an API token instead")
	firewall := flag.String("firewall", "", "name of a firewall that this one manages, to work on that one")
	insecure := flag.Bool("insecure", false, "accept any certificate, with -connect")
	socket := flag.String("socket", "/run/ngfw/api.sock", "local socket of the firewall service")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "Usage: ngfw [options] [command]\n\nWithout a command, ngfw reads commands from the terminal or from its input.\n\n")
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
		return api.NewClient("http://ngfw"+path, api.WithHTTPClient(&http.Client{Transport: tr}))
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
	if token := os.Getenv("NGFW_TOKEN"); token != "" {
		return with(token)
	}
	password, ok := os.LookupEnv("NGFW_PASSWORD")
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
	who := api.Credentials{Username: user, Password: password}
	for {
		r, err := c.CreateSession(ctx, who)
		if err != nil {
			var ce *tls.CertificateVerificationError
			if errors.As(err, &ce) {
				return nil, fmt.Errorf("%w\nThe firewall starts with a certificate it made itself. Use -insecure if you trust the network in between", err)
			}
			return nil, err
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
				return nil, err
			}
			who.Code = &code
			continue
		}
		if err != nil || s.Token == nil {
			return nil, fmt.Errorf("sign-in failed: %s", s.Message)
		}
		return with(*s.Token)
	}
}

func run(remote, user, socket, firewall string, insecure bool, args []string) error {
	ctx := context.Background()
	client, err := connect(ctx, remote, user, socket, firewall, insecure)
	if err != nil {
		return err
	}
	c := &cli.CLI{Client: client, Out: os.Stdout, ReadPassword: askPassword}
	if len(args) > 0 {
		_, err := c.Run(ctx, strings.Join(args, " "))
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
	host := firewall
	if host == "" {
		host = remote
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
