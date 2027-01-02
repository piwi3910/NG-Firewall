package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/conf"
)

func vpnClientArgs(c *CLI, ws []string) []Option {
	switch len(ws) {
	case 0:
		var out []Option
		list, _ := c.tree()["interfaces"].([]any)
		for _, e := range list {
			m := e.(conf.Tree)
			if t := m["type"]; t == "wireguard" || t == "ipsec" || t == "openvpn" {
				out = append(out, Option{fmt.Sprint(m["name"]), fmt.Sprint(t)})
			}
		}
		return out
	case 1:
		return []Option{{"<name>", "Name for the device"}}
	case 2:
		return []Option{{"user", "User the device belongs to"}}
	case 3:
		return []Option{{"<user>", ""}}
	}
	return nil
}

func (c *CLI) vpnClient(ctx context.Context, ws []string) error {
	if len(ws) != 2 && (len(ws) != 4 || ws[2] != "user") {
		return errors.New("use: vpn-client <interface> <name> [user <user>]")
	}
	req := api.VpnClientRequest{Name: ws[1]}
	if len(ws) == 4 {
		req.User = &ws[3]
	}
	var v api.VpnClient
	r, err := c.Client.AddVpnClient(ctx, ws[0], req)
	if err := read(r, err, &v); err != nil {
		return err
	}
	if v.Config != nil {
		fmt.Fprintf(c.Out, "# Configuration for %s. It is shown only now. Type commit to let it connect.\n%s", v.Name, *v.Config)
	} else {
		fmt.Fprintf(c.Out, "Server    %s\nUser name %s\nPassword  %s\nThe device must trust the certificate from: show vpn-certificate\nType commit to let it connect\n", or(v.Server, ""), or(v.Username, ""), or(v.Password, ""))
	}
	return c.load(ctx)
}

func vpnImportArgs(c *CLI, ws []string) []Option {
	switch len(ws) {
	case 0:
		return []Option{{"<name>", "Name for the interface, such as ovpn1"}}
	case 1:
		return []Option{{"<file>", "The .ovpn file"}}
	case 2:
		return []Option{{"zone", "Zone for a new interface"}}
	case 3:
		return c.names("zones")
	}
	return nil
}

// vpnImport reads the file that a VPN provider or another firewall made.
func (c *CLI) vpnImport(ctx context.Context, ws []string) error {
	if len(ws) != 2 && (len(ws) != 4 || ws[2] != "zone") {
		return errors.New("use: vpn-import <interface> <file> [zone <zone>]")
	}
	f, err := c.openFile(ws[1], os.O_RDONLY)
	if err != nil {
		return err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 256<<10))
	if err != nil {
		return err
	}
	req := api.VpnFile{File: string(b)}
	if len(ws) == 4 {
		req.Zone = &ws[3]
	}
	var v api.VpnFileResult
	r, err := c.Client.ImportVpnFile(ctx, ws[0], req)
	if err := read(r, err, &v); err != nil {
		return err
	}
	for _, n := range v.Notes {
		fmt.Fprintln(c.Out, n)
	}
	if v.NeedsPassword {
		fmt.Fprintf(c.Out, "The server asks for a user name and password. Set them with:\n  set interface %s openvpn username <name> password <password>\n", v.Interface)
	}
	fmt.Fprintln(c.Out, "Type commit to connect")
	return c.load(ctx)
}

func (c *CLI) showVPN(ctx context.Context) error {
	var s []api.VpnStatus
	r, err := c.Client.GetVpnStatus(ctx)
	if err := read(r, err, &s); err != nil {
		return err
	}
	for _, t := range s {
		fmt.Fprintf(c.Out, "%s (%s)\n", t.Interface, t.Type)
		if t.PublicKey != nil {
			fmt.Fprintf(c.Out, "Public key: %s\n", *t.PublicKey)
		}
		if t.Error != nil {
			fmt.Fprintf(c.Out, "PROBLEM: %s\n", *t.Error)
		}
		if t.LoginUrl != nil {
			fmt.Fprintf(c.Out, "Sign in at: %s\n", *t.LoginUrl)
		}
		if t.NodeId != nil {
			fmt.Fprintf(c.Out, "Node ID: %s\n", *t.NodeId)
		}
		if t.Addresses != nil {
			fmt.Fprintf(c.Out, "Addresses: %s\n", strings.Join(*t.Addresses, ", "))
		}
		if t.Offered != nil {
			fmt.Fprintf(c.Out, "Offered by the server: %s\n", strings.Join(*t.Offered, ", "))
		}
		c.table(func(w io.Writer) {
			fmt.Fprintln(w, "PEER\tSTATE\tPOST-QUANTUM\tFROM\tADDRESSES\tSINCE\tRECEIVED\tSENT")
			for _, p := range t.Peers {
				state, since := "down", "-"
				if p.Connected {
					state = "up"
				}
				pq := "-"
				if p.PostQuantum != nil {
					pq = map[bool]string{true: "yes", false: "no"}[*p.PostQuantum]
				}
				if p.Since != nil {
					since = stamp(*p.Since)
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", p.Name, state, pq, or(p.Endpoint, "-"), strings.Join(p.Addresses, ", "), since, size(p.RxBytes), size(p.TxBytes))
			}
		})
		fmt.Fprintln(c.Out)
	}
	if len(s) == 0 {
		fmt.Fprintln(c.Out, "No VPN tunnels")
	}
	return nil
}

func (c *CLI) showVPNCertificate(ctx context.Context) error {
	r, err := c.Client.GetVpnCa(ctx)
	return c.text(r, err)
}

// text shows an answer that is a file.
func (c *CLI) text(r *http.Response, err error) error {
	if err != nil || r.StatusCode >= 300 {
		return read(r, err, nil)
	}
	defer r.Body.Close()
	_, err = io.Copy(c.Out, r.Body)
	return err
}

func clientCertificateArgs(c *CLI, ws []string) []Option {
	switch len(ws) {
	case 0:
		return c.names("authorities")
	case 1:
		return []Option{{"<device>", "Name of the device or the person, such as laptop-anna"}}
	case 2:
		return []Option{{"<file>", "File to write, such as laptop-anna.p12"}}
	}
	return nil
}

// clientCertificate writes a file that a device installs to visit websites that ask
// for a certificate.
func (c *CLI) clientCertificate(ctx context.Context, ws []string) error {
	if err := c.files(); err != nil {
		return err
	}
	if len(ws) != 3 {
		return errors.New("use: client-certificate <authority> <device> <file>")
	}
	p, err := c.ReadPassword("Password for the file, 8 characters or more: ")
	if err != nil {
		return err
	}
	r, err := c.Client.MakeClientCertificate(ctx, ws[0], api.ClientCertificateRequest{Name: ws[1], Password: p})
	if err != nil || r.StatusCode >= 300 {
		return read(r, err, nil)
	}
	defer r.Body.Close()
	b, err := io.ReadAll(r.Body)
	if err != nil {
		return err
	}
	f, err := c.openFile(ws[2], os.O_CREATE|os.O_EXCL|os.O_WRONLY)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	fmt.Fprintln(c.Out, "Saved. Install it on the device with the password. The firewall keeps no copy")
	return nil
}
