package ups

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

const timeout = 5 * time.Second

// client talks to a NUT server, see
// https://networkupstools.org/docs/developer-guide.chunked/net-protocol.html
type client struct {
	conn net.Conn
	r    *bufio.Reader
	name string
	// card tells that the UPS has its own network card.
	card bool
}

// server returns where the UPS of u is offered, and its name there.
func server(u api.Ups) (addr, name string) {
	if u.Connection == nil || *u.Connection != api.UpsConnectionNetwork {
		return "127.0.0.1:3493", "ups"
	}
	name = model.Str(u.Name)
	if name == "" {
		name = "ups"
	}
	return model.UpsServer(u), name
}

func dial(ctx context.Context, u api.Ups) (*client, error) {
	addr, name := server(u)
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		var op *net.OpError
		if errors.As(err, &op) {
			err = op.Err
		}
		return nil, fmt.Errorf("cannot connect to %s: %w", addr, err)
	}
	c := &client{conn: conn, r: bufio.NewReader(conn), name: name, card: u.Connection != nil && *u.Connection == api.UpsConnectionSnmp}
	// Signed in, the other machine waits for the firewall before it lets the
	// UPS switch off. A user for SNMP is the driver's business, not that of the
	// server on this firewall.
	if user := model.Str(u.Username); user != "" && u.Connection != nil && *u.Connection == api.UpsConnectionNetwork {
		for _, l := range []string{"USERNAME " + quote(user), "PASSWORD " + quote(model.Str(u.Password)), "LOGIN " + quote(name)} {
			if _, err := c.ask(l); err != nil {
				c.conn.Close()
				return nil, err
			}
		}
	}
	return c, nil
}

func quote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

var refusals = map[string]string{
	"ACCESS-DENIED":        "The user name or password is wrong",
	"UNKNOWN-UPS":          "There is no UPS with this name",
	"DRIVER-NOT-CONNECTED": "No UPS is connected",
	"DATA-STALE":           "The UPS stopped answering",
}

func (c *client) line() (string, error) {
	l, err := c.r.ReadString('\n')
	if err != nil {
		return "", errors.New("the connection broke")
	}
	l = strings.TrimSpace(l)
	if e, ok := strings.CutPrefix(l, "ERR "); ok {
		code, _, _ := strings.Cut(e, " ")
		if c.card && (code == "DRIVER-NOT-CONNECTED" || code == "DATA-STALE") {
			// The driver does not say which of these it is.
			return "", errors.New("The network card of the UPS does not answer. Check its address, that SNMP is on there, and the user or community")
		}
		if text := refusals[code]; text != "" {
			return "", errors.New(text)
		}
		return "", fmt.Errorf("the server answered %s", code)
	}
	return l, nil
}

func (c *client) ask(l string) (string, error) {
	_ = c.conn.SetDeadline(time.Now().Add(timeout))
	if _, err := fmt.Fprintf(c.conn, "%s\n", l); err != nil {
		return "", errors.New("the connection broke")
	}
	return c.line()
}

// variables reads everything the UPS says.
func (c *client) variables() (map[string]string, error) {
	l, err := c.ask("LIST VAR " + quote(c.name))
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(l, "BEGIN LIST VAR") {
		return nil, fmt.Errorf("the server answered %q", l)
	}
	out := map[string]string{}
	for range 10000 {
		if l, err = c.line(); err != nil {
			return nil, err
		}
		if strings.HasPrefix(l, "END LIST VAR") {
			return out, nil
		}
		// VAR ups battery.charge "93"
		f := strings.SplitN(l, " ", 4)
		if len(f) == 4 && f[0] == "VAR" {
			v := strings.TrimSuffix(strings.TrimPrefix(f[3], `"`), `"`)
			out[f[2]] = strings.NewReplacer(`\\`, `\`, `\"`, `"`).Replace(v)
		}
	}
	return nil, errors.New("the server does not stop talking")
}
