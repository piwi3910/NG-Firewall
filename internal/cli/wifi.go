package cli

import (
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func dbm(n *int) string {
	if n == nil {
		return "-"
	}
	return fmt.Sprintf("%d dBm", *n)
}

func mbit(receive, send *float32) string {
	if receive == nil && send == nil {
		return "-"
	}
	f := func(v *float32) string {
		if v == nil {
			return "-"
		}
		return strconv.FormatFloat(float64(*v), 'f', -1, 32)
	}
	return f(receive) + " / " + f(send)
}

// showWifi prints the Wi-Fi cards, and with networks what one of them receives.
func (c *CLI) showWifi(ctx context.Context, ws []string) error {
	if len(ws) == 2 && ws[0] == "networks" {
		fmt.Fprintln(c.Out, "Looking around, which takes some seconds.")
		var s []api.WifiFound
		r, err := c.Client.ScanWifi(ctx, api.ScanWifiJSONRequestBody{Interface: ws[1]})
		if err := read(r, err, &s); err != nil {
			return err
		}
		c.table(func(w io.Writer) {
			fmt.Fprintln(w, "NETWORK\tSIGNAL\tBAND\tCHANNEL\tSECURITY\tACCESS POINT")
			for _, n := range s {
				name := n.Ssid
				if name == "" {
					name = "(hidden)"
				}
				fmt.Fprintf(w, "%q\t%s\t%s GHz\t%d\t%s\t%s\n", name, dbm(n.SignalDbm), n.Band, n.Channel, n.Security, n.AccessPoint)
			}
		})
		return nil
	} else if len(ws) > 0 {
		return fmt.Errorf("use: show wifi, or show wifi networks <card>")
	}
	var s []api.WifiCard
	r, err := c.Client.GetWifiStatus(ctx)
	if err := read(r, err, &s); err != nil {
		return err
	}
	if len(s) == 0 {
		fmt.Fprintln(c.Out, "This firewall has no Wi-Fi card.")
		return nil
	}
	for n, x := range s {
		if n > 0 {
			fmt.Fprintln(c.Out)
		}
		c.table(func(w io.Writer) {
			fmt.Fprintf(w, "Card\t%s (%s)\n", x.Name, strings.TrimSpace(model.Str(x.Driver)+" "+model.Str(x.Device)))
			fmt.Fprintf(w, "State\t%s\n", x.State)
			if x.Problem != nil {
				fmt.Fprintf(w, "PROBLEM\t%s\n", *x.Problem)
			}
			if x.Active && x.Channel != nil {
				fmt.Fprintf(w, "Channel\t%d on %s GHz, %d MHz wide\n", *x.Channel, model.Str(x.Band), model.Int(x.Width))
			}
			if x.Ssid != nil {
				fmt.Fprintf(w, "Connected to\t%q at %s, signal %s, %s Mbit/s in and out\n", *x.Ssid, model.Str(x.AccessPoint), dbm(x.SignalDbm), mbit(x.ReceiveMbps, x.SendMbps))
			}
			if len(x.Roles) > 0 {
				can := []string{}
				for _, r := range x.Roles {
					can = append(can, string(r))
				}
				fmt.Fprintf(w, "Can be\t%s\n", strings.Join(can, ", "))
				if x.Together != nil {
					fmt.Fprintf(w, "Both at once\t%s\n", map[api.WifiCardTogether]string{api.WifiCardTogetherNo: "no", api.WifiCardTogetherSameChannel: "yes, on the channel of the client", api.WifiCardTogetherAnyChannel: "yes"}[*x.Together])
				}
				if x.FourAddress != nil {
					fmt.Fprintf(w, "Client in a bridge\t%s\n", map[bool]string{true: "yes, when the access point has 4-address mode", false: "no"}[*x.FourAddress])
				}
				fmt.Fprintf(w, "Networks at a time\t%d as an access point\n", model.Int(x.MaxNetworks))
				country := model.Str(x.Country)
				if country == "00" {
					country = "no country yet, so only what is allowed everywhere"
				}
				fmt.Fprintf(w, "Radio rules of\t%s\n", country)
			}
			for _, b := range x.Bands {
				var use []string
				for _, ch := range b.Channels {
					if ch.AccessPoint {
						use = append(use, strconv.Itoa(ch.Number))
					}
				}
				switch {
				case len(use) > 0:
				case !b.AccessPoint:
					use = []string{"none, only as a client"}
				case model.Str(x.Country) == "00":
					use = []string{"set a country first"}
				default:
					use = []string{"none in this country"}
				}
				fmt.Fprintf(w, "%s GHz\tup to %d MHz wide, for an access point: %s\n", b.Band, b.Width, strings.Join(use, " "))
			}
		})
		if s := x.Client; s != nil {
			fmt.Fprintf(c.Out, "\n%s, the client on this card: %s\n", s.Interface, s.State)
			if s.Problem != nil {
				fmt.Fprintf(c.Out, "PROBLEM: %s\n", *s.Problem)
			}
			if s.Ssid != nil {
				fmt.Fprintf(c.Out, "Connected to %q at %s, signal %s, channel %d on %s GHz\n", *s.Ssid, model.Str(s.AccessPoint), dbm(s.SignalDbm), model.Int(s.Channel), model.Str(s.Band))
			}
		}
		for _, n := range model.List(x.Networks) {
			fmt.Fprintf(c.Out, "\n%s sends %q to %d devices\n", n.Interface, n.Ssid, len(n.Devices))
			if len(n.Devices) == 0 {
				continue
			}
			c.table(func(w io.Writer) {
				fmt.Fprintln(w, "DEVICE\tSIGNAL\tMBIT/S IN / OUT\tCONNECTED")
				for _, d := range n.Devices {
					fmt.Fprintf(w, "%s\t%s\t%s\t%d min\n", d.Mac, dbm(d.SignalDbm), mbit(d.ReceiveMbps, d.SendMbps), model.Int(d.ConnectedSeconds)/60)
				}
			})
		}
	}
	return nil
}

func wifiArg(c *CLI, ws []string) []Option {
	if len(ws) > 0 {
		return nil
	}
	c.tree()
	if c.draft == nil {
		return nil
	}
	var out []Option
	for _, i := range c.draft.Config.Interfaces {
		if i.Type == api.InterfaceTypeWifi && model.WifiCard(i) == i.Name {
			out = append(out, Option{i.Name, "Wi-Fi card"})
		}
	}
	return out
}
