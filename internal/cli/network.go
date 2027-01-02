package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/conf"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/schema"
)

// setting is a word with a value, or alone, in commands such as capture.
type setting struct {
	word, help string
	alone      bool
	refs       string   // a collection that offers values
	values     []string // the possible values
}

var connectionSettings = []setting{
	{word: "address", help: "Only connections with this address or network"},
	{word: "port", help: "Only connections to this port"},
	{word: "protocol", help: "Only this protocol", values: []string{"tcp", "udp", "icmp"}},
	{word: "tag", help: "Only connections with this traffic tag", refs: "tags"},
}

var policyTestSettings = []setting{
	{word: "from", help: "Address of the sender"},
	{word: "to", help: "Address the sender asks for"},
	{word: "app", help: "App, for policies that name apps"},
	{word: "protocol", help: "Protocol", values: []string{"tcp", "udp", "icmp"}},
	{word: "port", help: "Destination port"},
	{word: "interface", help: "Where it comes in. Without it, the route to the sender decides", refs: "interfaces"},
	{word: "priority", help: "Priority in the packets (DSCP), such as ef, for policies and tagging rules that ask for one"},
	{word: "draft", help: "Use the draft instead of the running configuration", alone: true},
}

var captureSettings = []setting{
	{word: "address", help: "Only packets from or to this address or network"},
	{word: "port", help: "Only packets from or to this port"},
	{word: "protocol", help: "Only this protocol", values: []string{"tcp", "udp", "icmp", "arp"}},
	{word: "seconds", help: "How long to record. The default is 30"},
	{word: "packets", help: "How many packets to record at most"},
	{word: "file", help: "Write a file for Wireshark instead of showing the packets"},
}

// readSettings reads words such as "port 443 protocol tcp".
func readSettings(ws []string, known []setting) (map[string]string, error) {
	var names []string
	for _, s := range known {
		names = append(names, s.word)
	}
	out := map[string]string{}
	for i := 0; i < len(ws); i++ {
		w, err := conf.Pick(ws[i], names)
		if err != nil {
			return nil, err
		}
		alone := false
		for _, s := range known {
			alone = alone || (s.word == w && s.alone)
		}
		if alone {
			out[w] = "true"
			continue
		}
		if i++; i >= len(ws) {
			return nil, fmt.Errorf("%s: give a value", w)
		}
		out[w] = ws[i]
	}
	return out, nil
}

func settingOptions(known []setting) func(*CLI, []string) []Option {
	return func(c *CLI, ws []string) []Option {
		used := map[string]bool{}
		for i := 0; i < len(ws); i++ {
			for _, s := range known {
				if s.word != ws[i] {
					continue
				}
				used[s.word] = true
				if s.alone {
					break
				}
				if i == len(ws)-1 {
					var out []Option
					for _, v := range s.values {
						out = append(out, Option{v, ""})
					}
					if s.refs != "" {
						out = c.entryNames(schema.Root.ByJSON(s.refs), c.tree())
					}
					if len(out) == 0 {
						out = []Option{{"<" + s.word + ">", s.help}}
					}
					return out
				}
				i++
				break
			}
		}
		var out []Option
		for _, s := range known {
			if !used[s.word] {
				out = append(out, Option{s.word, s.help})
			}
		}
		return out
	}
}

func optional(m map[string]string, k string) *string {
	if v, ok := m[k]; ok {
		return &v
	}
	return nil
}

func number(m map[string]string, k string) (*int, error) {
	v, ok := m[k]
	if !ok {
		return nil, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return nil, fmt.Errorf("%s: %q is not a number", k, v)
	}
	return &n, nil
}

func endpoint(a string, port *int) string {
	if port == nil {
		return a
	}
	return fmt.Sprintf("%s port %d", a, *port)
}

func (c *CLI) showConnections(ctx context.Context, ws []string) error {
	q := api.GetConnectionsParams{Limit: model.Ptr(100)}
	if len(ws) > 0 && slices.ContainsFunc(connectionSettings, func(s setting) bool { return strings.HasPrefix(s.word, ws[0]) }) {
		m, err := readSettings(ws, connectionSettings)
		if err != nil {
			return err
		}
		if q.Port, err = number(m, "port"); err != nil {
			return err
		}
		q.Address, q.Protocol, q.Tag = optional(m, "address"), optional(m, "protocol"), optional(m, "tag")
	} else {
		q.Search, q.Sort = searchText(ws)
	}
	var l api.ConnectionList
	r, err := c.Client.GetConnections(ctx, &q)
	if err := read(r, err, &l); err != nil {
		return err
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "PROTOCOL\tSOURCE\tDESTINATION\tSENT\tRECEIVED\tSTATE\tTAG")
		for _, x := range l.Connections {
			state := or(x.State, "-")
			if x.FastPath {
				state = "fast path"
			}
			dst := endpoint(x.Destination, x.DestinationPort)
			if x.TranslatedDestination != nil {
				dst += " (to " + *x.TranslatedDestination + ")"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", x.Protocol, endpoint(x.Source, x.SourcePort), dst, size(x.SentBytes), size(x.ReceivedBytes), state, or(x.Tag, "-"))
		}
	})
	if l.Total > len(l.Connections) {
		fmt.Fprintf(c.Out, "The first %d of %d\n", len(l.Connections), l.Total)
	}
	return nil
}

func speed(bits int64) string { return fmt.Sprintf("%.2f Mbit/s", float64(bits)/1e6) }

func (c *CLI) showTraffic(ctx context.Context) error {
	var l []api.DeviceTraffic
	r, err := c.Client.GetTraffic(ctx)
	if err := read(r, err, &l); err != nil {
		return err
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "DEVICE\tNAME\tINTERFACE\tRECEIVING\tSENDING\tCONNECTIONS")
		for _, d := range l {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%d\n", d.Address, or(d.Name, "-"), d.Interface, speed(d.ReceiveBitsPerSecond), speed(d.SendBitsPerSecond), d.Connections)
		}
	})
	return nil
}

// showFlows measures twice, because speeds need two looks.
func (c *CLI) showFlows(ctx context.Context, ws []string) error {
	q := api.GetFlowsParams{}
	q.Search, q.Sort = searchText(ws)
	var l api.FlowList
	for try := range 2 {
		r, err := c.Client.GetFlows(ctx, &q)
		if err := read(r, err, &l); err != nil {
			return err
		}
		if l.Connections > 0 || try > 0 {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2500 * time.Millisecond):
		}
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "DEVICE\tAPP\tDESTINATION\tCOUNTRY\tPOLICY\tRECEIVING\tSENDING")
		for _, f := range l.Flows[:min(len(l.Flows), 100)] {
			app := f.Protocol
			if f.Port != nil {
				app = fmt.Sprintf("%s %d", f.Protocol, *f.Port)
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", or(f.DeviceName, f.Device), or(f.App, app), or(f.Host, f.Peer), or(f.Country, "-"), or(f.Policy, "-"), speed(f.ReceiveBitsPerSecond), speed(f.SendBitsPerSecond))
		}
	})
	if l.Total > 100 {
		fmt.Fprintf(c.Out, "The first 100 of %d\n", l.Total)
	}
	return nil
}

func (c *CLI) showUsage(ctx context.Context, back string) error {
	if back == "" {
		back = "hour"
	}
	k, err := conf.Pick(back, []string{"hour", "day", "week", "month"})
	if err != nil {
		return err
	}
	span := api.HistoryRange(k)
	var u api.Usage
	r, err := c.Client.GetUsage(ctx, &api.GetUsageParams{Range: &span})
	if err := read(r, err, &u); err != nil {
		return err
	}
	c.table(func(w io.Writer) {
		for i, x := range []struct {
			head string
			list []api.UsageEntry
		}{{"DEVICE", u.Devices}, {"APP", u.Apps}, {"DESTINATION", u.Destinations}} {
			if i > 0 {
				fmt.Fprintln(w)
			}
			fmt.Fprintf(w, "%s\tNAME\tRECEIVED\tSENT\n", x.head)
			for _, e := range x.list {
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", e.Key, or(e.Name, "-"), size(e.ReceivedBytes), size(e.SentBytes))
			}
		}
	})
	return nil
}

func (c *CLI) dynamicDNSServices(ctx context.Context, code string) error {
	var all []api.DynamicDnsService
	r, err := c.Client.GetDynamicDnsServices(ctx)
	if err := read(r, err, &all); err != nil {
		return err
	}
	if code == "" {
		c.table(func(w io.Writer) {
			fmt.Fprintln(w, "SERVICE\tNAME\tADDRESSES")
			for _, s := range all {
				takes := "IPv4, IPv6"
				if s.Ipv4Only != nil {
					takes = "IPv4"
				}
				fmt.Fprintf(w, "%s\t%s\t%s\n", s.Code, s.Name, takes)
			}
		})
		return nil
	}
	i := slices.IndexFunc(all, func(s api.DynamicDnsService) bool { return s.Code == code })
	if i < 0 {
		return fmt.Errorf("there is no service %q. show dynamic-dns-services lists them", code)
	}
	s := all[i]
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "SETTING\tNEEDED\tWHAT")
		if s.Account != nil {
			needed, what := "-", "instead of the settings below"
			if s.AccountOnly != nil {
				needed, what = "yes", "the only way for this service"
			}
			fmt.Fprintf(w, "account\t%s\tDNS account with the provider %s, %s\n", needed, *s.Account, what)
		}
		for _, x := range []struct {
			word string
			need *api.DynamicDnsNeed
		}{{"server", s.Server}, {"url", s.Address}, {"username", s.Username}, {"password", s.Password}, {"record", s.Record}} {
			if x.need == nil {
				continue
			}
			needed, what := "yes", x.need.Label
			if x.need.Optional != nil {
				needed = "-"
			}
			if x.need.Help != nil {
				what += ". " + *x.need.Help
			}
			fmt.Fprintf(w, "%s\t%s\t%s\n", x.word, needed, what)
		}
	})
	return nil
}

func (c *CLI) showDynamicDNS(ctx context.Context) error {
	var l []api.DynamicDnsStatus
	r, err := c.Client.GetDynamicDns(ctx)
	if err := read(r, err, &l); err != nil {
		return err
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "NAME\tADDRESSES\tUPDATED\tPROBLEM")
		for _, d := range l {
			at := "-"
			if d.Updated != nil {
				at = stamp(*d.Updated)
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", d.Hostname, strings.Join(d.Addresses, ", "), at, or(d.Error, ""))
		}
	})
	return nil
}

func (c *CLI) showAlerts(ctx context.Context) error {
	var l []api.AlertEvent
	r, err := c.Client.GetAlerts(ctx)
	if err := read(r, err, &l); err != nil {
		return err
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "TIME\tEVENT\tTOLD\tMESSAGE")
		for _, e := range l {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", stamp(e.Time), e.Event, strings.Join(model.List(e.SentTo), ", "), e.Message)
			if e.Error != nil {
				fmt.Fprintf(w, "\t\t\tNot sent yet: %s\n", *e.Error)
			}
		}
	})
	return nil
}

func (c *CLI) showBackups(ctx context.Context) error {
	var s api.BackupsStatus
	r, err := c.Client.GetBackups(ctx)
	if err := read(r, err, &s); err != nil {
		return err
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "PLACE\tVERSION\tSTORED\tCOPIES\tSTATE")
		for _, p := range s.Places {
			state, at, version := "current", "never", "-"
			if !p.Current {
				state = "waiting"
			}
			if p.Error != nil {
				state = *p.Error
			}
			if p.Time != nil {
				at, version = stamp(*p.Time), strconv.Itoa(model.Int(p.Version))
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%s\n", p.Name, version, at, model.Int(p.Copies), state)
		}
	})
	fmt.Fprintf(c.Out, "\nKey of this firewall for sftp servers:\n%s\n", s.PublicKey)
	return nil
}

func (c *CLI) testBackup(ctx context.Context, ws []string) error {
	if len(ws) == 0 || len(ws) > 2 || len(ws) == 2 && ws[1] != "trust-new-key" {
		return errors.New("use: test backup <name> [trust-new-key]")
	}
	if len(ws) == 2 {
		r, err := c.Client.ForgetBackupKey(ctx, ws[0], nil)
		if err := read(r, err, nil); err != nil {
			return err
		}
	}
	var s api.BackupPlaceStatus
	r, err := c.Client.CopyBackup(ctx, api.CopyBackupJSONRequestBody{Name: ws[0]})
	if err := read(r, err, &s); err != nil {
		return err
	}
	fmt.Fprintln(c.Out, "Stored as", model.Str(s.File))
	return nil
}

// signIn lets somebody sign in with a cloud service, in a browser anywhere.
func (c *CLI) signIn(ctx context.Context, ws []string) error {
	what, err := conf.Pick(arg(ws, 0), []string{"backup", "workload-backup"})
	if err != nil || len(ws) != 2 {
		return errors.New("use: sign-in backup|workload-backup <name>")
	}
	var workloads *bool
	then := "Try it with: test backup " + ws[1] + ". Then commit in configuration mode"
	if what == "workload-backup" {
		workloads, then = model.Ptr(true), "Commit in configuration mode, and then look at: show workload-backups"
	}
	name := ws[1]
	var s api.BackupSignIn
	r, err := c.Client.StartBackupSignIn(ctx, api.StartBackupSignInJSONRequestBody{Name: name, Workloads: workloads})
	if err := read(r, err, &s); err != nil {
		return err
	}
	body := api.FinishBackupSignInJSONRequestBody{Name: name, Id: s.Id, Workloads: workloads}
	if model.Bool(s.ReturnsCode) {
		fmt.Fprintf(c.Out, "Open this page in a browser on any device and allow the access:\n\n  %s\n\n", s.Address)
		code, err := c.ReadPassword("Code the page shows at the end: ")
		if err != nil {
			return err
		}
		body.Code = &code
	} else {
		fmt.Fprintf(c.Out, "Open %s in a browser on any device and enter this code:\n\n  %s\n\nWaiting until you are done there. Ctrl-C stops.\n", s.Address, model.Str(s.Code))
	}
	for {
		var done struct {
			Done bool `json:"done"`
		}
		r, err := c.Client.FinishBackupSignIn(ctx, body)
		if err := read(r, err, &done); err != nil {
			return err
		}
		if done.Done {
			fmt.Fprintf(c.Out, "Signed in. %s\n", then)
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Second):
		}
	}
}

func (c *CLI) test(ctx context.Context, ws []string) error {
	what, err := conf.Pick(arg(ws, 0), []string{"policy", "alert", "backup", "speed", "radius", "website", "report", "storage-profile"})
	if err != nil {
		return errors.New("use: test policy|alert|backup|speed|radius|website|report|storage-profile ...")
	}
	if what == "alert" {
		if len(ws) != 2 {
			return errors.New("use: test alert <name>")
		}
		r, err := c.Client.TestAlert(ctx, api.TestAlertJSONRequestBody{Name: ws[1]})
		if err := read(r, err, nil); err != nil {
			return err
		}
		fmt.Fprintln(c.Out, "Sent")
		return nil
	}
	if what == "website" {
		return c.testWebsite(ctx, arg(ws, 1))
	}
	if what == "storage-profile" {
		return c.testStorage(ctx, arg(ws, 1))
	}
	if what == "report" {
		return c.testReport(ctx)
	}
	if what == "backup" {
		return c.testBackup(ctx, ws[1:])
	}
	if what == "speed" {
		return c.testSpeed(ctx, ws[1:])
	}
	if what == "radius" {
		return c.testRadius(ctx, ws[1:])
	}
	m, err := readSettings(ws[1:], policyTestSettings)
	if err != nil {
		return err
	}
	if m["from"] == "" || m["to"] == "" {
		return errors.New("use: test policy from <address> to <address> protocol tcp port 443")
	}
	port, err := number(m, "port")
	if err != nil {
		return err
	}
	q := api.PolicyTest{Source: m["from"], Destination: m["to"], Protocol: "tcp", Port: port, Interface: optional(m, "interface"), App: optional(m, "app")}
	if p := m["protocol"]; p != "" {
		q.Protocol = api.PolicyTestProtocol(p)
	}
	if d := m["priority"]; d != "" {
		q.Dscp = model.Ptr(api.Dscp(d))
	}
	if m["draft"] != "" {
		q.Draft = model.Ptr(true)
	}
	var res api.PolicyTestResult
	r, err := c.Client.TestPolicy(ctx, q)
	if err := read(r, err, &res); err != nil {
		return err
	}
	for _, s := range res.Steps {
		fmt.Fprintf(c.Out, "  %s\n", s)
	}
	fmt.Fprintf(c.Out, "%s: %s\n", res.Action, res.Reason)
	return nil
}

func (c *CLI) capture(ctx context.Context, ws []string) error {
	if len(ws) == 0 {
		return errors.New("use: capture <interface> [address <address>] [port <port>] [protocol <protocol>] [seconds <n>] [file <file>]")
	}
	m, err := readSettings(ws[1:], captureSettings)
	if err != nil {
		return err
	}
	p := api.CapturePacketsParams{Interface: ws[0], Address: optional(m, "address"), Format: model.Ptr(api.CapturePacketsParamsFormat("text"))}
	for k, to := range map[string]**int{"port": &p.Port, "seconds": &p.Seconds, "packets": &p.Packets} {
		if *to, err = number(m, k); err != nil {
			return err
		}
	}
	if v := m["protocol"]; v != "" {
		p.Protocol = model.Ptr(api.CapturePacketsParamsProtocol(v))
	}
	name := m["file"]
	if name != "" {
		if err := c.files(); err != nil {
			return err
		}
		p.Format = model.Ptr(api.CapturePacketsParamsFormat("pcap"))
	}
	if p.Seconds == nil {
		p.Seconds = model.Ptr(30)
	}
	fmt.Fprintf(c.Out, "Recording for up to %d seconds\n", *p.Seconds)
	r, err := c.Client.CapturePackets(ctx, &p)
	if err != nil || r.StatusCode >= 300 {
		return read(r, err, nil)
	}
	defer r.Body.Close()
	if name == "" {
		_, err := io.Copy(c.Out, r.Body)
		return err
	}
	f, err := c.openFile(name, os.O_CREATE|os.O_WRONLY|os.O_TRUNC)
	if err != nil {
		return err
	}
	n, err := io.Copy(f, r.Body)
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	fmt.Fprintf(c.Out, "Wrote %s to %s\n", size(n), name)
	return nil
}
