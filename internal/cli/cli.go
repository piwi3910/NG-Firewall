// Package cli is the command line of Kuvryn Guard.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"golang.org/x/term"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/conf"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// CLI runs commands against the API.
type CLI struct {
	Client       *api.Client
	Out          io.Writer
	ReadPassword func(prompt string) (string, error)
	// OnFirewall is for a user who has no shell there: files of the firewall
	// itself are out of reach.
	OnFirewall   bool
	configuring  bool
	draft        *api.Draft
	conversation string // with the assistant, where the last one is not meant
	cached       conf.Tree
	can          []api.Capability // of the hardware, as of asked
	asked        time.Time
	// typed returns a channel that closes when the user presses Enter. It is
	// only set on a terminal, and whoever calls it has to wait for the channel.
	typed    func() <-chan struct{}
	terminal terminal
}

var errExit = errors.New("exit")

type apiError struct{ body api.Error }

func (e *apiError) Error() string {
	s := e.body.Message
	if e.body.Problems != nil {
		for _, p := range *e.body.Problems {
			s += fmt.Sprintf("\n  %s: %s", conf.PathWords(p.Path), p.Message)
		}
	}
	return harmless(s)
}

// read decodes an answer into v.
func read(r *http.Response, err error, v any) error {
	if err != nil {
		return fmt.Errorf("the firewall service does not answer: %w", err)
	}
	defer r.Body.Close()
	b, err := io.ReadAll(r.Body)
	if err != nil {
		return err
	}
	if r.StatusCode >= 300 {
		var e apiError
		if json.Unmarshal(b, &e.body) != nil || e.body.Message == "" {
			return fmt.Errorf("the firewall answered %s", r.Status)
		}
		return &e
	}
	if v == nil || len(b) == 0 {
		return nil
	}
	return json.Unmarshal(b, v)
}

// Prompt is shown before each line.
func (c *CLI) Prompt(host string) string {
	if c.configuring {
		return host + "# "
	}
	return host + "> "
}

func (c *CLI) load(ctx context.Context) error {
	var d api.Draft
	r, err := c.Client.GetDraft(ctx)
	if err := read(r, err, &d); err != nil {
		return err
	}
	return c.keep(d)
}

func (c *CLI) keep(d api.Draft) error {
	t, err := conf.ToTree(d.Config)
	if err != nil {
		return err
	}
	c.draft, c.cached = &d, t
	return nil
}

// tree is the configuration that completions come from.
func (c *CLI) tree() conf.Tree {
	if c.cached == nil {
		_ = c.load(context.Background())
	}
	return c.cached
}

func (c *CLI) edit(ctx context.Context, change func(conf.Tree) error) error {
	if err := c.load(ctx); err != nil {
		return err
	}
	t, err := conf.ToTree(c.draft.Config) // a failed change must not stay in the cache
	if err != nil {
		return err
	}
	before := model.WeakIn(t)
	if err := change(t); err != nil {
		return err
	}
	after := model.WeakIn(t)
	cfg, err := conf.FromTree(t)
	if err != nil {
		return err
	}
	var d api.Draft
	r, err := c.Client.PutDraft(ctx, api.DraftUpdate{Revision: c.draft.Revision, Config: cfg})
	if err := read(r, err, &d); err != nil {
		return err
	}
	c.along(model.Diff(cfg, d.Config))
	for _, w := range after {
		if !slices.ContainsFunc(before, func(b model.Weakness) bool { return b.ID() == w.ID() && b.Says == w.Says }) {
			word := "Warning"
			if w.Note {
				word = "Note"
			}
			fmt.Fprintf(c.Out, "%s: %s. %s\n", word, w.Title(), w.Better)
		}
	}
	earlier := *c.draft
	return errors.Join(c.keep(d), c.sayData(ctx, newly(earlier, d)))
}

// along shows what the firewall changed itself, because a container or virtual machine
// moved or went.
func (c *CLI) along(changes []api.Change) {
	changes = slices.DeleteFunc(slices.Clone(changes), func(x api.Change) bool {
		// A free address in place of auto, and where the plan notes it.
		return x.Path[0] == "containers" || x.Path[0] == "virtualMachines" || x.Kind == api.ChangeKindAdded
	})
	if len(changes) > 0 {
		fmt.Fprintln(c.Out, "With it goes or changes, also in the draft:")
		c.compare(changes)
	}
}

// Run executes one line. It returns false when the session ends.
func (c *CLI) Run(ctx context.Context, line string) (bool, error) {
	ws, err := conf.Split(line)
	if err != nil || len(ws) == 0 {
		return true, err
	}
	if _, ok := c.Out.(*plain); !ok {
		c.Out = &plain{Writer: c.Out}
	}
	run := c.operational
	if c.configuring {
		run = c.configure
	}
	err = run(ctx, ws)
	if errors.Is(err, errExit) {
		return false, nil
	}
	return true, err
}

func arg(ws []string, i int) string {
	if i < len(ws) {
		return ws[i]
	}
	return ""
}

func (c *CLI) operational(ctx context.Context, ws []string) error {
	cmd, err := conf.Pick(ws[0], words(operational))
	if err != nil {
		return err
	}
	switch cmd {
	case "show":
		return c.show(ctx, ws[1:])
	case "configure":
		if err := c.load(ctx); err != nil {
			return err
		}
		c.configuring = true
		if n := len(c.draft.Changes); n > 0 {
			fmt.Fprintf(c.Out, "The draft already has %d change(s). See them with: show | compare\n", n)
		}
	case "object":
		op, err := conf.Pick(arg(ws, 2), []string{"add", "remove"})
		if len(ws) < 4 || err != nil {
			return errors.New("use: object <name> add|remove <address>")
		}
		vals := ws[3:]
		u := api.ObjectUpdate{Add: &vals}
		if op == "remove" {
			u = api.ObjectUpdate{Remove: &vals}
		}
		var st api.ObjectStatus
		r, err := c.Client.UpdateObject(ctx, ws[1], u)
		if err := read(r, err, &st); err != nil {
			return err
		}
		fmt.Fprintf(c.Out, "%s now has %d entries\n", st.Name, st.Count)
	case "clear":
		return c.clear(ctx, ws[1:])
	case "ssh-request":
		return c.decideSSH(ctx, ws[1:])
	case "save-recording":
		return c.saveRecording(ctx, ws[1:])
	case "test":
		return c.test(ctx, ws[1:])
	case "find":
		return c.find(ctx, ws[1:])
	case "controller":
		return c.controller(ctx, ws[1:])
	case "dns-zone":
		return c.dnsZone(ctx, ws[1:])
	case "free-address":
		return c.freeAddress(ctx, ws[1:])
	case "capture":
		return c.capture(ctx, ws[1:])
	case "update":
		return c.update(ctx, ws[1:])
	case "make":
		if len(ws) != 2 || !strings.HasPrefix("decryption-certificate", ws[1]) {
			return errors.New("use: make decryption-certificate")
		}
		var a api.DecryptionAuthority
		r, err := c.Client.MakeDecryptionAuthority(ctx)
		if err := read(r, err, &a); err != nil {
			return err
		}
		c.trust(a)
		return nil
	case "drive":
		return c.drive(ctx, ws[1:])
	case "renew":
		if _, err := conf.Pick(arg(ws, 1), []string{"certificate"}); err != nil || len(ws) != 3 {
			return errors.New("use: renew certificate <name>")
		}
		return c.renew(ctx, ws[2])
	case "revoke":
		if _, err := conf.Pick(arg(ws, 1), []string{"certificate"}); err != nil || len(ws) != 3 {
			return errors.New("use: revoke certificate <name>")
		}
		return c.revoke(ctx, ws[2])
	case "assistant":
		return c.assistant(ctx, ws[1:])
	case "sign-in":
		return c.signIn(ctx, ws[1:])
	case "backup":
		return c.backup(ctx, ws[1:])
	case "boot-file":
		return c.bootFile(ctx, ws[1:])
	case "workload-backup":
		return c.workloadBackup(ctx, ws[1:])
	case "restart", "shut-down":
		return c.power(ctx, cmd, ws[1:])
	case "confirm":
		return c.confirm(ctx)
	case "phone":
		return c.phone(ctx, ws[1:])
	case "password":
		return c.password(ctx, arg(ws, 1))
	case "two-factor":
		return c.twoFactor(ctx, ws[1:])
	case "token":
		return c.token(ctx, ws[1:])
	case "incident":
		return c.judgeIncident(ctx, ws[1:])
	case "change-request":
		return c.changeRequest(ctx, ws[1:])
	case "behaviour":
		return c.behaviour(ctx, ws[1:])
	case "quarantine":
		return c.quarantine(ctx, ws[1:])
	case "honeypot":
		return c.honeypot(ctx, ws[1:])
	case "load-balancer":
		return c.turnServer(ctx, ws[1:])
	case "block":
		return c.block(ctx, ws[1:])
	case "unblock":
		return c.unblock(ctx, ws[1:])
	case "portal-image":
		return c.portalImage(ctx, ws[1:])
	case "threat":
		return c.threat(ctx, ws[1:])
	case "voucher":
		return c.voucher(ctx, ws[1:])
	case "central":
		return c.central(ctx, ws[1:])
	case "cluster":
		return c.cluster(ctx, ws[1:])
	case "help":
		fmt.Fprint(c.Out, helpText)
	case "exit":
		return errExit
	}
	return nil
}

// files says whether commands may read and write files.
func (c *CLI) files() error {
	if c.OnFirewall {
		return errors.New("files are not available here. Use kvguard -connect on your own computer, or the web interface")
	}
	return nil
}

func (c *CLI) table(rows func(w io.Writer)) {
	w := tabwriter.NewWriter(c.Out, 0, 0, 2, ' ', 0)
	rows(w)
	_ = w.Flush()
}

func size(n int64) string {
	const units = "kMGTP"
	if n < 1000 {
		return fmt.Sprintf("%d B", n)
	}
	f, i := float64(n)/1000, 0
	for f >= 1000 && i < len(units)-1 {
		f, i = f/1000, i+1
	}
	return fmt.Sprintf("%.1f %cB", f, units[i])
}

func stamp(t time.Time) string { return t.Local().Format("2006-01-02 15:04") }

func or(s *string, other string) string {
	if s == nil || *s == "" {
		return other
	}
	return *s
}

func (c *CLI) show(ctx context.Context, ws []string) error {
	what, err := conf.Pick(arg(ws, 0), words(operational[0].next))
	if err != nil {
		return fmt.Errorf("use: show %s", strings.Join(words(operational[0].next), "|"))
	}
	switch what {
	case "status":
		var s api.Status
		r, err := c.Client.GetStatus(ctx)
		if err := read(r, err, &s); err != nil {
			return err
		}
		c.table(func(w io.Writer) {
			fmt.Fprintf(w, "Name\t%s\n", s.Hostname)
			fmt.Fprintf(w, "Software\t%s on %s\n", s.SoftwareVersion, s.Architecture)
			fmt.Fprintf(w, "Configuration\tversion %d by %s, %s\n", s.Version.Version, s.Version.User, stamp(s.Version.Time))
			fmt.Fprintf(w, "Uptime\t%s\n", (time.Duration(s.UptimeSeconds) * time.Second).String())
			fmt.Fprintf(w, "Load\t%.2f on %d processor(s)\n", s.Load, s.CpuCount)
			fmt.Fprintf(w, "Memory\t%s of %s\n", size(s.MemoryUsed), size(s.MemoryTotal))
			fmt.Fprintf(w, "Connections\t%d of %d\n", s.Connections, s.ConnectionsMax)
		})
		if s.Version.ConfirmBy != nil {
			fmt.Fprintf(c.Out, "Waiting for confirmation until %s. Type: confirm\n", stamp(*s.Version.ConfirmBy))
		}
		if s.Fault != nil {
			fmt.Fprintf(c.Out, "FAULT: the running configuration is not fully applied: %s\n", *s.Fault)
		}
		if s.Notice != nil {
			fmt.Fprintf(c.Out, "NOTICE: %s\n", *s.Notice)
		}
	case "interfaces":
		var s []api.InterfaceStatus
		r, err := c.Client.GetInterfaceStatus(ctx)
		if err := read(r, err, &s); err != nil {
			return err
		}
		c.table(func(w io.Writer) {
			fmt.Fprintln(w, "INTERFACE\tCARD\tLINK\tRECEIVED\tSENT\tADDRESSES")
			for _, i := range s {
				link := "down"
				if i.Up {
					link = "up"
					if i.SpeedMbps != nil {
						link = fmt.Sprintf("%d Mbit/s", *i.SpeedMbps)
					}
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", i.Name, or(i.Card, "-"), link, size(i.RxBytes), size(i.TxBytes), strings.Join(i.Addresses, ", "))
			}
		})
		for _, i := range s {
			if i.Problem != nil {
				fmt.Fprintf(c.Out, "PROBLEM: %s: %s\n", i.Name, *i.Problem)
			}
		}
	case "policies":
		var s []api.PolicyStatus
		r, err := c.Client.GetPolicyStatus(ctx)
		if err := read(r, err, &s); err != nil {
			return err
		}
		c.table(func(w io.Writer) {
			fmt.Fprintln(w, "POLICY\tNEW CONNECTIONS\tIN TOTAL\tLAST\tCOUNTED SINCE")
			for _, p := range s {
				total, last, since := "-", "-", "-"
				if p.Total != nil && p.Since != nil {
					total, last, since = strconv.FormatInt(*p.Total, 10), "never", stamp(*p.Since)
				}
				if p.Last != nil {
					last = stamp(*p.Last)
				}
				fmt.Fprintf(w, "%s\t%d\t%s\t%s\t%s\n", p.Name, p.Matches, total, last, since)
			}
		})
	case "acceleration":
		return c.showAcceleration(ctx)
	case "controllers":
		return c.showControllers(ctx)
	case "lldp":
		var s []api.LinkNeighbor
		r, err := c.Client.GetLinkNeighbors(ctx)
		if err := read(r, err, &s); err != nil {
			return err
		}
		c.table(func(w io.Writer) {
			fmt.Fprintln(w, "INTERFACE\tCONNECTED TO\tITS PORT\tKIND\tADDRESS")
			for _, n := range s {
				port := model.Str(n.PortDescription)
				if port == "" {
					port = model.Str(n.Port)
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", n.Interface, model.Str(n.System), port, strings.Join(model.List(n.Kinds), ", "), model.Str(n.Address))
			}
		})
	case "spanning-tree":
		return c.showSpanningTree(ctx)
	case "map":
		var m api.NetworkMap
		r, err := c.Client.GetNetworkMap(ctx)
		if err := read(r, err, &m); err != nil {
			return err
		}
		c.table(func(w io.Writer) { networkTree(w, m) })
	case "mobile":
		var s []api.MobileStatus
		r, err := c.Client.GetMobileStatus(ctx)
		if err := read(r, err, &s); err != nil {
			return err
		}
		c.table(func(w io.Writer) {
			fmt.Fprintln(w, "INTERFACE\tSTATE\tIN USE\tNETWORK\tSIGNAL\tADDRESS\tPROBLEM")
			for _, m := range s {
				used, signal := "no", ""
				if m.Active {
					used = "yes"
				}
				if m.SignalPercent != nil {
					signal = fmt.Sprintf("%d%%", *m.SignalPercent)
				}
				network := strings.TrimSpace(model.Str(m.Operator) + " " + model.Str(m.Technology))
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", m.Name, m.State, used, network, signal, model.Str(m.Address), model.Str(m.Error))
			}
		})
	case "wifi":
		return c.showWifi(ctx, ws[1:])
	case "ups":
		var s api.UpsStatus
		r, err := c.Client.GetUpsStatus(ctx)
		if err := read(r, err, &s); err != nil {
			return err
		}
		if !s.Configured {
			fmt.Fprintln(c.Out, "No UPS is set up.")
			return nil
		}
		c.table(func(w io.Writer) {
			line := func(k string, v any) { fmt.Fprintf(w, "%s\t%v\n", k, v) }
			if s.Model != nil {
				line("Model", *s.Model)
			}
			if s.Error != nil {
				line("Problem", *s.Error)
			}
			if s.OnBattery != nil {
				line("Power", map[bool]string{false: "on", true: "out"}[*s.OnBattery])
			}
			if s.BatteryPercent != nil {
				line("Battery", fmt.Sprintf("%d%%", *s.BatteryPercent))
			}
			if s.RuntimeSeconds != nil {
				line("Lasts", fmt.Sprintf("%d minutes", *s.RuntimeSeconds/60))
			}
			if s.LoadPercent != nil {
				line("Load", fmt.Sprintf("%d%%", *s.LoadPercent))
			}
			if s.InputVoltage != nil {
				line("Input", fmt.Sprintf("%g V", *s.InputVoltage))
			}
			if model.Bool(s.ReplaceBattery) {
				line("Battery state", "needs a new battery")
			}
			if model.Bool(s.ShuttingDown) {
				line("Firewall", "shutting down")
			}
		})
	case "time":
		if arg(ws, 1) == "devices" {
			return c.showTimeDevices(ctx)
		}
		if arg(ws, 1) == "ports" {
			return c.showTimePorts(ctx)
		}
		return c.showTime(ctx)
	case "sdwan":
		return c.showSdwan(ctx)
	case "telemetry":
		return c.telemetry(ctx)
	case "watchdog":
		return c.showWatchdog(ctx)
	case "kubernetes":
		return c.showKubernetes(ctx)
	case "switched":
		var s []api.Switched
		r, err := c.Client.GetSwitched(ctx)
		if err := read(r, err, &s); err != nil {
			return err
		}
		if len(s) == 0 {
			fmt.Fprintln(c.Out, "No monitor, schedule or watchdog rule turned anything on or off.")
			return nil
		}
		c.table(func(w io.Writer) {
			fmt.Fprintln(w, "ENTRY\tIS NOW\tBY\tSINCE")
			for _, x := range s {
				state := "off"
				if x.On {
					state = "on"
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", strings.Join(x.Path, " "), state, x.By, x.Time.Local().Format(time.DateTime))
			}
		})
	case "monitors":
		var s []api.MonitorStatus
		r, err := c.Client.GetMonitorStatus(ctx)
		if err := read(r, err, &s); err != nil {
			return err
		}
		c.table(func(w io.Writer) {
			fmt.Fprintln(w, "MONITOR\tSTATE\tSINCE\tLAST RESULT")
			for _, m := range s {
				state, since, last := "up", "", "not tested yet"
				if !m.Up {
					state = "down"
				}
				if m.Since != nil {
					since = m.Since.Local().Format(time.DateTime)
				}
				if m.Error != nil {
					last = *m.Error
				} else if m.Milliseconds != nil {
					last = fmt.Sprintf("%.1f ms", *m.Milliseconds)
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", m.Name, state, since, last)
			}
		})
	case "objects":
		var s []api.ObjectStatus
		r, err := c.Client.GetObjects(ctx)
		if err := read(r, err, &s); err != nil {
			return err
		}
		c.table(func(w io.Writer) {
			fmt.Fprintln(w, "OBJECT\tTYPE\tCONTENTS\tENTRIES\tNOW")
			for _, o := range s {
				if arg(ws, 1) != "" && arg(ws, 1) != o.Name {
					continue
				}
				show := o.Entries
				more := ""
				if len(show) > 3 && arg(ws, 1) == "" {
					show, more = show[:3], ", ..."
				}
				contents := "static"
				if o.Live {
					contents = "dynamic"
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%s%s\n", o.Name, o.Type, contents, o.Count, strings.Join(show, ", "), more)
				if o.Error != nil {
					fmt.Fprintf(w, "\t\t\t\tLast update failed: %s\n", *o.Error)
				}
			}
		})
		for _, o := range s {
			if arg(ws, 1) == o.Name {
				fmt.Fprintln(c.Out, "From:", o.Origin)
			}
		}
	case "routes":
		return c.showRoutes(ctx, ws[1:])
	case "routing":
		var s []api.RoutingNeighbor
		r, err := c.Client.GetRoutingNeighbors(ctx)
		if err := read(r, err, &s); err != nil {
			return err
		}
		c.table(func(w io.Writer) {
			fmt.Fprintln(w, "PROTOCOL\tNEIGHBOR\tTABLE\tINTERFACE\tSTATE\tFOR\tRECEIVED\tSENT\tNOTE")
			count := func(n *int) string {
				if n == nil {
					return "-"
				}
				return strconv.Itoa(*n)
			}
			for _, n := range s {
				since := "-"
				if n.UptimeSeconds != nil {
					since = (time.Duration(*n.UptimeSeconds) * time.Second).String()
				}
				note := or(n.Error, or(n.Description, ""))
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", n.Protocol, n.Neighbor, or(n.Vrf, "main"), or(n.Interface, "-"),
					n.State, since, count(n.Received), count(n.Sent), note)
			}
		})
	case "evpn":
		return c.showEvpn(ctx)
	case "log":
		if arg(ws, 1) == "summary" {
			return c.showLogSummary(ctx, ws[2:])
		}
		return c.log(ctx, ws[1:])
	case "incidents":
		return c.showIncidents(ctx, ws[1:])
	case "behaviour":
		return c.showBehaviour(ctx, ws[1:])
	case "security-check":
		return c.showSecurityCheck(ctx, ws[1:])
	case "quarantine":
		return c.showQuarantine(ctx, ws[1:])
	case "honeypot":
		return c.showHoneypot(ctx, arg(ws, 1))
	case "blocked":
		return c.showBlocked(ctx)
	case "threats":
		return c.showThreats(ctx)
	case "threat-center":
		return c.showThreatCenter(ctx, ws[1:])
	case "threat-lookup":
		return c.showThreatLookup(ctx, ws[1:])
	case "threat-sources":
		return c.showThreatSources(ctx)
	case "threat-feeds":
		return c.showThreatFeeds(ctx)
	case "proxy":
		return c.showProxy(ctx)
	case "antivirus":
		return c.showAntivirus(ctx)
	case "ips":
		return c.showIps(ctx)
	case "ai-gateway":
		return c.showAiGateway(ctx)
	case "ai-prompt-classes":
		return c.showAiPromptClasses(ctx)
	case "ai-usage":
		return c.showAiUsage(ctx, arg(ws, 1))
	case "dns-activity":
		return c.showDnsActivity(ctx, arg(ws, 1))
	case "dns-questions":
		return c.showDnsQuestions(ctx, arg(ws, 1))
	case "dns-lists":
		return c.showDnsLists(ctx)
	case "dns-zones":
		return c.showDnsZones(ctx)
	case "dns-finds":
		return c.showDnsFinds(ctx)
	case "dns-filter":
		return c.showDnsFilter(ctx)
	case "decryption":
		return c.showDecryption(ctx)
	case "tenant-restrictions":
		return c.showTenants(ctx)
	case "web-firewall":
		return c.showWebFirewall(ctx)
	case "services":
		return c.showServices(ctx, strings.Join(ws[1:], " "))
	case "file-types":
		return c.showFileTypes(ctx, strings.Join(ws[1:], " "))
	case "apps":
		return c.showApps(ctx, strings.Join(ws[1:], " "))
	case "measurements":
		return c.showMeasurements(ctx, arg(ws, 1))
	case "web-categories":
		return c.showWebCategories(ctx)
	case "decryption-certificate":
		return c.showDecryptionCertificate(ctx, arg(ws, 1))
	case "ai-models":
		return c.showAiModels(ctx, arg(ws, 1))
	case "removal":
		return c.showRemoval(ctx, arg(ws, 1))
	case "hardware":
		if part := arg(ws, 1); part != "" && strings.HasPrefix("history", part) {
			return c.showHardwareHistory(ctx, arg(ws, 2))
		}
		return c.showHardware(ctx, arg(ws, 1))
	case "capabilities":
		return c.showCapabilities(ctx)
	case "drives":
		return c.showDrives(ctx)
	case "updates":
		return c.showUpdates(ctx)
	case "changelog":
		return c.showChangelog(ctx, arg(ws, 1))
	case "modules":
		return c.showModules(ctx)
	case "containers":
		return c.showContainers(ctx)
	case "virtual-machines":
		return c.showMachines(ctx)
	case "host-devices":
		return c.showHostDevices(ctx)
	case "container-data":
		return c.showContainerData(ctx)
	case "storage":
		return c.showStorage(ctx)
	case "app-catalog":
		return c.showCatalog(ctx, arg(ws, 1))
	case "address-plan":
		return c.showAddressPlan(ctx, arg(ws, 1))
	case "dhcp-options":
		return c.showDhcpOptions(ctx)
	case "boot-files":
		return c.showBootFiles(ctx)
	case "leases":
		var s []api.Lease
		r, err := c.Client.GetLeases(ctx)
		if err := read(r, err, &s); err != nil {
			return err
		}
		c.table(func(w io.Writer) {
			fmt.Fprintln(w, "ADDRESS\tHARDWARE\tNAME\tEXPIRES")
			for _, l := range s {
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", l.Address, l.Mac, or(l.Hostname, "-"), stamp(l.Expires))
			}
		})
	case "assistant":
		return c.showAssistant(ctx, arg(ws, 1))
	case "connections":
		return c.showConnections(ctx, ws[1:])
	case "bandwidths":
		return c.showBandwidths(ctx)
	case "traffic":
		return c.showTraffic(ctx)
	case "flows":
		return c.showFlows(ctx, ws[1:])
	case "usage":
		return c.showUsage(ctx, arg(ws, 1))
	case "report":
		return c.showReport(ctx, ws[1:])
	case "dynamic-dns":
		return c.showDynamicDNS(ctx)
	case "alerts":
		return c.showAlerts(ctx)
	case "time-ranges":
		return c.showTimeRanges(ctx)
	case "internet-lines":
		return c.showLines(ctx)
	case "backups":
		return c.showBackups(ctx)
	case "workload-backups":
		return c.showWorkloadBackups(ctx)
	case "vpn":
		return c.showVPN(ctx)
	case "vpn-certificate":
		return c.showVPNCertificate(ctx)
	case "certificates":
		return c.certificates(ctx)
	case "authorities":
		return c.authorities(ctx)
	case "authority-certificate":
		r, err := c.Client.DownloadAuthority(ctx, arg(ws, 1), "pem")
		return c.text(r, err)
	case "signing-request":
		r, err := c.Client.GetSigningRequest(ctx, arg(ws, 1))
		return c.text(r, err)
	case "dns-providers":
		return c.dnsProviders(ctx, arg(ws, 1))
	case "dynamic-dns-services":
		return c.dynamicDNSServices(ctx, arg(ws, 1))
	case "load-balancers":
		return c.loadBalancers(ctx)
	case "published-services":
		return c.published(ctx)
	case "users":
		return c.showUsers(ctx)
	case "change-requests":
		return c.changeRequests(ctx)
	case "api":
		return c.showAPI(ctx)
	case "devices":
		return c.showDevices(ctx, arg(ws, 1))
	case "device-traffic":
		return c.showDeviceTraffic(ctx, strings.Join(ws[1:], " "))
	case "portal":
		return c.showPortal(ctx)
	case "bastion":
		return c.showBastion(ctx)
	case "radius":
		return c.showRadius(ctx)
	case "recordings":
		return c.showRecordings(ctx)
	case "visitors":
		return c.showVisitors(ctx)
	case "guests":
		return c.showGuests(ctx)
	case "portal-images":
		return c.showPortalImages(ctx)
	case "vouchers":
		return c.showVouchers(ctx)
	case "audit":
		return c.showAudit(ctx, ws[1:])
	case "central":
		return c.showCentral(ctx)
	case "cluster":
		return c.showCluster(ctx)
	case "history":
		h, err := c.history(ctx)
		if err != nil {
			return err
		}
		c.table(func(w io.Writer) {
			fmt.Fprintln(w, "VERSION\tTIME\tUSER\tCOMMENT")
			for _, v := range h {
				mark := ""
				if v.Current {
					mark = " (running)"
				}
				fmt.Fprintf(w, "%d%s\t%s\t%s\t%s\n", v.Version, mark, stamp(v.Time), v.User, or(v.Comment, ""))
			}
		})
	case "version":
		n, err := strconv.Atoi(arg(ws, 1))
		if err != nil {
			return errors.New("use: show version <number>")
		}
		var d api.VersionDetail
		r, err := c.Client.GetVersion(ctx, n)
		if err := read(r, err, &d); err != nil {
			return err
		}
		c.compare(d.Changes)
	case "configuration":
		var cfg api.Config
		r, err := c.Client.GetRunningConfig(ctx)
		if err := read(r, err, &cfg); err != nil {
			return err
		}
		t, err := conf.ToTree(cfg)
		if err != nil {
			return err
		}
		return c.print(ctx, t, ws[1:])
	}
	return nil
}

func (c *CLI) history(ctx context.Context) ([]api.Version, error) {
	var h []api.Version
	r, err := c.Client.GetHistory(ctx)
	return h, read(r, err, &h)
}

// print shows a configuration or a part. "| set" gives commands to paste.
func (c *CLI) print(ctx context.Context, t conf.Tree, ws []string) error {
	if i := slices.Index(ws, "|"); i >= 0 {
		if _, err := conf.Pick(arg(ws, i+1), []string{"set"}); err != nil {
			return errors.New("after | use set")
		}
		cmds, err := conf.Commands(t, ws[:i])
		if err != nil {
			return err
		}
		fmt.Fprintln(c.Out, strings.Join(cmds, "\n"))
		return nil
	}
	s, err := conf.BlockWith(t, ws, c.global(ctx, t))
	if err != nil {
		return err
	}
	fmt.Fprint(c.Out, s)
	return nil
}

func (c *CLI) compare(changes []api.Change) {
	if len(changes) == 0 {
		fmt.Fprintln(c.Out, "No changes")
	}
	for _, x := range changes {
		p := conf.PathWords(x.Path)
		switch x.Kind {
		case api.ChangeKindMoved:
			fmt.Fprintf(c.Out, "~ %s order: %s\n", p, or(x.After, ""))
		case api.ChangeKindRenamed:
			fmt.Fprintf(c.Out, "~ %s renamed from %s\n", p, or(x.Before, ""))
		default:
			if x.Before == nil && x.After == nil {
				sign := "+"
				if x.Kind == api.ChangeKindRemoved {
					sign = "-"
				}
				fmt.Fprintf(c.Out, "%s %s\n", sign, p)
				continue
			}
			if x.Before != nil {
				fmt.Fprintf(c.Out, "- %s %s\n", p, *x.Before)
			}
			if x.After != nil {
				fmt.Fprintf(c.Out, "+ %s %s\n", p, *x.After)
			}
		}
	}
}

func (c *CLI) confirm(ctx context.Context) error {
	var v api.Version
	r, err := c.Client.ConfirmCommit(ctx)
	if err := read(r, err, &v); err != nil {
		return err
	}
	fmt.Fprintf(c.Out, "Version %d is confirmed\n", v.Version)
	return nil
}

func (c *CLI) configure(ctx context.Context, ws []string) error {
	cmd, err := conf.Pick(ws[0], words(configuration))
	if err != nil {
		return err
	}
	rest := ws[1:]
	switch cmd {
	case "set":
		if len(rest) == 0 {
			return errors.New("say what to set. Type set ? for help")
		}
		return c.edit(ctx, func(t conf.Tree) error { return conf.Set(t, rest) })
	case "delete":
		return c.edit(ctx, func(t conf.Tree) error { return conf.Delete(t, rest) })
	case "move":
		return c.edit(ctx, func(t conf.Tree) error { return conf.Move(t, rest) })
	case "rename":
		return c.rename(ctx, rest)
	case "replace":
		return c.replace(ctx, rest)
	case "references":
		return c.references(ctx, rest)
	case "security-check":
		return c.securityCheck(ctx, rest)
	case "show":
		if err := c.load(ctx); err != nil {
			return err
		}
		if i := slices.Index(rest, "|"); i >= 0 {
			if p, _ := conf.Pick(arg(rest, i+1), []string{"compare", "set"}); p == "compare" {
				c.compare(c.draft.Changes)
				return nil
			}
		}
		return c.print(ctx, c.cached, rest)
	case "commit":
		return c.commit(ctx, rest)
	case "find":
		return c.find(ctx, ws[1:])
	case "controller":
		return c.controller(ctx, ws[1:])
	case "free-address":
		return c.freeAddress(ctx, rest)
	case "vpn-client":
		return c.vpnClient(ctx, rest)
	case "certificate-import":
		return c.certificateImport(ctx, rest)
	case "policy-from-traffic":
		return c.policyFromTraffic(ctx, rest)
	case "vpn-import":
		return c.vpnImport(ctx, rest)
	case "client-certificate":
		return c.clientCertificate(ctx, rest)
	case "app":
		return c.app(ctx, rest)
	case "rollback":
		return c.rollback(ctx, rest)
	case "load":
		if len(rest) != 1 {
			return errors.New("use: load <file>")
		}
		if err := c.files(); err != nil {
			return err
		}
		f, err := c.openFile(rest[0], os.O_RDONLY)
		if err != nil {
			return err
		}
		b, err := io.ReadAll(f)
		if err := errors.Join(err, f.Close()); err != nil {
			return err
		}
		q := api.LoadFileRequest{Text: string(b)}
		if strings.Contains(q.Text, "\n# Protected with a password, ") {
			p, err := c.ReadPassword("Password the file was made with: ")
			if err != nil {
				return err
			}
			q.Password = &p
		}
		var d api.Draft
		r, err := c.Client.LoadFile(ctx, q)
		if err := read(r, err, &d); err != nil {
			return err
		}
		if err := c.keep(d); err != nil {
			return err
		}
		fmt.Fprintln(c.Out, "The file is in the draft. Type show | compare to see what changes")
	case "confirm":
		return c.confirm(ctx)
	case "cancel":
		var v api.Version
		r, err := c.Client.CancelCommit(ctx)
		if err := read(r, err, &v); err != nil {
			return err
		}
		fmt.Fprintf(c.Out, "Returned to version %d\n", v.Version)
	case "discard":
		var d api.Draft
		r, err := c.Client.DiscardDraft(ctx)
		if err := read(r, err, &d); err != nil {
			return err
		}
		return c.keep(d)
	case "run":
		if len(rest) == 0 {
			return errors.New("use: run show ...")
		}
		if _, err := conf.Pick(rest[0], []string{"show"}); err != nil {
			return errors.New("run works with show commands")
		}
		return c.show(ctx, rest[1:])
	case "help":
		fmt.Fprint(c.Out, helpText)
	case "exit":
		c.configuring = false
		if err := c.load(ctx); err == nil && len(c.draft.Changes) > 0 {
			fmt.Fprintf(c.Out, "The draft keeps %d uncommitted change(s)\n", len(c.draft.Changes))
		}
		c.remind(ctx)
	}
	return nil
}

// remind tells somebody who leaves that the running version still waits.
func (c *CLI) remind(ctx context.Context) {
	var s api.Status
	r, err := c.Client.GetStatus(ctx)
	if read(r, err, &s) == nil && s.Version.ConfirmBy != nil {
		fmt.Fprintf(c.Out, "Version %d is not confirmed. Type confirm before %s, or the previous version returns\n", s.Version.Version, s.Version.ConfirmBy.Local().Format("15:04:05"))
	}
}

func (c *CLI) commit(ctx context.Context, ws []string) error {
	if err := c.load(ctx); err != nil {
		return err
	}
	req, check, err := commitRequest(ws)
	if err != nil {
		return err
	}
	if check {
		if len(c.draft.Problems) > 0 {
			return &apiError{api.Error{Message: "The draft has problems", Problems: &c.draft.Problems}}
		}
		fmt.Fprintf(c.Out, "No problems found in %d change(s)\n", len(c.draft.Changes))
		c.sayMissing(c.draft.Missing)
		c.sayWorse(c.worse(ctx))
		return nil
	}
	req.Revision = c.draft.Revision
	worse, missing, erase := c.worse(ctx), c.draft.Missing, model.List(c.draft.DeleteData)
	r, err := c.Client.CommitDraft(ctx, req)
	if err := c.committed(ctx, r, err); err != nil {
		return err
	}
	if len(erase) > 0 {
		when := "now"
		if req.ConfirmMinutes != nil && *req.ConfirmMinutes > 0 {
			when = "once you confirm"
		}
		fmt.Fprintf(c.Out, "The data of these is deleted for good %s: %s\n", when, strings.Join(erase, ", "))
	}
	c.sayMissing(missing)
	c.sayWorse(worse)
	return nil
}

// commitRequest reads the words after commit.
func commitRequest(ws []string) (q api.CommitRequest, check bool, err error) {
	// A mistake that cuts off the administrator must not last, so going back is
	// the rule here, as in the web interface.
	m := 5
	q.ConfirmMinutes = &m
	for i := 0; i < len(ws); i++ {
		w, err := conf.Pick(ws[i], []string{"check", "confirmed", "permanent", "comment"})
		if err != nil {
			return q, false, err
		}
		switch w {
		case "check":
			return q, true, nil
		case "confirmed":
			if n, err := strconv.Atoi(arg(ws, i+1)); err == nil {
				m = n
				i++
			}
			if m < 1 || m > 60 {
				return q, false, errors.New("confirm within 1 to 60 minutes")
			}
		case "permanent":
			m = 0
		case "comment":
			if i++; i >= len(ws) {
				return q, false, errors.New("give the comment in quotes")
			}
			q.Comment = &ws[i]
		}
	}
	return q, false, nil
}

func (c *CLI) committed(ctx context.Context, r *http.Response, err error) error {
	var v api.Version
	if err := read(r, err, &v); err != nil {
		return err
	}
	fmt.Fprintf(c.Out, "Version %d is running\n", v.Version)
	if v.ConfirmBy != nil {
		fmt.Fprintf(c.Out, "Type confirm before %s, or the previous version returns\n", v.ConfirmBy.Local().Format("15:04:05"))
	}
	return c.load(ctx)
}

// rollback shows what an earlier version would change, and loads it into the
// draft or commits it at once.
func (c *CLI) rollback(ctx context.Context, ws []string) error {
	n, err := strconv.Atoi(arg(ws, 0))
	if err != nil {
		return errors.New("use: rollback <number>. 0 is the running version, 1 the one before")
	}
	var q api.CommitRequest
	check, now := false, len(ws) > 1
	if now {
		if _, err := conf.Pick(ws[1], []string{"commit"}); err != nil {
			return errors.New("after the number, only commit can follow")
		}
		if q, check, err = commitRequest(ws[2:]); err != nil {
			return err
		}
	}
	h, err := c.history(ctx)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(h, func(v api.Version) bool { return v.Current })
	if i < 0 || n < 0 || i+n >= len(h) {
		return errors.New("there is no such version")
	}
	version := h[i+n].Version
	if now && n == 0 {
		return fmt.Errorf("version %d is already running", version)
	}
	if check {
		var d api.VersionDetail
		r, err := c.Client.GetVersion(ctx, version)
		if err := read(r, err, &d); err != nil {
			return err
		}
		if d.Restore == nil {
			return fmt.Errorf("version %d is already running", version)
		}
		c.compare(d.Restore.Changes)
		if len(d.Restore.Problems) > 0 {
			return &apiError{api.Error{Message: fmt.Sprintf("Version %d has problems", version), Problems: &d.Restore.Problems}}
		}
		return nil
	}
	if err := c.load(ctx); err != nil {
		return err
	}
	// Number 0 is a way to drop them.
	if x := len(c.draft.Changes); x > 0 && n > 0 {
		return fmt.Errorf("the draft has %d uncommitted change(s), which this would drop. Commit them, or type discard first", x)
	}
	if now {
		q.Revision = c.draft.Revision
		r, err := c.Client.RestoreVersion(ctx, version, q)
		return c.committed(ctx, r, err)
	}
	var d api.Draft
	r, err := c.Client.LoadVersion(ctx, api.LoadRequest{Version: version})
	if err := read(r, err, &d); err != nil {
		return err
	}
	c.compare(d.Changes)
	fmt.Fprintf(c.Out, "Version %d is in the draft. Type commit to use it\n", version)
	return c.keep(d)
}

const helpText = `Type ? at any point to see what can follow, and Tab to complete a word.
Words can be shortened: "sh int" is "show interfaces". Ctrl C stops a command.

  configure                 start changing the configuration
  set policy web from inside to outside service https action allow
  show | compare            see what would change
  commit                    use the draft, and go back after 5 minutes...
  confirm                   ...unless you confirm
  commit confirmed 20       the same with 20 minutes
  commit permanent          use the draft for good, such as in a script
  rollback 1                load the previous version into the draft
  rollback 1 commit         go back to it at once, and return unless you confirm
`

// Interactive reads lines from a terminal until the user leaves.
func (c *CLI) Interactive(ctx context.Context, rw io.ReadWriter, host string) error {
	in := c.listen(rw)
	defer in.end()
	t := term.NewTerminal(struct {
		io.Reader
		io.Writer
	}{in, rw}, c.Prompt(host))
	c.attach(t)
	c.Out = t
	c.ReadPassword = c.ask
	c.typed = func() <-chan struct{} {
		done := make(chan struct{})
		t.SetPrompt("")
		c.terminal.mu.Lock()
		c.terminal.following = done
		c.terminal.mu.Unlock()
		go func() {
			defer close(done)
			_, _ = t.ReadLine()
		}()
		return done
	}
	t.AutoCompleteCallback = func(line string, pos int, key rune) (string, int, bool) {
		if (key != '\t' && key != '?') || pos != len(line) || strings.Count(line, `"`)%2 == 1 || c.isFollowing() {
			return "", 0, false
		}
		next, opts := c.complete(line)
		if key == '\t' && next != line {
			return next, len(next), true
		}
		if len(opts) == 0 {
			opts = []Option{{"<enter>", "Run the command"}}
		}
		var b strings.Builder
		w := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
		for _, o := range opts {
			fmt.Fprintf(w, "  %s\t%s\n", o.Word, o.Help)
		}
		_ = w.Flush()
		fmt.Fprintf(t, "%s%s\n%s", c.Prompt(host), line, b.String())
		return line, pos, true
	}
	for {
		t.SetPrompt(c.Prompt(host))
		line, err := t.ReadLine()
		if errors.Is(err, io.EOF) {
			return nil
		} else if err != nil && !errors.Is(err, term.ErrPasteIndicator) {
			return err
		}
		more, err := c.runTyped(ctx, line)
		if err != nil {
			fmt.Fprintf(t, "%s\n", err)
		}
		if !more {
			return nil
		}
	}
}
