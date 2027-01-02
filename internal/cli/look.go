package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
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

// What the web interface draws as graphs or offers next to a form, in words.

var historyRanges = []command{
	leaf("hour", "The last hour, also without a word"),
	leaf("day", "The last 24 hours"),
	leaf("week", "The last seven days"),
	leaf("month", "The last 31 days"),
}

func historyRange(word string) (*api.HistoryRange, error) {
	if word == "" {
		word = "hour"
	}
	w, err := conf.Pick(word, words(historyRanges))
	if err != nil {
		return nil, errors.New("use hour, day, week or month")
	}
	return model.Ptr(api.HistoryRange(w)), nil
}

// measuredRow sums a graph up in one line. Steps without a measurement are below zero.
func measuredRow(w io.Writer, name string, values api.Values, unit func(float64) string) {
	low, high, sum, last, n := math.Inf(1), math.Inf(-1), 0.0, 0.0, 0
	for _, v := range values {
		if v < 0 || math.IsNaN(v) {
			continue
		}
		low, high, sum, last, n = min(low, v), max(high, v), sum+v, v, n+1
	}
	if n == 0 {
		return
	}
	fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", name, unit(low), unit(sum/float64(n)), unit(high), unit(last))
}

const measuredHead = "\tLOWEST\tAVERAGE\tHIGHEST\tLAST"

func plainNumber(unit string) func(float64) string {
	return func(v float64) string { return strconv.FormatFloat(v, 'f', 1, 64) + unit }
}

func bytesPerSecond(v float64) string { return size(int64(v)) + "/s" }

func bitsPerSecond(v float64) string {
	return strings.Replace(size(int64(v)), "B", "bit", 1) + "/s"
}

func (c *CLI) showMeasurements(ctx context.Context, word string) error {
	back, err := historyRange(word)
	if err != nil {
		return err
	}
	var m api.Measurements
	r, err := c.Client.GetMeasurements(ctx, &api.GetMeasurementsParams{Range: back})
	if err := read(r, err, &m); err != nil {
		return err
	}
	fmt.Fprintf(c.Out, "Since %s, averages of %s\n\n", stamp(m.From), time.Duration(m.StepSeconds)*time.Second)
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, measuredHead)
		measuredRow(w, "Processor", m.Machine.Processor, plainNumber(" %"))
		measuredRow(w, "Memory", m.Machine.Memory, plainNumber(" %"))
		measuredRow(w, "Temperature", m.Machine.Temperature, plainNumber(" °C"))
		measuredRow(w, "Connections", m.Machine.Connections, plainNumber(""))
		measuredRow(w, "Log, allowed per minute", m.Log.Allowed, plainNumber(""))
		measuredRow(w, "Log, blocked per minute", m.Log.Blocked, plainNumber(""))
		measuredRow(w, "Log, alerts per minute", m.Log.Alerts, plainNumber(""))
		for _, i := range m.Interfaces {
			measuredRow(w, i.Name+" received", i.Receive, bitsPerSecond)
			measuredRow(w, i.Name+" sent", i.Send, bitsPerSecond)
		}
	})
	return nil
}

func (c *CLI) showHardwareHistory(ctx context.Context, word string) error {
	back, err := historyRange(word)
	if err != nil {
		return err
	}
	var h api.HardwareHistory
	r, err := c.Client.GetHardwareHistory(ctx, &api.GetHardwareHistoryParams{Range: back})
	if err := read(r, err, &h); err != nil {
		return err
	}
	units := map[api.HardwareSeriesKind]func(float64) string{
		"processor": plainNumber(" %"), "memory": plainNumber(" %"), "file-system": plainNumber(" %"),
		"temperature": plainNumber(" °C"), "fan": plainNumber(" rpm"), "power": plainNumber(" W"),
		"read": bytesPerSecond, "write": bytesPerSecond, "packets": plainNumber("/s"), "lost": plainNumber("/s"),
	}
	fmt.Fprintf(c.Out, "Since %s, averages of %s\n\n", stamp(h.From), time.Duration(h.StepSeconds)*time.Second)
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, measuredHead)
		for _, s := range h.Series {
			unit := units[s.Kind]
			if unit == nil {
				unit = plainNumber("")
			}
			measuredRow(w, strings.TrimSpace(string(s.Kind)+" "+s.Name), s.Values, unit)
		}
	})
	return nil
}

// eventKinds are the words of show log that choose a kind of entry.
var eventKinds = []string{"connection", "ips", "policy", "malware", "threat", "web", "system", "service"}

func (c *CLI) showLogSummary(ctx context.Context, ws []string) error {
	q := api.GetEventSummaryParams{}
	if slices.Contains(eventKinds, arg(ws, 0)) {
		q.Kind, ws = model.Ptr(api.EventKind(ws[0])), ws[1:]
	}
	var sort *string
	if q.Search, sort = searchText(ws); sort != nil {
		return errors.New("a summary has no order: leave out sort")
	}
	var s api.EventSummary
	r, err := c.Client.GetEventSummary(ctx, &q)
	if err := read(r, err, &s); err != nil {
		return err
	}
	allowed, blocked := 0, 0
	for _, b := range s.Bars {
		allowed, blocked = allowed+b.Allowed, blocked+b.Blocked
	}
	fmt.Fprintf(c.Out, "%d entries since %s, %d allowed, %d blocked\n", s.Total, stamp(s.From), allowed, blocked)
	for _, t := range s.Top {
		if len(t.Values) == 0 {
			continue
		}
		fmt.Fprintln(c.Out)
		c.table(func(w io.Writer) {
			fmt.Fprintln(w, strings.ToUpper(t.Field)+"\tENTRIES")
			for _, v := range t.Values {
				fmt.Fprintf(w, "%s\t%d\n", or(v.Label, v.Value), v.Count)
			}
		})
	}
	return nil
}

func (c *CLI) showWebCategories(ctx context.Context) error {
	var s api.WebCategories
	r, err := c.Client.GetWebCategories(ctx)
	if err := read(r, err, &s); err != nil {
		return err
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "CATEGORY\tUSED\tWEBSITES\tUPDATED\tWHAT IT HAS")
		for _, x := range s.Categories {
			used, updated := "no", "-"
			if x.Used {
				used = "yes"
			}
			if x.Updated != nil {
				updated = stamp(*x.Updated)
			}
			about := x.Description
			if x.Error != nil {
				about = "PROBLEM: " + *x.Error
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", x.Name, used, maybe(x.Domains, "%d"), updated, about)
		}
	})
	fmt.Fprintf(c.Out, "\n%s. Terms: %s\n", strings.TrimSuffix(s.Credit, "."), s.Terms)
	return nil
}

func (c *CLI) testWebsite(ctx context.Context, site string) error {
	if site == "" {
		return errors.New("use: test website <website>")
	}
	var s api.WebsiteCheck
	r, err := c.Client.CheckWebsite(ctx, &api.CheckWebsiteParams{Site: site})
	if err := read(r, err, &s); err != nil {
		return err
	}
	var in []string
	for _, x := range s.Categories {
		in = append(in, string(x))
	}
	if len(in) == 0 {
		in = []string{"none that is downloaded"}
	}
	fmt.Fprintf(c.Out, "%s, categories: %s\n", s.Site, strings.Join(in, ", "))
	if len(s.Filters) == 0 {
		fmt.Fprintln(c.Out, "No web filter is running")
		return nil
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "WEB FILTER\tRESULT\tREASON")
		for _, f := range s.Filters {
			result := "allowed"
			if f.Blocked {
				result = "blocked"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\n", f.Name, result, f.Reason)
		}
	})
	return nil
}

func (c *CLI) findAddress(ctx context.Context, ws []string) error {
	if len(ws) < 1 || len(ws) > 2 {
		return errors.New("use: find address <IPv4 address> [interface]")
	}
	q := api.GetAddressUserParams{Address: ws[0]}
	if len(ws) == 2 {
		q.Interface = &ws[1]
	}
	var u api.AddressUser
	r, err := c.Client.GetAddressUser(ctx, &q)
	if err := read(r, err, &u); err != nil {
		return err
	}
	if u.Mac == nil && u.Name == nil {
		fmt.Fprintln(c.Out, "Nobody answers at", ws[0])
		return nil
	}
	fmt.Fprintf(c.Out, "%s (%s) on %s\n", or(u.Name, "Unknown device"), or(u.Mac, "-"), or(u.Interface, "-"))
	return nil
}

func (c *CLI) findTelegramChats(ctx context.Context, alert string) error {
	if alert == "" {
		return errors.New("use: find telegram-chats <alert>. Its token must be in the draft")
	}
	var l []api.TelegramChat
	r, err := c.Client.FindTelegramChats(ctx, api.FindTelegramChatsJSONRequestBody{Name: &alert})
	if err := read(r, err, &l); err != nil {
		return err
	}
	if len(l) == 0 {
		fmt.Fprintln(c.Out, "No chats. Send your bot a message first")
		return nil
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "CHAT\tNAME")
		for _, x := range l {
			fmt.Fprintf(w, "%s\t%s\n", x.Id, x.Title)
		}
	})
	return nil
}

func (c *CLI) lines(l []string, none string) {
	if len(l) == 0 {
		fmt.Fprintln(c.Out, none)
	}
	for _, x := range l {
		fmt.Fprintln(c.Out, x)
	}
}

func (c *CLI) showAiModels(ctx context.Context, provider string) error {
	if provider == "" {
		return errors.New("use: show ai-models <provider>")
	}
	var l []string
	r, err := c.Client.GetAiProviderModels(ctx, provider)
	if err := read(r, err, &l); err != nil {
		return err
	}
	c.lines(l, "It offers no models")
	return nil
}

func (c *CLI) assistantModels(ctx context.Context) error {
	var m api.AssistantModels
	r, err := c.Client.GetAssistantModels(ctx)
	if err := read(r, err, &m); err != nil {
		return err
	}
	if m.Error != nil {
		return errors.New(*m.Error)
	}
	c.lines(m.Models, "It offers no models")
	return nil
}

func (c *CLI) deleteConversation(ctx context.Context, which string) error {
	s, err := c.assistantStatus(ctx)
	if err != nil {
		return err
	}
	n, err := strconv.Atoi(which)
	if err != nil || n < 1 || n > len(s.Conversations) {
		return errors.New("use: assistant delete <number>, from show assistant")
	}
	id := s.Conversations[n-1].Id
	r, err := c.Client.DeleteConversation(ctx, id)
	if err := read(r, err, nil); err != nil {
		return err
	}
	if c.conversation == id {
		c.conversation = ""
	}
	return nil
}

func (c *CLI) showDecryptionCertificate(ctx context.Context, format string) error {
	if format == "" {
		var a api.DecryptionAuthority
		r, err := c.Client.GetDecryptionAuthority(ctx)
		if err := read(r, err, &a); err != nil {
			return err
		}
		c.trust(a)
		return nil
	}
	if format != "pem" && format != "mobileconfig" {
		return errors.New("use: show decryption-certificate [pem|mobileconfig]")
	}
	r, err := c.Client.DownloadDecryptionAuthority(ctx, api.DownloadDecryptionAuthorityParamsFormat(format))
	return c.text(r, err)
}

var zoneActions = []Option{
	{"refresh", "Get the zone from its other server now"},
	{"renew-key", "Start with a new key for the records"},
	{"renew-main-key", "Start with a new main key, which the domain above has to know"},
	{"main-key-known", "Say that the domain above has the DS record of the new main key"},
}

func zoneArgs(c *CLI, ws []string) []Option {
	switch len(ws) {
	case 0:
		n := schema.Root.At("dnsFilter.hosted")
		filter, _ := c.tree()["dnsFilter"].(conf.Tree)
		return append(c.entryNames(n, filter), Option{"<zone>", "Such as example.com"})
	case 1:
		return zoneActions
	}
	return nil
}

func (c *CLI) dnsZone(ctx context.Context, ws []string) error {
	var known []string
	for _, a := range zoneActions {
		known = append(known, a.Word)
	}
	action, err := conf.Pick(arg(ws, 1), known)
	if err != nil || len(ws) != 2 {
		return errors.New("use: dns-zone <zone> " + strings.Join(known, "|"))
	}
	r, err := c.Client.RunDnsZoneAction(ctx, ws[0], api.RunDnsZoneActionParamsAction(action))
	if err := read(r, err, nil); err != nil {
		return err
	}
	fmt.Fprintln(c.Out, "Started. See the result with: show dns-zones")
	return nil
}

func (c *CLI) updateDnsList(ctx context.Context, name string) error {
	if name == "" {
		return errors.New("use: update dns-list <list>")
	}
	r, err := c.Client.RefreshDnsList(ctx, name)
	if err := read(r, err, nil); err != nil {
		return err
	}
	fmt.Fprintln(c.Out, "Downloaded. See it with: show dns-lists")
	return nil
}

func (c *CLI) updateAppCatalog(ctx context.Context) error {
	var s api.AppCatalogStatus
	r, err := c.Client.RefreshAppCatalog(ctx)
	if err := read(r, err, &s); err != nil {
		return err
	}
	if s.Error != nil {
		return errors.New(*s.Error)
	}
	fmt.Fprintf(c.Out, "The app catalogue is of %s\n", stamp(s.Built))
	if len(s.LeftOut) > 0 {
		fmt.Fprintf(c.Out, "These apps need a newer version of the firewall: %s\n", strings.Join(s.LeftOut, ", "))
	}
	return nil
}

// showRemoval says what a container or virtual machine takes along, before somebody deletes it.
func (c *CLI) showRemoval(ctx context.Context, name string) error {
	if name == "" {
		return errors.New("use: show removal <container, virtual machine or imported project>")
	}
	var x api.Removal
	// What is no container can be an imported project.
	if err := c.load(ctx); err != nil {
		return err
	}
	installed := !slices.ContainsFunc(model.Containers(c.draft.Config), func(x api.Container) bool { return x.Name == name }) &&
		!slices.ContainsFunc(model.Machines(c.draft.Config), func(x api.VirtualMachine) bool { return x.Name == name })
	r, err := c.Client.GetContainerRemoval(ctx, name, &api.GetContainerRemovalParams{Installed: &installed})
	if err := read(r, err, &x); err != nil {
		return err
	}
	c.compare(x.Changes)
	if len(x.Uses) > 0 {
		fmt.Fprintln(c.Out, "\nThese settings still name its address afterwards:")
		for _, u := range x.Uses {
			fmt.Fprintf(c.Out, "  %s\n", strings.Join(u.Path, " "))
		}
	}
	if len(x.Data) > 0 {
		fmt.Fprintln(c.Out, "\nIts data on this firewall, which can go too:")
		for _, d := range x.Data {
			fmt.Fprintf(c.Out, "  %s, %s, %s used\n", leftName(d), size(d.Bytes), size(d.UsedBytes))
		}
		fmt.Fprintf(c.Out, "Backups at a destination, which stay: %d\n", x.Backups)
	}
	return nil
}

var trafficSettings = []setting{
	{word: "from", help: "Zone where the traffic comes in", refs: "zones"},
	{word: "to", help: "Zone where it leaves", refs: "zones"},
	{word: "device", help: "Only this device, by its hardware address or IP address"},
	{word: "address", help: "Only this address on the other side"},
	{word: "app", help: "Only this app or category of apps"},
	{word: "site", help: "Only this website and everything below it, such as example.com"},
	{word: "port", help: "Only this protocol and port, in quotes, such as \"tcp 443\""},
	{word: "user", help: "Only devices of this user"},
	{word: "honeypot", help: "Instead of a device, everyone who connected to the honeypot lately", alone: true},
	{word: "incoming", help: "Others connect to the device. Otherwise the device connects to others", alone: true},
}

func (c *CLI) policyFromTraffic(ctx context.Context, ws []string) error {
	action, err := conf.Pick(arg(ws, 0), []string{"allow", "block"})
	if err != nil {
		return errors.New("use: policy-from-traffic allow|block from <zone> to <zone> [device|address|app|site|port|user <value>] [honeypot] [incoming]")
	}
	m, err := readSettings(ws[1:], trafficSettings)
	if err != nil {
		return err
	}
	if m["from"] == "" || m["to"] == "" {
		return errors.New("give the zones: from <zone> to <zone>")
	}
	q := api.TrafficRule{
		Action: api.TrafficRuleAction(action), From: m["from"], To: m["to"],
		Device: optional(m, "device"), Address: optional(m, "address"), App: optional(m, "app"),
		Site: optional(m, "site"), Port: optional(m, "port"), User: optional(m, "user"),
		Incoming: model.Ptr(m["incoming"] != ""), Honeypot: model.Ptr(m["honeypot"] != ""),
	}
	var x api.TrafficRuleResult
	r, err := c.Client.RuleFromTraffic(ctx, q)
	if err := read(r, err, &x); err != nil {
		return err
	}
	if x.Made {
		fmt.Fprintf(c.Out, "The draft has a new policy %s\n", x.Policy)
	} else {
		fmt.Fprintf(c.Out, "The policy %s in the draft has one more entry\n", x.Policy)
	}
	if x.Note != nil {
		fmt.Fprintln(c.Out, *x.Note)
	}
	return c.load(ctx)
}

func certificateImportArgs(c *CLI, ws []string) []Option {
	switch len(ws) {
	case 0:
		return []Option{{"<name>", "Name for the certificate"}}
	case 1:
		return []Option{{"<file>", "A .pfx or .p12 file, or one with PEM text"}}
	}
	return nil
}

// certificateImport puts a certificate and its key from a file in the draft.
func (c *CLI) certificateImport(ctx context.Context, ws []string) error {
	if len(ws) != 2 {
		return errors.New("use: certificate-import <name> <file>")
	}
	f, err := c.openFile(ws[1], os.O_RDONLY)
	if err != nil {
		return err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		return err
	}
	q := api.CertificateFile{File: b}
	if !bytes.Contains(b, []byte("-----BEGIN ")) {
		p, err := c.ReadPassword("Password of the file, if it has one: ")
		if err != nil {
			return err
		}
		q.Password = &p
	}
	var x api.CertificateParts
	r, err := c.Client.ReadCertificateFile(ctx, q)
	if err := read(r, err, &x); err != nil {
		return err
	}
	if err := c.edit(ctx, func(t conf.Tree) error {
		return conf.Set(t, []string{"certificate", ws[0], "challenge", "upload", "chain", x.Chain, "key", x.Key})
	}); err != nil {
		return err
	}
	fmt.Fprintf(c.Out, "%s, valid until %s. Type commit to use it\n", strings.Join(x.Names, ", "), stamp(x.Expires))
	return nil
}

func (c *CLI) testReport(ctx context.Context) error {
	r, err := c.Client.SendReport(ctx)
	if err := read(r, err, nil); err != nil {
		return err
	}
	fmt.Fprintln(c.Out, "Sent")
	return nil
}
