package model

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/schema"
)

// Every entry of a list has a uuid that stays the same while its name changes.
// Settings show the names of what they refer to, so that the file, the command
// line and the API are easy to read. What they refer to follows the uuid: as
// soon as an entry comes back with another name, everything that named it does too.

var entryIDRE = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

func formatUUID(b []byte, version byte) string {
	b[6], b[8] = b[6]&0x0f|version<<4, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// newUUID returns one that nothing had before.
func newUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b) // it never fails
	return formatUUID(b, 4)
}

// uuidFor always returns the same one for the same place. Configurations from
// before entries had one get it from here, so that all copies of them agree.
func uuidFor(place string) string {
	h := sha256.Sum256([]byte("ngfw entry\n" + place))
	return formatUUID(h[:16], 8)
}

func objectsIn(v any) []map[string]any {
	l, _ := v.([]any)
	out := make([]map[string]any, 0, len(l))
	for _, e := range l {
		if m, ok := e.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

func text(m map[string]any, key string) string {
	s, _ := m[key].(string)
	return s
}

// partner finds the entry of old that e came from: the one with its uuid, or
// with its name if the uuid is not known there.
func partner(n *schema.Node, e map[string]any, old []map[string]any) map[string]any {
	id, key := text(e, schema.ID), text(e, n.Key)
	var named map[string]any
	for _, o := range old {
		if id != "" && text(o, schema.ID) == id {
			return o
		}
		if text(o, n.Key) == key && key != "" {
			named = o
		}
	}
	return named
}

// identify gives the entries in t a uuid where they have none of their own. With
// old, an entry without one is the one that had its name there.
func identify(n *schema.Node, t, old map[string]any, place string, fresh func(place string) string) bool {
	changed := false
	for _, c := range n.Children {
		here := place + "\x00" + c.JSON
		switch c.Kind {
		case schema.Object:
			if m, ok := t[c.JSON].(map[string]any); ok {
				o, _ := old[c.JSON].(map[string]any)
				changed = identify(c, m, o, here, fresh) || changed
			}
		case schema.Collection:
			es, before := objectsIn(t[c.JSON]), objectsIn(old[c.JSON])
			used := map[string]bool{}
			var without []map[string]any
			keep := func(e map[string]any) bool {
				id := text(e, schema.ID)
				if !entryIDRE.MatchString(id) || used[id] {
					return false
				}
				used[id] = true
				return true
			}
			// Of an entry and its copy, the one that kept the name is the entry.
			for _, same := range []bool{true, false} {
				for _, e := range es {
					o := partner(c, e, before)
					if (o != nil && text(o, c.Key) == text(e, c.Key)) == same && !keep(e) {
						without = append(without, e)
					}
				}
			}
			for _, e := range without {
				changed = true
				if o := partner(c, map[string]any{c.Key: e[c.Key]}, before); o != nil && entryIDRE.MatchString(text(o, schema.ID)) && !used[text(o, schema.ID)] {
					e[schema.ID] = o[schema.ID]
				} else {
					at := here + "\x00" + text(e, c.Key)
					for e[schema.ID] = fresh(at); used[text(e, schema.ID)]; e[schema.ID] = fresh(at) {
						at += "+"
					}
				}
				used[text(e, schema.ID)] = true
			}
			for _, e := range es {
				if x, _ := e["config"].(map[string]any); x != nil && c == schema.Root.At(sharedList) {
					// The firewalls have these entries among their own, without the name of the
					// shared configuration, and have to come to the same uuids.
					o, _ := partner(c, e, before)["config"].(map[string]any)
					changed = identify(c.ByJSON("config"), x, o, "", fresh) || changed
					continue
				}
				changed = identify(c, e, partner(c, e, before), here+"\x00"+text(e, c.Key), fresh) || changed
			}
		}
	}
	return changed
}

func fromMap(t map[string]any) Config {
	b, err := json.Marshal(t)
	if err != nil {
		panic(err)
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		panic(err)
	}
	Normalize(&c)
	return c
}

// Identify gives entries without a uuid one that depends only on their place and
// name. It is for what earlier software wrote.
func Identify(c *Config) {
	t := toMap(*c)
	if identify(schema.Root, t, nil, "", uuidFor) {
		*c = fromMap(t)
	}
}

// IdentifyTree is Identify for a part of a configuration, described by n.
func IdentifyTree(n *schema.Node, t map[string]any) { identify(n, t, nil, "", uuidFor) }

// Adopt gives the entries of c that old does not have the uuid of those with the same
// name in from, where the same entries were made.
func Adopt(c *Config, old, from Config) {
	t := toMap(*c)
	if adopt(schema.Root, t, toMap(old), toMap(from)) {
		*c = fromMap(t)
	}
}

func adopt(n *schema.Node, t, old, from map[string]any) bool {
	changed := false
	for _, c := range n.Children {
		switch c.Kind {
		case schema.Object:
			x, _ := t[c.JSON].(map[string]any)
			y, _ := old[c.JSON].(map[string]any)
			z, _ := from[c.JSON].(map[string]any)
			if x != nil && z != nil {
				changed = adopt(c, x, y, z) || changed
			}
		case schema.Collection:
			was, l := objectsIn(old[c.JSON]), objectsIn(from[c.JSON])
			for _, e := range objectsIn(t[c.JSON]) {
				name := map[string]any{c.Key: e[c.Key]}
				before, made := partner(c, name, was), partner(c, name, l)
				if made == nil {
					continue
				}
				if before == nil && made[schema.ID] != nil {
					e[schema.ID], changed = made[schema.ID], true
				}
				changed = adopt(c, e, before, made) || changed
			}
		}
	}
	return changed
}

// Link makes next what follows old: new entries get a uuid, and what names an
// entry that has another name now gets that name. It returns old as it would be
// with the new names, to compare with or to take secrets from.
func Link(old Config, next *Config) Config {
	a, b := toMap(old), toMap(*next)
	identify(schema.Root, a, nil, "", uuidFor)
	identify(schema.Root, b, a, "", func(string) string { return newUUID() })
	rs := renames(a, b)
	rs.follow(a, b, false)
	rs.follow(a, a, true)
	rs.name()
	replaced(schema.Root, a, b)
	*next = fromMap(b)
	return fromMap(a)
}

// replaced takes the entries out of a that b does not have any more and whose name
// another entry got, so that each name stands for one entry.
func replaced(n *schema.Node, a, b map[string]any) {
	for _, c := range n.Children {
		switch c.Kind {
		case schema.Object:
			x, _ := a[c.JSON].(map[string]any)
			y, _ := b[c.JSON].(map[string]any)
			if x != nil && y != nil {
				replaced(c, x, y)
			}
		case schema.Collection:
			was, is := objectsIn(a[c.JSON]), objectsIn(b[c.JSON])
			var keep []any
			for _, e := range was {
				if !slices.ContainsFunc(was, func(o map[string]any) bool {
					return text(o, c.Key) == text(e, c.Key) && text(o, schema.ID) != text(e, schema.ID) && has(is, o) && !has(is, e)
				}) {
					keep = append(keep, e)
				}
			}
			if len(keep) < len(was) {
				a[c.JSON] = keep
			}
			for _, e := range objectsIn(a[c.JSON]) {
				if o := partner(c, e, is); o != nil {
					replaced(c, e, o)
				}
			}
		}
	}
}

// has reports whether the entry e is in l, whatever its name there.
func has(l []map[string]any, e map[string]any) bool {
	return slices.ContainsFunc(l, func(x map[string]any) bool { return text(x, schema.ID) == text(e, schema.ID) })
}

// Renamed is an entry with another name than before.
type Renamed struct {
	// Collection is such as zones or sdwan.sites. Lists in entries of others
	// are not in there, except those of shared configurations, and
	// CompanionList with names such as unifi/db.
	Collection string
	// Shared is the name of the shared configuration it is in, or nothing.
	Shared   string
	From, To string
	// Undo is set in what Back returns. Then CompanionList goes by the names that
	// containers have before the entries, and not after them.
	Undo bool

	before string // the earlier name of the shared configuration
	path   []string
	entry  map[string]any // in the earlier configuration
	key    string
}

type renaming []Renamed

// CompanionList is the Collection of companions, which have data under their
// name. From and To start with the new name of the container.
const CompanionList = "containers.companions"

// Renames lists the entries of old that have another name in next. That of a
// container comes before those of its companions.
func Renames(old, next Config) []Renamed {
	a, b := toMap(old), toMap(next)
	identify(schema.Root, a, nil, "", uuidFor)
	identify(schema.Root, b, a, "", uuidFor)
	rs := renames(a, b)
	for i, r := range rs {
		if r.Collection == "" && r.Shared == "" && len(r.path) == 4 && r.path[0] == "containers" && r.path[2] == "companions" {
			rs[i].Collection, rs[i].From, rs[i].To = CompanionList, r.path[1]+"/"+r.From, r.path[1]+"/"+r.To
		}
	}
	return slices.DeleteFunc(rs, func(r Renamed) bool { return r.Collection == "" })
}

// Back returns what undoes entries, in the order to do it.
func Back(entries []Renamed) []Renamed {
	out := slices.Clone(entries)
	slices.Reverse(out)
	for i, r := range out {
		out[i].From, out[i].To, out[i].Undo = r.To, r.From, !r.Undo
		out[i].Shared, out[i].before = r.before, r.Shared
	}
	return out
}

// Meanwhile returns what gives the entries of d the names they had before entries, for
// a while, and what undoes that. Others that have those names now get another one.
func Meanwhile(d Config, entries []Renamed) (to, back []Renamed) {
	to = Back(entries)
	t := toMap(d)
	for _, r := range entries {
		root, at, err := scope(t, r.Shared)
		if err != nil {
			continue
		}
		n, l := listOf(root, at, r.Collection)
		if n == nil || entryOf(n, l, r.From) == nil || slices.ContainsFunc(entries, func(o Renamed) bool {
			return o.Collection == r.Collection && o.Shared == r.Shared && o.To == r.From
		}) {
			continue
		}
		to = append(to, Renamed{Collection: r.Collection, From: r.From, To: "~" + r.From, Shared: r.before, before: r.Shared})
	}
	return to, Back(to)
}

// SameIDs reports whether the entries of a and b, which are the same otherwise, also
// have the same uuids.
func SameIDs(a, b Config) bool {
	return maps.Equal(schema.TakeIDs(schema.Root, toMap(a)), schema.TakeIDs(schema.Root, toMap(b)))
}

// Rename returns c with new names for entries, also in all settings that name them.
// It reports false, and leaves c as it is, if two entries would have the same name.
func Rename(c Config, entries []Renamed) (Config, bool) {
	if len(entries) == 0 {
		return Clone(c), true
	}
	t := toMap(c)
	var rs renaming
	for _, r := range entries {
		root, at := schema.Root, t
		if r.before != "" {
			s := entryOf(schema.Root.At(sharedList), anys(partOf(t, "central", "shared")), r.before)
			at, _ = s["config"].(map[string]any)
			root = schema.Root.At(sharedList + ".config")
		}
		n, l := listOf(root, at, r.Collection)
		if n == nil || n.Key != "name" {
			continue // it is called after another entry
		}
		if r.entry = entryOf(n, l, r.From); r.entry == nil {
			continue
		}
		r.key = n.Key
		rs = append(rs, r)
	}
	rs.follow(t, t, true)
	rs.name()
	for _, r := range rs {
		root, at := schema.Root, t
		if r.before != "" {
			now := r.Shared
			s := entryOf(schema.Root.At(sharedList), anys(partOf(t, "central", "shared")), now)
			if s == nil {
				s = entryOf(schema.Root.At(sharedList), anys(partOf(t, "central", "shared")), r.before)
			}
			at, _ = s["config"].(map[string]any)
			root = schema.Root.At(sharedList + ".config")
		}
		n, l := listOf(root, at, r.Collection)
		same := 0
		for _, e := range objectsIn(l) {
			if text(e, n.Key) == r.To {
				same++
			}
		}
		if same != 1 {
			return c, false
		}
	}
	return fromMap(t), true
}

func anys(v any) []any { l, _ := v.([]any); return l }

const sharedList = "central.shared"

func renames(a, b map[string]any) renaming {
	var out renaming
	// collection is empty in entries, whose lists nothing refers to.
	var walk func(n *schema.Node, a, b map[string]any, collection string, named bool, shared, before string, path []string)
	walk = func(n *schema.Node, a, b map[string]any, collection string, named bool, shared, before string, path []string) {
		for _, c := range n.Children {
			coll := c.JSON
			if collection != "" {
				coll = collection + "." + c.JSON
			}
			switch c.Kind {
			case schema.Object:
				x, _ := a[c.JSON].(map[string]any)
				y, _ := b[c.JSON].(map[string]any)
				if x != nil && y != nil {
					walk(c, x, y, coll, named, shared, before, join(path, c.JSON))
				}
			case schema.Collection:
				was := objectsIn(a[c.JSON])
				for _, e := range objectsIn(b[c.JSON]) {
					o := partner(c, e, was)
					if o == nil {
						continue
					}
					from, to := text(o, c.Key), text(e, c.Key)
					if from != to {
						r := Renamed{Collection: coll, Shared: shared, From: from, To: to, before: before, path: join(path, c.JSON, to), entry: o, key: c.Key}
						if !named {
							r.Collection = ""
						}
						out = append(out, r)
					}
					below := join(path, c.JSON, to)
					if coll == sharedList && named && shared == "" {
						x, _ := o["config"].(map[string]any)
						y, _ := e["config"].(map[string]any)
						if x != nil && y != nil {
							walk(c.ByJSON("config"), x, y, "", true, to, from, join(below, "config"))
						}
						continue
					}
					walk(c, o, e, coll, false, shared, before, below)
				}
			}
		}
	}
	walk(schema.Root, a, b, "", true, "", "", nil)
	return out
}

// name gives the entries of the earlier configuration their new names.
func (rs renaming) name() {
	for _, r := range rs {
		r.entry[r.key] = r.To
	}
}

// follow puts the new names in the settings of t that name an entry. old is the
// configuration before. Without all, only names that t itself has nothing for
// are changed, because t can have them on purpose.
func (rs renaming) follow(old, t map[string]any, all bool) {
	if !slices.ContainsFunc(rs, func(r Renamed) bool { return r.Collection != "" }) {
		return
	}
	scopes := map[string]map[string]any{}
	for _, s := range objectsIn(partOf(t, "central", "shared")) {
		scopes[text(s, "name")], _ = s["config"].(map[string]any)
	}
	one := func(before, now string, was, is map[string]any, root *schema.Node) {
		if was == nil || is == nil {
			return
		}
		objects := objectsOf(configOf(was))
		eachReference(root, is, func(_ []string, n *schema.Node, v string) string {
			to, found := "", 0
			for _, coll := range n.Refs {
				// Shared configurations use the address plan of the server.
				plan := before != "" && (coll == "subnets" || coll == "allocations")
				x, l := listOf(root, was, coll)
				if plan {
					x, l = listOf(schema.Root, old, coll)
				}
				if x == nil {
					continue
				}
				v := called(n, x, l, v)
				if entryOf(x, l, v) == nil {
					continue
				}
				found++
				for _, r := range rs {
					if r.Collection == coll && r.From == v && (r.before == before || plan && r.Shared == "") {
						to = r.To
					}
				}
			}
			// With two entries of that name it can mean the other.
			if to == "" || found != 1 {
				return v
			}
			if n.Object == "host" {
				if _, err := stands(objects, n, v); err != nil {
					return v
				}
			}
			if !all && slices.ContainsFunc(n.Refs, func(coll string) bool {
				x, l := listOf(root, is, coll)
				return x != nil && entryOf(x, l, v) != nil
			}) {
				return v
			}
			return to
		})
	}
	one("", "", old, t, schema.Root)
	for _, s := range objectsIn(partOf(old, "central", "shared")) {
		before := text(s, "name")
		now := before
		for _, r := range rs {
			if !all && r.Collection == sharedList && r.From == before {
				now = r.To
			}
		}
		was, _ := s["config"].(map[string]any)
		one(before, now, was, scopes[now], schema.Root.At("central.shared.config"))
	}
}

// Follow puts the new names of entries in all settings of t that name them. It is for
// a part of old that nobody changed, so its names mean what they meant there.
func Follow(old Config, t map[string]any, entries []Renamed) {
	renaming(entries).follow(toMap(old), t, true)
}

// configOf is t as a configuration, or as much of it as can be read.
func configOf(t map[string]any) Config {
	var c Config
	if b, err := json.Marshal(t); err == nil {
		_ = json.Unmarshal(b, &c)
	}
	return c
}

func partOf(t map[string]any, words ...string) any {
	var v any = t
	for _, w := range words {
		m, _ := v.(map[string]any)
		v = m[w]
	}
	return v
}

// logWords are the words of a search in the log that take the name of an entry.
var logWords = map[string]*schema.Node{}

func init() {
	for word, list := range map[string]string{
		"policy": "policies", "from": "zones", "to": "zones", "in": "interfaces", "out": "interfaces", "interface": "interfaces",
		"user": "users", "device": "devices", "app": "apps", "list": "addresses", "webfilter": "webFilters", "site": "sdwan.sites",
	} {
		logWords[word] = &schema.Node{Name: logWord, Refs: []string{list}}
	}
}

// logWord is the name of their nodes. A search takes capital and small letters as the same.
const logWord = "word of a search"

// logWordRE finds the words of a search as internal/traffic does: at spaces outside
// of quotation marks.
var logWordRE = regexp.MustCompile(`(?:[^ "]|"[^"]*"?)+`)

// searchWord lets f change the name of an entry in a word of a search.
func searchWord(s string, f func(n *schema.Node, name string) string) string {
	field, name, ok := strings.Cut(strings.ReplaceAll(s, `"`, ""), ":")
	n := logWords[strings.ToLower(strings.TrimPrefix(field, "-"))]
	if !ok || n == nil || strings.HasSuffix(name, "*") {
		return s // with a star it is the beginning of several names
	}
	to := f(n, name)
	if to == name {
		return s
	}
	if strings.ContainsAny(s, `"`) || strings.Contains(to, " ") {
		to = `"` + to + `"`
	}
	return field + ":" + to
}

// called returns the name of the entry that v names where n is.
func called(n, list *schema.Node, l []any, v string) string {
	if n.Name == logWord && entryOf(list, l, v) == nil {
		for _, e := range objectsIn(l) {
			if name := text(e, list.Key); strings.EqualFold(name, v) {
				return name
			}
		}
	}
	return v
}

// findings is the node of settings that name what a finding of the security check is about.
var findings = &schema.Node{Name: "finding"}

// aboutPolicies are the checks whose findings end with the name of a policy.
var aboutPolicies = []string{
	"open-to-internet", "dangerous-port", "plain-website", "unencrypted", "no-limits-inside", "incoming-not-inspected",
	"never-reached", "repeated", "empty-object", "unused", "wide", "joinable", "turned-off",
}

// findingOf lets f change the name of an entry in the name of a finding, such as
// unused/old-camera or service-from-internet/dns-outside. Others name no entry, or
// something else, such as a list.
func findingOf(v string, f func(n *schema.Node, name string) string) string {
	check, of, ok := strings.Cut(v, "/")
	if !ok {
		return v
	}
	about := func(collection, name string) string {
		findings := *findings
		findings.Refs = []string{collection}
		return f(&findings, name)
	}
	switch {
	case slices.Contains(aboutPolicies, check):
		if to := about("policies", of); to != of {
			return check + "/" + to
		}
		// A policy of a rule set is called after the one that applies the set.
		if head, rest, ok := strings.Cut(of, "."); ok {
			return check + "/" + about("policies", head) + "." + rest
		}
	case check == "management-from-internet":
		return check + "/" + about("zones", of)
	case check == "service-from-internet":
		if service, zone, ok := strings.Cut(of, "-"); ok {
			return check + "/" + service + "-" + about("zones", zone)
		}
	case check == "weak-encryption":
		// The setting, such as backups.type, and then the entry.
		for _, r := range append([]WeakRule{{Setting: "certificates.chain"}}, WeakRules...) {
			if name, ok := strings.CutPrefix(of, r.Setting+"."); ok {
				return check + "/" + r.Setting + "." + about(listIn(r.Setting), name)
			}
		}
	case check == "open-sign-in":
		return check + "/" + about("signIn.providers", of)
	}
	return v
}

// listIn is the list that the setting is in, such as signIn.providers for signIn.providers.type.
func listIn(setting string) string {
	words, n := strings.Split(setting, "."), schema.Root
	for i, w := range words {
		if n = n.ByJSON(w); n == nil || n.Kind == schema.Collection {
			return strings.Join(words[:i+1], ".")
		}
	}
	return setting
}

var providers = &schema.Node{Refs: []string{"aiGateway.providers"}}

// eachReference calls f for every name of an entry in the settings of t, which
// root describes, and puts there what f returns. n says what it can name. Shared
// configurations in t have names of their own and are left out.
func eachReference(root *schema.Node, t map[string]any, f func(path []string, n *schema.Node, v string) string) {
	value := func(x *schema.Node, here []string, v string) string {
		switch {
		case here[0] == "actions" && x.JSON == "item":
			return v // names an entry of one of its lists, see walk
		case len(x.Refs) > 0:
			return f(here, x, v)
		case here[0] == "aiGateway" && x.JSON == "targets":
			// A target starts with the name of its provider.
			if p, model, ok := AiTarget(v); ok {
				return f(here, providers, p) + "/" + model
			}
		case here[0] == "notificationRules" && x.JSON == "log":
			return logWordRE.ReplaceAllStringFunc(v, func(s string) string {
				return searchWord(s, func(n *schema.Node, name string) string { return f(here, n, name) })
			})
		case here[0] == "securityCheck" && x.JSON == "finding":
			return findingOf(v, func(n *schema.Node, name string) string { return f(here, n, name) })
		}
		return v
	}
	var walk func(n *schema.Node, at map[string]any, path []string)
	walk = func(n *schema.Node, at map[string]any, path []string) {
		for _, x := range n.Children {
			here := join(path, x.JSON)
			if kind, _ := at["kind"].(string); path != nil && path[0] == "actions" && x.JSON == "item" && SwitchList(kind) != "" {
				if v, ok := at[x.JSON].(string); ok {
					one := *x
					one.Refs = []string{SwitchList(kind)}
					at[x.JSON] = f(here, &one, v)
				}
				continue
			}
			switch v := at[x.JSON].(type) {
			case string:
				at[x.JSON] = value(x, here, v)
			case map[string]any:
				walk(x, v, here)
			case []any:
				changed := false
				for i, e := range v {
					switch e := e.(type) {
					case string:
						v[i] = value(x, here, e)
						changed = changed || v[i] != e
					case map[string]any:
						entry := join(here, text(e, x.Key))
						if n == schema.Root.At("central") && x.JSON == "shared" {
							for _, c := range x.Children {
								l, _ := e[c.JSON].([]any)
								changed := false
								for i := range l {
									if s, ok := l[i].(string); ok {
										l[i] = value(c, join(entry, c.JSON), s)
										changed = changed || l[i] != s
									}
								}
								if changed {
									e[c.JSON] = once(l)
								}
							}
							continue
						}
						walk(x, e, entry)
					}
				}
				if changed {
					at[x.JSON] = once(v)
				}
			}
		}
	}
	walk(root, t, nil)
}

// once leaves out words that are empty or there already, as after an entry was replaced
// with another one of the same list.
func once(l []any) []any {
	var out []any
	for _, x := range l {
		if x != "" && !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	return out
}

// Freed returns the name that gets free when entries of collection get new names and
// one of them takes the name to. It is for what an entry that is gone left there, and
// with Back it returns to where it was. It says false if that entry is renamed too.
func Freed(collection string, entries []Renamed, to string) (string, bool) {
	from := map[string]string{}
	moves := false
	for _, r := range entries {
		if r.Collection == collection && r.Shared == "" {
			from[r.To] = r.From
			moves = moves || r.From == to
		}
	}
	if _, ok := from[to]; !ok || moves {
		return "", false
	}
	for range from {
		if x, ok := from[to]; ok {
			to = x
		}
	}
	return to, true
}

// Move gives what m has for entries of a collection to their new names. The maps
// can lack some of them. What an entry that is gone left under such a name gets the
// name that is free now. It reports whether anything moved.
func Move[T any](m map[string]T, collection string, entries []Renamed) bool {
	moved := map[string]T{}
	for _, r := range entries {
		if r.Collection != collection || r.Shared != "" {
			continue
		}
		if x, ok := m[r.From]; ok {
			moved[r.To] = x
		}
		if free, ok := Freed(collection, entries, r.To); ok {
			if x, ok := m[r.To]; ok {
				moved[free] = x
			}
		}
	}
	if len(moved) == 0 {
		return false
	}
	for _, r := range entries {
		if r.Collection == collection && r.Shared == "" {
			delete(m, r.From)
			delete(m, r.To)
		}
	}
	for name, x := range moved {
		m[name] = x
	}
	return true
}
