package model

import (
	_ "embed"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/filetype"
)

//go:embed filetypes.txt
var fileTypeTable string

const maxFileTypes, maxExtensions = 500, 500

// KnownFileTypes lists the file types of filetypes.txt. Like the known address
// objects they are nowhere in the configuration, so a new version can correct them.
var KnownFileTypes = sync.OnceValue(func() []api.FileType {
	var out []api.FileType
	for line := range strings.Lines(fileTypeTable) {
		if line = strings.TrimSpace(line); line == "" || line[0] == '#' {
			continue
		}
		f := strings.Split(line, "|")
		title := strings.TrimSpace(f[1])
		t, words := api.FileType{Name: strings.TrimSpace(f[0]), Description: &title}, strings.Fields(f[2])
		if words[0] == "group" {
			t.Members = Ptr(words[1:])
		} else {
			t.Extensions = &words
		}
		out = append(out, t)
	}
	return out
})

// knownFileType tells whether every firewall has a file type with this name.
func knownFileType(name string) bool {
	return slices.ContainsFunc(KnownFileTypes(), func(t api.FileType) bool { return t.Name == name })
}

// fileTypesOf returns all file types by name. One of the configuration takes the
// place of a known one with the same name, also in groups.
func fileTypesOf(c Config) map[string]api.FileType {
	return byName(append(slices.Clone(KnownFileTypes()), List(c.FileTypes)...), func(t api.FileType) string { return t.Name })
}

// Extensions returns what the file types with these names stand for.
func Extensions(c Config, names []string) filetype.List {
	if len(names) == 0 {
		return nil
	}
	all, seen := fileTypesOf(c), map[string]bool{}
	var out filetype.List
	var add func(names []string)
	add = func(names []string) {
		for _, n := range names {
			if seen[n] {
				continue
			}
			seen[n] = true
			for _, e := range List(all[n].Extensions) {
				out = append(out, strings.ToLower(e))
			}
			add(List(all[n].Members))
		}
	}
	add(names)
	slices.Sort(out)
	return slices.Compact(out)
}

// PolicyFiles returns the extensions of files that p does not let through.
func PolicyFiles(c Config, p api.Policy) filetype.List {
	if Bool(p.Disabled) || p.Action != api.PolicyActionAllow || p.To == Firewall {
		return nil
	}
	return Extensions(c, List(p.BlockFileTypes))
}

// ReadsPlain reports whether a policy looks into web connections that are not
// encrypted.
func ReadsPlain(c Config) bool {
	return slices.ContainsFunc(c.Policies, func(p api.Policy) bool { return PolicyReads(c, p) })
}

// PolicyReads reports whether p looks at the files that connections bring.
func PolicyReads(c Config, p api.Policy) bool {
	return PolicyScan(c, p) != "" || len(PolicyFiles(c, p)) > 0
}

var extensionRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_+-]{0,19}(\.[a-z0-9][a-z0-9_+-]{0,19})?$`)

func (v *checker) fileTypes() {
	own := List(v.c.FileTypes)
	keys(v, "fileTypes", own, func(t api.FileType) string { return t.Name }, nameRE, nameRule)
	if len(own) > maxFileTypes {
		v.add(at("fileTypes"), "Use at most %d file types", maxFileTypes)
	}
	all := fileTypesOf(v.c)
	for _, t := range own {
		where := func(f string) []string { return at("fileTypes", t.Name, f) }
		if len(List(t.Extensions))+len(List(t.Members)) == 0 {
			v.add(where("extensions"), "Add at least one file extension, such as exe, or other file types")
		}
		if len(List(t.Extensions)) > maxExtensions {
			v.add(where("extensions"), "Use at most %d extensions", maxExtensions)
		}
		for i, e := range List(t.Extensions) {
			if !extensionRE.MatchString(e) {
				v.add(where("extensions"), "%q is not a file extension. Enter it in small letters and without the dot, such as exe", e)
			} else if slices.Contains(List(t.Extensions)[:i], e) {
				v.add(where("extensions"), "%q is listed twice", e)
			}
		}
		refs(v, all, "file type", List(t.Members), where("members"))
		if containsItself(all, t.Name) {
			v.add(where("members"), "%s cannot belong to itself", t.Name)
		}
	}
	inVrf := v.zonesInVrf()
	for _, p := range v.c.Policies {
		if len(List(p.BlockFileTypes)) == 0 {
			continue
		}
		where := at("policies", p.Name, "blockFileTypes")
		refs(v, all, "file type", List(p.BlockFileTypes), where)
		switch {
		case p.Action != api.PolicyActionAllow:
			v.add(where, "Only files in traffic that is allowed can be blocked")
		case p.To == Firewall:
			v.add(where, "Files to the firewall itself cannot be blocked")
		case inVrf[p.From] || inVrf[p.To]:
			v.add(where, "Files of zones with interfaces in a VRF cannot be blocked yet")
		case Tls(p) == api.PolicyTlsOwnServers:
			v.add(where, "For your own servers, use the limits of a reverse proxy")
		}
	}
	if a := v.c.Antivirus; a != nil {
		refs(v, all, "file type", List(a.ExceptFileTypes), at("antivirus", "exceptFileTypes"))
	}
}

// containsItself reports whether a group leads back to itself.
func containsItself(all map[string]api.FileType, name string) bool {
	seen := map[string]bool{}
	var in func(names []string) bool
	in = func(names []string) bool {
		for _, n := range names {
			if n == name {
				return true
			}
			if !seen[n] {
				seen[n] = true
				if in(List(all[n].Members)) {
					return true
				}
			}
		}
		return false
	}
	return in(List(all[name].Members))
}
