// Command generate writes domains.txt from apps.txt and the lists of
// https://github.com/v2fly/domain-list-community. Its argument is the data
// directory of a copy of those lists.
package main

import (
	"bufio"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/apps"
)

func main() {
	log.SetFlags(0)
	if len(os.Args) != 3 {
		log.Fatal("use: generate <data directory of domain-list-community> <output>")
	}
	type claim struct {
		app   string
		depth int
	}
	owner := map[string]claim{} // by domain
	table := apps.Table()
	for _, a := range table {
		domains := map[string]int{}
		for _, l := range a.Lists {
			if err := read(os.Args[1], l, "", 0, domains); err != nil {
				log.Fatal(err)
			}
		}
		for d, depth := range domains {
			// The app whose own list has the domain keeps it, not one whose
			// list includes that list. Then the first one.
			if o, taken := owner[d]; !taken || depth < o.depth {
				owner[d] = claim{a.Name, depth}
			}
		}
	}
	own := map[string][]string{}
	for d, o := range owner {
		own[o.app] = append(own[o.app], d)
	}
	var out strings.Builder
	out.WriteString("# Written by generate/main.go. Lists: https://github.com/v2fly/domain-list-community\n# Copyright (c) 2018-2019 V2Ray, MIT License, see LICENSE.domains\n")
	for _, a := range table {
		if d := own[a.Name]; len(d) > 0 {
			slices.Sort(d)
			fmt.Fprintf(&out, "%s %s\n", a.Name, strings.Join(d, " "))
		} else if len(a.Lists) > 0 && len(a.Domains) == 0 {
			log.Fatalf("%s has no domains left", a.Name)
		}
	}
	if err := os.WriteFile(os.Args[2], []byte(out.String()), 0o644); err != nil {
		log.Fatal(err)
	}
}

// adsOnly is before the depth of any list, so that what a list marks as ads
// belongs to the ads and not to the company that shows them.
const adsOnly = -1

// read adds the domains of a list, with how many lists are around it. "=" in
// front marks a domain without subdomains. With a filter, such as "@ads" or
// "@-!cn", only lines with that attribute count, or without it after a minus.
func read(dir, name, filter string, depth int, domains map[string]int) error {
	f, err := os.Open(filepath.Join(dir, name))
	if err != nil {
		return err
	}
	defer f.Close()
	at := depth
	if filter == "@ads" {
		at = adsOnly
	}
	add := func(d string) {
		if old, ok := domains[d]; !ok || at < old {
			domains[d] = at
		}
	}
	s := bufio.NewScanner(f)
	for s.Scan() {
		line, _, _ := strings.Cut(s.Text(), "#")
		words := strings.Fields(line)
		if len(words) == 0 {
			continue
		}
		kind, value, typed := strings.Cut(words[0], ":")
		if !typed {
			kind, value = "domain", words[0]
		}
		if kind == "include" {
			inner := filter
			for _, w := range words[1:] {
				if w[0] == '@' {
					inner = w
				}
			}
			if depth > 9 {
				return fmt.Errorf("%s includes itself", name)
			}
			if err := read(dir, value, inner, depth+1, domains); err != nil {
				return err
			}
			continue
		}
		if without, ok := strings.CutPrefix(filter, "@-"); ok && slices.Contains(words[1:], "@"+without) || !ok && filter != "" && !slices.Contains(words[1:], filter) {
			continue
		}
		switch kind {
		case "domain":
			add(strings.ToLower(value))
		case "full":
			add("=" + strings.ToLower(value))
		}
	}
	return s.Err()
}
