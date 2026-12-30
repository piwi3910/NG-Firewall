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

	"github.com/piwi3910/NG-Firewall/internal/apps"
)

func main() {
	log.SetFlags(0)
	if len(os.Args) != 3 {
		log.Fatal("use: generate <data directory of domain-list-community> <output>")
	}
	owner := map[string]string{} // domain to app
	var out strings.Builder
	out.WriteString("# Written by generate/main.go. Lists: https://github.com/v2fly/domain-list-community\n# Copyright (c) 2018-2019 V2Ray, MIT License, see LICENSE.domains\n")
	for _, a := range apps.Table() {
		domains := map[string]bool{}
		for _, l := range a.Lists {
			if err := read(os.Args[1], l, domains, map[string]bool{}); err != nil {
				log.Fatal(err)
			}
		}
		var own []string
		for d := range domains {
			// The more special app comes first and keeps the domain.
			if owner[d] == "" {
				owner[d] = a.Name
				own = append(own, d)
			}
		}
		if len(own) == 0 {
			continue
		}
		slices.Sort(own)
		fmt.Fprintf(&out, "%s %s\n", a.Name, strings.Join(own, " "))
	}
	if err := os.WriteFile(os.Args[2], []byte(out.String()), 0o644); err != nil {
		log.Fatal(err)
	}
}

// read adds the domains of a list. "=" in front marks one without subdomains.
func read(dir, name string, domains, seen map[string]bool) error {
	if seen[name] {
		return nil
	}
	seen[name] = true
	f, err := os.Open(filepath.Join(dir, name))
	if err != nil {
		return err
	}
	defer f.Close()
	for s := bufio.NewScanner(f); s.Scan(); {
		line, _, _ := strings.Cut(s.Text(), "#")
		words := strings.Fields(line)
		if len(words) == 0 {
			continue
		}
		kind, value, typed := strings.Cut(words[0], ":")
		if !typed {
			kind, value = "domain", words[0]
		}
		switch kind {
		case "include":
			if err := read(dir, value, domains, seen); err != nil {
				return err
			}
		case "domain":
			domains[strings.ToLower(value)] = true
		case "full":
			domains["="+strings.ToLower(value)] = true
		}
	}
	return nil
}
