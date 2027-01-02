package feeds

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
)

// detect reads the list of somebody else, in the form it turns out to have: one
// entry in each line, a table with the addresses in any column, or JSON.
func detect(b []byte) ([]ipset.Range, error) {
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	if t := bytes.TrimSpace(b); len(t) > 0 && (t[0] == '{' || t[0] == '[') && json.Valid(t) {
		return fromJSON(t)
	}
	rs, err := read(bytes.NewReader(b), firstWord)
	if err == nil {
		return rs, nil
	}
	if column, ok := addressColumn(b); ok {
		return read(bytes.NewReader(b), func(line string) (ipset.Range, bool, error) {
			c := columnsOf(line)
			if column >= len(c) {
				return ipset.Range{}, false, nil
			}
			r, err := ipset.Parse(c[column])
			return r, err == nil, nil // a heading, or a name in between
		})
	}
	return nil, err
}

func columnsOf(line string) []string {
	if strings.HasPrefix(strings.TrimSpace(line), "#") {
		return nil
	}
	c := strings.FieldsFunc(line, func(r rune) bool { return r == ',' || r == ';' || r == '\t' || r == '|' })
	for i := range c {
		c[i] = strings.Trim(c[i], " \"'\r")
	}
	return c
}

// addressColumn finds the column that has an address in most lines.
func addressColumn(b []byte) (int, bool) {
	lines, count := 0, map[int]int{}
	for line := range strings.Lines(string(b[:min(len(b), 1<<20)])) {
		c := columnsOf(strings.TrimRight(line, "\n"))
		if len(c) < 2 {
			continue
		}
		lines++
		for i, v := range c[:min(len(c), 50)] {
			if _, err := ipset.Parse(v); err == nil {
				count[i]++
			}
		}
	}
	best := -1
	for i, n := range count {
		if best < 0 || n > count[best] || n == count[best] && i < best {
			best = i
		}
	}
	return best, best >= 0 && count[best]*2 > lines
}

// fromJSON takes each text that is an address, and those in STIX patterns.
func fromJSON(b []byte) ([]ipset.Range, error) {
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	var e entries
	var walk func(v any) error
	walk = func(v any) error {
		switch v := v.(type) {
		case string:
			l := []string{v}
			if strings.Contains(v, "-addr:value") {
				l = nil
				if !stixMore.MatchString(v) {
					for _, m := range stixAddress.FindAllStringSubmatch(v, -1) {
						l = append(l, m[1])
					}
				}
			}
			for _, x := range l {
				if _, err := ipset.Parse(x); err != nil {
					continue
				}
				if err := e.add(x); err != nil {
					return err
				}
			}
		case []any:
			for _, x := range v {
				if err := walk(x); err != nil {
					return err
				}
			}
		case map[string]any:
			for _, x := range v {
				if err := walk(x); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := walk(v); err != nil {
		return nil, fmt.Errorf("the download cannot be used: %w", err)
	}
	if len(e.list) == 0 {
		return nil, errors.New("the download has no addresses")
	}
	return e.done()
}
