package cli

import (
	"regexp"
	"strconv"
	"strings"
)

// Options of every search, for the help.
var searchOptions = []Option{
	{"<text>", "Only what has this in it, or in one field, such as source:192.168.1.0/24 or port:53,853"},
	{"and|or|not", "Between and before these, with ( ) around what belongs together"},
	{"sort:<field>", "Sort by a field. With a - before the field, the largest or last is first"},
}

var fieldWord = regexp.MustCompile(`^([-(]*[a-z-]+:)(.*? .*?)(\)*)$`)

// searchText puts words that were typed together to a search again, and takes
// out what it is sorted by. The command line took away the quotes.
func searchText(ws []string) (search, sort *string) {
	var out []string
	for _, w := range ws {
		if s, ok := strings.CutPrefix(w, "sort:"); ok {
			sort = &s
			continue
		}
		if m := fieldWord.FindStringSubmatch(w); m != nil {
			w = m[1] + strconv.Quote(m[2]) + m[3]
		} else if strings.Contains(w, " ") {
			w = strconv.Quote(w)
		}
		out = append(out, w)
	}
	if len(out) > 0 {
		s := strings.Join(out, " ")
		search = &s
	}
	return search, sort
}
