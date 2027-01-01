package cli

import "testing"

func TestSearchText(t *testing.T) {
	str := func(p *string) string {
		if p == nil {
			return "none"
		}
		return *p
	}
	for _, c := range []struct {
		words        []string
		search, sort string
	}{
		{nil, "none", "none"},
		{[]string{"(device:my tablet", "or", "port:53,853)", "not", "link is down", "sort:-time"}, `(device:"my tablet" or port:53,853) not "link is down"`, "-time"},
		{[]string{"(port:53", "or", "device:my tablet)"}, `(port:53 or device:"my tablet")`, "none"},
	} {
		search, sort := searchText(c.words)
		if str(search) != c.search || str(sort) != c.sort {
			t.Errorf("%q: %s, %s", c.words, str(search), str(sort))
		}
	}
}
