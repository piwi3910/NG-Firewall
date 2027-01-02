package feeds

import "testing"

func TestDetect(t *testing.T) {
	for name, x := range map[string]struct {
		text string
		want int
	}{
		"lines":       {"# list\n192.0.2.1\n198.51.100.0/24 ; text\n", 2},
		"table":       {"\"first_seen\",\"ip\",\"port\"\n\"2027-01-01\",\"192.0.2.1\",\"443\"\n\"2027-01-01\",\"192.0.2.9\",\"80\"\n", 2},
		"JSON":        {`{"data":[{"ip":"192.0.2.1","port":443},{"ip":"2001:db8::1"}],"name":"list"}`, 2},
		"STIX":        {`{"objects":[{"pattern":"[ipv4-addr:value = '192.0.2.1' OR ipv4-addr:value = '192.0.2.8']"}]}`, 2},
		"page":        {"<html><body>Sign in, please</body></html>\n", 0},
		"names":       {"evil.example\nbad.example\n", 0},
		"no address":  {`{"error":"no such list"}`, 0},
		"whole world": {"0.0.0.0/0\n", 0},
	} {
		rs, err := detect([]byte(x.text))
		if len(rs) != x.want || (err == nil) != (x.want > 0) {
			t.Errorf("%s: %v %v", name, rs, err)
		}
	}
}
