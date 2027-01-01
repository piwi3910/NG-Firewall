package diag

import "testing"

func TestFlowOfTheProxy(t *testing.T) {
	const line = "ipv4     2 tcp      6 431999 ESTABLISHED src=192.168.1.10 dst=198.51.100.7 sport=40000 dport=80 zone-orig=3 src=198.51.100.7 dst=203.0.113.2 sport=80 dport=40000 [ASSURED] mark=77 use=1"
	if f, ok := parseFlow(line); !ok || f.zone != 3 || f.mark != 77 || f.rdst.String() != "203.0.113.2" {
		t.Errorf("got %+v, %v", f, ok)
	}
}
