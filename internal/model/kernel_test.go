package model

import "testing"

func TestKernelDevice(t *testing.T) {
	for name, want := range map[string]bool{"gre0": true, "erspan0": true, "ip6tnl0": true, "gre1": false, "branch": false, "wan0": false, "enp3s0": false} {
		if got := KernelDevice(name); got != want {
			t.Errorf("KernelDevice(%q) = %v", name, got)
		}
	}
}
