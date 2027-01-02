package nic

import (
	"net"
	"os"
	"os/exec"
	"testing"
)

// The layout of the messages only shows with a real kernel.
func TestFeaturesOfARealPort(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root")
	}
	if out, err := exec.Command("ip", "link", "add", "nictest0", "type", "veth", "peer", "name", "nictest1").CombinedOutput(); err != nil {
		t.Skipf("cannot make a port: %s", out)
	}
	defer func() { _ = exec.Command("ip", "link", "del", "nictest0").Run() }()
	for _, on := range []bool{true, false} {
		if err := Set("nictest0", GroUDP, on); err != nil {
			t.Fatal(err)
		}
		f, err := Features("nictest0")
		if err != nil {
			t.Fatal(err)
		}
		if f[GroUDP].On != on || f[GroUDP].Fixed {
			t.Errorf("%s is %+v, wanted %v", GroUDP, f[GroUDP], on)
		}
		if !f[Tso].On {
			t.Errorf("another feature changed: %+v", f[Tso])
		}
	}
	if err := SetMTU("nictest0", 9000); err != nil {
		t.Error(err)
	}
	if i, err := net.InterfaceByName("nictest0"); err != nil || i.MTU != 9000 {
		t.Errorf("got %+v, %v", i, err)
	}
	if _, err := Flow("nictest0"); err == nil {
		t.Error("a virtual cable has no flow control")
	}
}
