package system

import (
	"os"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// With a real systemd-networkd, started by test/watchdog/interface.sh.
func TestRestartInterfaceLive(t *testing.T) {
	n := os.Getenv("KVGUARD_RESTART_INTERFACE")
	if n == "" {
		t.Skip("runs in test/watchdog/interface.sh")
	}
	s := System{Services: true}
	if err := s.RestartInterface(t.Context(), api.Interface{Name: n, Type: api.InterfaceTypeEthernet}, nil); err != nil {
		t.Fatal(err)
	}
}
