package cli

import (
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// What the setting is called on the command line must lead to the same rule.
func TestWeakSettingsOnTheCommandLine(t *testing.T) {
	x := tree(t)
	do(t, x, "set backup nas type ftp server nas.example.com username firewall", "set telemetry log-server siem host logs.example.com protocol udp", "set backup safe type sftp server nas.example.com")
	var got []string
	for _, w := range model.WeakIn(x) {
		got = append(got, w.ID())
	}
	if s := strings.Join(got, " "); s != "telemetry.logServers.protocol.siem backups.type.nas" {
		t.Error(s)
	}
}
