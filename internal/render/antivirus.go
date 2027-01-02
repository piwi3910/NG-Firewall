package render

import (
	"fmt"
	"runtime"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/malware"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

const (
	// AntivirusDir has the signatures of the malware scanner. It can be
	// deleted: they are downloaded again.
	AntivirusDir    = PlatformDir + "/antivirus"
	AntivirusRunDir = "/run/kvguard-antivirus"
	AntivirusSocket = AntivirusRunDir + "/scan.sock"
	ScannerFile     = GeneratedDir + "/clamd.conf"
	SignaturesFile  = GeneratedDir + "/freshclam.conf"
)

// scanning is what the proxy needs to know of the scanner.
func scanning(c model.Config) *malware.Settings {
	if !model.Scans(c) {
		return nil
	}
	return &malware.Settings{Socket: AntivirusSocket, MaxSize: scanSize(c) << 20, ExceptHosts: model.List(c.Antivirus.ExceptHosts), ExceptFiles: model.Extensions(c, model.List(c.Antivirus.ExceptFileTypes)),
		StopOnFailure: c.Antivirus.OnFailure != nil && *c.Antivirus.OnFailure == api.AntivirusOnFailureDeny}
}

func scanSize(c model.Config) int64 {
	if c.Antivirus.MaxSize != nil {
		return int64(*c.Antivirus.MaxSize)
	}
	return model.DefaultScanSize
}

// antivirus writes the settings of ClamAV and of what downloads its
// signatures.
func antivirus(r *Rendered, c model.Config, _ objects.Contents) {
	if !model.Scans(c) {
		return
	}
	r.Files[ScannerFile] = File{Mode: 0o644, Content: header + fmt.Sprintf(`Foreground yes
LocalSocket %s
LocalSocketMode 666
FixStaleSocket yes
DatabaseDirectory %s
TemporaryDirectory /tmp
MaxThreads %d
MaxQueue 200
# Files come as fast as somebody downloads them.
CommandReadTimeout 3600
StreamMaxLength %[4]dM
MaxFileSize %[4]dM
MaxScanSize %[5]dM
MaxScanTime 60000
# Two copies of the signatures at once would need twice the memory.
ConcurrentDatabaseReload no
SelfCheck 3600
ExitOnOOM yes
`, AntivirusSocket, AntivirusDir, max(runtime.NumCPU(), 4), scanSize(c), min(4*scanSize(c), 4000))}
	r.Files[SignaturesFile] = File{Mode: 0o644, Content: header + fmt.Sprintf(`Foreground yes
DatabaseDirectory %s
DatabaseMirror database.clamav.net
Checks 12
# A test needs as much memory as the scanner itself. The files are signed.
TestDatabases no
NotifyClamd %s
`, AntivirusDir, ScannerFile)}
}
