package platform

import (
	"errors"
	"os"
	"path/filepath"

	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

const (
	antivirusApp = "antivirus"
	// antivirusUser runs the scanner, which reads files that nobody trusts.
	antivirusUser = 65531
)

// prepareAntivirus makes the directories of the scanner.
func prepareAntivirus() error {
	for _, d := range []string{render.AntivirusDir, render.AntivirusRunDir} {
		if err := errors.Join(os.MkdirAll(d, 0o755), os.Chmod(d, 0o755), os.Chown(d, antivirusUser, antivirusUser)); err != nil {
			return err
		}
	}
	return nil
}

// hasSignatures reports whether the first download is done.
func hasSignatures() bool {
	l, _ := filepath.Glob(filepath.Join(render.AntivirusDir, "daily.c[lv]d"))
	return len(l) > 0
}

// antivirus runs ClamAV, and next to it what keeps its signatures up to date.
func antivirus(image string) object {
	mount := func(name, p string, readOnly bool) object {
		return object{"name": name, "mountPath": p, "readOnly": readOnly}
	}
	host := func(name, p, kind string) object {
		return object{"name": name, "hostPath": object{"path": p, "type": kind}}
	}
	container := func(name, memory string, command ...string) object {
		return object{
			"name": name, "image": image, "imagePullPolicy": "Never", "command": command,
			"resources": object{"requests": object{"memory": memory, "cpu": "10m"}},
			"securityContext": object{
				"readOnlyRootFilesystem":   true,
				"allowPrivilegeEscalation": false,
				"capabilities":             object{"drop": []string{"ALL"}},
				"seccompProfile":           object{"type": "RuntimeDefault"},
			},
			"volumeMounts": []object{mount("scanner", render.ScannerFile, true), mount("signatures", render.SignaturesFile, true),
				mount("database", render.AntivirusDir, false), mount("run", render.AntivirusRunDir, false), mount("tmp", "/tmp", false)},
		}
	}
	download := []string{"/usr/bin/freshclam", "--config-file=" + render.SignaturesFile, "--stdout"}
	return workload("Deployment", antivirusApp, SystemNamespace, fileHash(render.ScannerFile, render.SignaturesFile), object{
		// Two copies would need twice the memory.
		"strategy": object{"type": "Recreate"},
	}, object{
		"hostNetwork":                   true,
		"automountServiceAccountToken":  false,
		"enableServiceLinks":            false,
		"priorityClassName":             "kvguard-module",
		"tolerations":                   always,
		"terminationGracePeriodSeconds": 10,
		"securityContext":               object{"runAsNonRoot": true, "runAsUser": antivirusUser, "runAsGroup": antivirusUser},
		// The same as in /etc/resolv.conf, see render.OwnDNSUnit.
		"dnsPolicy":      "None",
		"dnsConfig":      object{"nameservers": []string{model.OwnDNS, "127.0.0.1"}},
		"initContainers": []object{container("first-signatures", "16Mi", append([]string{"/usr/lib/kvguard/first-signatures", render.AntivirusDir}, download...)...)},
		"containers": []object{
			container("scanner", "256Mi", "/usr/sbin/clamd", "--config-file="+render.ScannerFile),
			container("signatures", "16Mi", append(download, "--daemon")...),
		},
		"volumes": []object{host("scanner", render.ScannerFile, "File"), host("signatures", render.SignaturesFile, "File"),
			host("database", render.AntivirusDir, "Directory"), host("run", render.AntivirusRunDir, "Directory"), {"name": "tmp", "emptyDir": object{}}},
	})
}
