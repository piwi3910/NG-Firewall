package platform

import (
	"fmt"
	"os"

	"github.com/azrtydxb/Kuvryn-Guard/internal/dnsfilter"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

const (
	dnsEngine  = "dns-engine"
	dnsManager = "dns-manager"
)

// dnsFilter runs Nexora. The engine is apart from the rest, because it goes on
// filtering while its manager and the database are replaced or down.
func dnsFilter(image string) []object {
	locked := object{
		"readOnlyRootFilesystem":   true,
		"allowPrivilegeEscalation": false,
		"capabilities":             object{"drop": []string{"ALL"}},
		"seccompProfile":           object{"type": "RuntimeDefault"},
	}
	container := func(name string, command, args []string, mounts ...object) object {
		return object{
			"name": name, "image": image, "imagePullPolicy": "Never", "command": command, "args": args,
			"resources":       object{"requests": object{"memory": "32Mi", "cpu": "10m"}},
			"securityContext": locked, "volumeMounts": mounts,
		}
	}
	mount := func(name, path string, readOnly bool) object {
		return object{"name": name, "mountPath": path, "readOnly": readOnly}
	}
	host := func(name, path, kind string) object {
		return object{"name": name, "hostPath": object{"path": path, "type": kind}}
	}
	pod := func(user int, more object) object {
		p := object{
			"hostNetwork": true, "automountServiceAccountToken": false, "enableServiceLinks": false,
			"priorityClassName": "kvguard-module", "tolerations": always, "terminationGracePeriodSeconds": 15,
			"securityContext": object{"runAsNonRoot": true, "runAsUser": user, "runAsGroup": user},
			// Lists come from the internet, by names that dnsmasq looks up.
			"dnsPolicy": "None", "dnsConfig": object{"nameservers": []string{"127.0.0.1"}},
		}
		for k, v := range more {
			p[k] = v
		}
		return p
	}
	recreate := object{"strategy": object{"type": "Recreate"}} // both copies would want the same ports

	state := mount("state", "/state", false)
	database := container("database", []string{"/usr/lib/kvguard/database"}, []string{"/usr/share/kvguard/database", "/state/database", "/state/run"}, state, mount("tmp", "/tmp", false))
	database["restartPolicy"] = "Always" // it runs next to the manager, and starts first
	database["startupProbe"] = object{"exec": object{"command": []string{render.PostgresBin + "/pg_isready", "-q", "-h", "/state/run"}}, "periodSeconds": 1, "failureThreshold": 120, "timeoutSeconds": 5}
	manager := container("manager", []string{"/usr/bin/nexora-mgmt"}, []string{"serve"}, state, mount("keys", "/keys", true), mount("tmp", "/tmp", false))
	var env []object
	for _, e := range [][2]string{
		{"NEXORA_DATABASE_URL", "postgres://nexora@/nexora?host=/state/run&pool_max_conns=8"},
		{"NEXORA_CA_CERT_FILE", "/state/ca/ca.crt"},
		{"NEXORA_CA_KEY_FILE", "/state/ca/ca.key"},
		{"NEXORA_HTTP_LISTEN", fmt.Sprintf("127.0.0.1:%d", render.DnsFilterWeb)},
		{"NEXORA_GRPC_LISTEN", fmt.Sprintf("127.0.0.1:%d", render.DnsFilterControl)},
		{"NEXORA_GRPC_SERVER_NAMES", "127.0.0.1"},
		// Only the path counts: the screens are part of our web interface.
		{"NEXORA_PUBLIC_URL", "https://firewall" + dnsfilter.ScreensPath},
		{"NEXORA_PROXY_AUTH_PUBLIC_KEY_FILE", "/keys/proxy.pub"},
		{"NEXORA_KEK_FILE", "/state/secret.key"},
		{"NEXORA_QUERYLOG_BUILTIN_CAPACITY", "50000"},
	} {
		env = append(env, object{"name": e[0], "value": e[1]})
	}
	manager["env"] = env

	out := []object{workload("Deployment", dnsManager, SystemNamespace, "", recreate, pod(dnsfilter.ManagerUser, object{
		"initContainers": []object{
			database,
			container("authority", []string{"/usr/bin/nexora-mgmt"}, []string{"ca", "init", "--if-missing", "--out", "/state/ca"}, state),
		},
		"containers": []object{manager},
		"volumes":    []object{host("state", render.DnsFilterDir+"/manager", "Directory"), host("keys", render.DnsFilterDir+"/keys", "Directory"), {"name": "tmp", "emptyDir": object{}}},
	}))}
	// The engine needs a token to join, which the manager gives us first.
	token := render.DnsFilterDir + "/engine/join-token"
	if _, err := os.Stat(token); err != nil {
		return out
	}
	engine := container("engine", []string{"/usr/bin/nexora-engine"}, []string{"--config", render.DnsEngineFile},
		mount("config", render.DnsEngineFile, true), mount("state", render.DnsFilterDir+"/engine", false))
	return append(out, workload("Deployment", dnsEngine, SystemNamespace, fileHash(render.DnsEngineFile, token), recreate, pod(dnsfilter.EngineUser, object{
		"containers": []object{engine},
		"volumes":    []object{host("config", render.DnsEngineFile, "File"), host("state", render.DnsFilterDir+"/engine", "Directory")},
	})))
}
