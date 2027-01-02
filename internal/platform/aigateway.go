package platform

import (
	"fmt"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/aigateway"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

const aiGatewayApp = "ai-gateway"

// aiGateway runs Fast LLM Proxy with its database. Only programs on this
// machine can reach it.
func aiGateway(c model.Config, image, secrets string) []object {
	// The control service makes the secrets first.
	s, err := aigateway.ReadSecrets(secrets)
	if err != nil {
		return nil
	}
	g, _ := model.AiGateway(c)
	container := func(name string, command, args []string) object {
		return object{
			"name": name, "image": image, "imagePullPolicy": "Never", "command": command, "args": args,
			"resources": object{"requests": object{"memory": "32Mi", "cpu": "10m"}},
			"securityContext": object{
				"readOnlyRootFilesystem":   true,
				"allowPrivilegeEscalation": false,
				"capabilities":             object{"drop": []string{"ALL"}},
				"seccompProfile":           object{"type": "RuntimeDefault"},
			},
			"volumeMounts": []object{{"name": "state", "mountPath": "/state"}, {"name": "tmp", "mountPath": "/tmp"}},
		}
	}
	database := container("database", []string{"/usr/lib/kvguard/database"}, []string{"/usr/share/kvguard/database", "/state/database", "/state/run"})
	database["restartPolicy"] = "Always" // it runs next to the gateway, and starts first
	database["startupProbe"] = object{"exec": object{"command": []string{render.PostgresBin + "/pg_isready", "-q", "-h", "/state/run"}}, "periodSeconds": 1, "failureThreshold": 120, "timeoutSeconds": 5}
	gateway := container("gateway", []string{"/usr/bin/fastllm-proxy"}, []string{
		"--role", "all", "--host", "127.0.0.1", "--port", fmt.Sprint(render.AiGatewayProxy), "--admin-port", fmt.Sprint(render.AiGatewayAdmin),
	})
	classifier := ""
	if len(model.Items(g.PromptClasses)) > 0 {
		classifier = "/usr/share/kvguard/classifier" // takes memory, so only when somebody uses it
	}
	var env []object
	for _, e := range [][2]string{
		{"FASTLLM_DATABASE_URL", "postgres://fastllm@localhost/fastllm?host=/state/run"},
		{"FASTLLM_DATABASE_MAX_CONNECTIONS", "10"},
		{"FASTLLM_TRUSTED_CALLER_SECRET", s.Caller},
		{"FASTLLM_ENCRYPTION_KEY", s.Key},
		{"FASTLLM_PROXY_TOKEN", s.Token},
		{"FASTLLM_SSRF_ACCEPT", strings.Join(aigateway.Private(g), ",")},
		{"FASTLLM_CLASSIFIER_MODEL", classifier},
		{"FASTLLM_LOG", "warn"},
	} {
		if e[1] != "" {
			env = append(env, object{"name": e[0], "value": e[1]})
		}
	}
	gateway["env"] = env
	return []object{workload("Deployment", aiGatewayApp, SystemNamespace, "", object{
		"strategy": object{"type": "Recreate"}, // both copies would want the same ports
	}, object{
		"hostNetwork": true, "automountServiceAccountToken": false, "enableServiceLinks": false,
		"priorityClassName": "kvguard-module", "tolerations": always, "terminationGracePeriodSeconds": 30,
		"securityContext": object{"runAsNonRoot": true, "runAsUser": aigateway.User, "runAsGroup": aigateway.User},
		"dnsPolicy":       "None", "dnsConfig": object{"nameservers": []string{model.OwnDNS, "127.0.0.1"}},
		"initContainers": []object{database},
		"containers":     []object{gateway},
		"volumes": []object{
			{"name": "state", "hostPath": object{"path": render.AiGatewayDir + "/state", "type": "Directory"}},
			{"name": "tmp", "emptyDir": object{}},
		},
	})}
}
