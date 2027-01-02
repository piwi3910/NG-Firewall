package platform

import (
	"bytes"
	"compress/gzip"
	"context"
	_ "embed"
	"encoding/base64"
	"errors"
	"fmt"
	"io"

	"gopkg.in/yaml.v3"

	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

// Velero backs up containers and virtual machines. It only writes to storage such as S3, so
// we offer it such storage ourselves, see internal/s3serve. And it cannot read directories of
// the host, so it gets pods of ours whose volumes are snapshots of them, see backup.go.
const (
	backupModule  = "backup"
	veleroApp     = "velero"
	nodeAgentApp  = "node-agent" // Velero looks for this name
	veleroAccount = "velero"
	// gatewaySecret has the access key for our storage.
	gatewaySecret = "velero-storage"
	// repositorySecret is what Velero calls the secret with the password of the backups.
	repositorySecret = "velero-repo-credentials"

	// stagingNamespace has the pods that Velero reads from, and restoreNamespace those that it
	// writes to.
	stagingNamespace = "backup"
	restoreNamespace = "restore"

	gatewayPort    = 18450
	veleroPort     = 18451
	nodeAgentPort  = 18452
	mutatingPolicy = "velero-network"
	restoreHelper  = "velero-restore-helper"
	// What is encrypted with one password is apart from that with another, which Velero
	// could not open.
	veleroDirectory = "velero-"
)

// veleroCRDs are the definitions of the version in packaging/modules/Dockerfile, as its
// makers publish them.
//
//go:embed velero/crds.yaml.gz
var veleroCRDs []byte

// documents reads the objects in a file.
func documents(packed []byte) ([]object, error) {
	z, err := gzip.NewReader(bytes.NewReader(packed))
	if err != nil {
		return nil, err
	}
	var out []object
	for d := yaml.NewDecoder(z); ; {
		var o object
		if err := d.Decode(&o); errors.Is(err, io.EOF) {
			return out, nil
		} else if err != nil {
			return nil, err
		}
		if o != nil {
			delete(o, "status")
			out = append(out, o)
		}
	}
}

// veleroBase are the objects that have to be there before Velero.
func veleroBase() ([]object, error) {
	out, err := documents(veleroCRDs)
	for _, n := range []string{stagingNamespace, restoreNamespace} {
		out = append(out, object{"apiVersion": "v1", "kind": "Namespace", "metadata": meta(n, "")})
	}
	return out, err
}

func secret(name string, data map[string]string) object {
	all := object{}
	for k, v := range data {
		all[k] = base64.StdEncoding.EncodeToString([]byte(v))
	}
	return object{"apiVersion": "v1", "kind": "Secret", "metadata": meta(name, SystemNamespace), "type": "Opaque", "data": all}
}

// velero are the objects that run Velero. key opens our storage.
func velero(c model.Config, image, key string) []object {
	env := []object{
		{"name": "VELERO_NAMESPACE", "value": SystemNamespace},
		{"name": "VELERO_SCRATCH_DIR", "value": "/scratch"},
		{"name": "HOME", "value": "/scratch"},
		{"name": "NODE_NAME", "value": "ngfw"},
		// The address of the service needs the proxy that does not run here.
		{"name": "KUBERNETES_SERVICE_HOST", "value": render.PlatformAddress},
		{"name": "KUBERNETES_SERVICE_PORT", "value": "6443"},
	}
	mounts := []object{{"name": "scratch", "mountPath": "/scratch"}, {"name": "tmp", "mountPath": "/tmp"}}
	volumes := []object{{"name": "scratch", "emptyDir": object{}}, {"name": "tmp", "emptyDir": object{}}}
	pod := func(name string, user int, capabilities object, mounts, volumes []object, args ...string) object {
		return object{
			"hostNetwork":                   true,
			"serviceAccountName":            veleroAccount,
			"enableServiceLinks":            false,
			"priorityClassName":             "kvguard-module",
			"tolerations":                   always,
			"terminationGracePeriodSeconds": 10,
			"securityContext":               object{"runAsUser": user},
			"containers": []object{{
				"name":            name,
				"image":           image,
				"imagePullPolicy": "Never",
				"command":         []string{"/velero"},
				"args":            args,
				"env":             env,
				"resources":       object{"requests": object{"memory": "64Mi", "cpu": "10m"}},
				"securityContext": object{
					"readOnlyRootFilesystem":   true,
					"allowPrivilegeEscalation": false,
					"capabilities":             capabilities,
					"seccompProfile":           object{"type": "RuntimeDefault"},
				},
				"volumeMounts": mounts,
			}},
			"volumes": volumes,
		}
	}
	none := object{"drop": []string{"ALL"}}
	credentials := fmt.Sprintf("[default]\naws_access_key_id=%s\naws_secret_access_key=%s\n", key, key)
	password := model.Str(c.WorkloadBackup.Password)
	// The server reads both only now and then, and the other program asks for them itself.
	secrets := digest([]byte(credentials), password)
	server := workload("Deployment", veleroApp, SystemNamespace, secrets, object{"strategy": object{"type": "Recreate"}},
		pod(veleroApp, 65534, none, mounts, volumes, "server", "--uploader-type=kopia", "--default-volumes-to-fs-backup=true", "--profiler-address=",
			fmt.Sprintf("--metrics-address=%s:%d", render.PlatformAddress, veleroPort),
			// Kopia only deletes what nothing needed for a day or more, so more often is no use.
			"--default-repo-maintain-frequency=24h", "--fs-backup-timeout=24h"))
	agent := workload("DaemonSet", nodeAgentApp, SystemNamespace, secrets, nil,
		pod(nodeAgentApp, 0, none,
			append([]object{{"name": "host-pods", "mountPath": "/host_pods", "mountPropagation": "HostToContainer"}}, mounts...),
			append([]object{{"name": "host-pods", "hostPath": object{"path": "/var/lib/kubelet/pods", "type": "Directory"}}}, volumes...),
			"node-agent", "server", fmt.Sprintf("--metrics-address=%s:%d", render.PlatformAddress, nodeAgentPort)))
	delete(agent["spec"].(object), "replicas")
	agent["spec"].(object)["template"].(object)["metadata"].(object)["labels"].(object)["role"] = nodeAgentApp
	policy := meta(mutatingPolicy, "")
	return []object{
		{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": meta(veleroAccount, SystemNamespace)},
		{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding", "metadata": meta(veleroAccount, ""),
			"roleRef":  object{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "cluster-admin"},
			"subjects": []object{{"kind": "ServiceAccount", "name": veleroAccount, "namespace": SystemNamespace}}},
		secret(gatewaySecret, map[string]string{"key": credentials}),
		secret(repositorySecret, map[string]string{"repository-password": password}),
		// Velero makes pods of its own, and cannot be told that there is no other network here.
		{"apiVersion": "admissionregistration.k8s.io/v1", "kind": "MutatingAdmissionPolicy", "metadata": policy, "spec": object{
			"failurePolicy":      "Fail",
			"reinvocationPolicy": "Never",
			"matchConstraints": object{
				"namespaceSelector": object{"matchLabels": object{"kubernetes.io/metadata.name": SystemNamespace}},
				"resourceRules":     []object{{"apiGroups": []string{""}, "apiVersions": []string{"v1"}, "operations": []string{"CREATE"}, "resources": []string{"pods"}}},
			},
			"matchConditions": []object{{"name": "velero", "expression": "has(object.spec.serviceAccountName) && object.spec.serviceAccountName == '" + veleroAccount + "'"}},
			"mutations":       []object{{"patchType": "ApplyConfiguration", "applyConfiguration": object{"expression": "Object{spec: Object.spec{hostNetwork: true}}"}}},
		}},
		{"apiVersion": "admissionregistration.k8s.io/v1", "kind": "MutatingAdmissionPolicyBinding", "metadata": policy, "spec": object{"policyName": mutatingPolicy}},
		// What waits in a pod until its data is there has to read files of every owner.
		{"apiVersion": "v1", "kind": "ConfigMap", "metadata": object{"name": restoreHelper, "namespace": SystemNamespace, "labels": object{
			managedBy: owner, "velero.io/plugin-config": "", "velero.io/pod-volume-restore": "RestoreItemAction",
		}}, "data": object{"secCtx": "{runAsUser: 0}"}},
		server, agent,
	}
}

// removeVelero takes away what apply does not, when backups are off.
func (m *Manager) removeVelero(ctx context.Context) error {
	for _, o := range []struct{ kind, namespace, name string }{
		{"DaemonSet", SystemNamespace, nodeAgentApp}, {"ClusterRoleBinding", "", veleroAccount},
		{"MutatingAdmissionPolicyBinding", "", mutatingPolicy}, {"MutatingAdmissionPolicy", "", mutatingPolicy},
		{"Secret", SystemNamespace, gatewaySecret}, {"Secret", SystemNamespace, repositorySecret},
	} {
		if err := m.client.remove(ctx, o.kind, o.namespace, o.name); err != nil {
			return err
		}
	}
	return nil
}
