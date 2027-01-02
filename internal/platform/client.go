package platform

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"time"

	"gopkg.in/yaml.v3"
)

// client talks to the Kubernetes API with the few calls needed here.
type client struct {
	base string
	http *http.Client
}

var errNotThere = errors.New("not found")

func newClient(kubeconfig string) (*client, error) {
	b, err := os.ReadFile(kubeconfig)
	if err != nil {
		return nil, err
	}
	var k struct {
		Clusters []struct {
			Cluster struct {
				Server string `yaml:"server"`
				CA     string `yaml:"certificate-authority-data"`
			} `yaml:"cluster"`
		} `yaml:"clusters"`
		Users []struct {
			User struct {
				Cert string `yaml:"client-certificate-data"`
				Key  string `yaml:"client-key-data"`
			} `yaml:"user"`
		} `yaml:"users"`
	}
	if err := yaml.Unmarshal(b, &k); err != nil {
		return nil, err
	}
	if len(k.Clusters) != 1 || len(k.Users) != 1 {
		return nil, errors.New("the access file of Kubernetes is not complete")
	}
	ca, err1 := base64.StdEncoding.DecodeString(k.Clusters[0].Cluster.CA)
	cert, err2 := base64.StdEncoding.DecodeString(k.Users[0].User.Cert)
	key, err3 := base64.StdEncoding.DecodeString(k.Users[0].User.Key)
	if err := errors.Join(err1, err2, err3); err != nil {
		return nil, err
	}
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca)
	return &client{base: k.Clusters[0].Cluster.Server, http: &http.Client{
		Timeout:   30 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{pair}}, MaxIdleConns: 2, IdleConnTimeout: time.Minute},
	}}, nil
}

func (c *client) do(ctx context.Context, method, path string, body, out any) error {
	var b []byte
	if body != nil {
		var err error
		if b, err = json.Marshal(body); err != nil {
			return err
		}
	}
	r, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	if method == http.MethodPatch {
		r.Header.Set("Content-Type", "application/apply-patch+yaml")
	} else {
		r.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(r)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	a, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusNotFound {
		return errNotThere
	}
	if resp.StatusCode >= 300 {
		var s struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(a, &s)
		return fmt.Errorf("Kubernetes answered %d: %s", resp.StatusCode, s.Message)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(a, out)
}

// These are only for KubeVirt and Velero.
var (
	clusterWide = map[string]string{
		"CustomResourceDefinition":         "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
		"ClusterRole":                      "/apis/rbac.authorization.k8s.io/v1/clusterroles",
		"ClusterRoleBinding":               "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
		"PersistentVolume":                 "/api/v1/persistentvolumes",
		"ValidatingAdmissionPolicy":        "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies",
		"ValidatingAdmissionPolicyBinding": "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicybindings",
		"MutatingAdmissionPolicy":          "/apis/admissionregistration.k8s.io/v1/mutatingadmissionpolicies",
		"MutatingAdmissionPolicyBinding":   "/apis/admissionregistration.k8s.io/v1/mutatingadmissionpolicybindings",
	}
	addedKinds = map[string][2]string{
		"Role":                   {"rbac.authorization.k8s.io/v1", "roles"},
		"RoleBinding":            {"rbac.authorization.k8s.io/v1", "rolebindings"},
		"KubeVirt":               {"kubevirt.io/v1", "kubevirts"},
		"VirtualMachine":         {"kubevirt.io/v1", "virtualmachines"},
		"VirtualMachineInstance": {"kubevirt.io/v1", "virtualmachineinstances"},
		"BackupStorageLocation":  {"velero.io/v1", "backupstoragelocations"},
		"BackupRepository":       {"velero.io/v1", "backuprepositories"},
		"Backup":                 {"velero.io/v1", "backups"},
		"DeleteBackupRequest":    {"velero.io/v1", "deletebackuprequests"},
		"PodVolumeBackup":        {"velero.io/v1", "podvolumebackups"},
		"Restore":                {"velero.io/v1", "restores"},
		"PodVolumeRestore":       {"velero.io/v1", "podvolumerestores"},
	}
)

// resource is the path of a kind of object.
func resource(kind, namespace string) string {
	switch kind {
	case "Namespace":
		return "/api/v1/namespaces"
	case "PriorityClass":
		return "/apis/scheduling.k8s.io/v1/priorityclasses"
	case "Deployment":
		return "/apis/apps/v1/namespaces/" + namespace + "/deployments"
	case "DaemonSet":
		return "/apis/apps/v1/namespaces/" + namespace + "/daemonsets"
	case "StatefulSet":
		return "/apis/apps/v1/namespaces/" + namespace + "/statefulsets"
	case "Secret":
		return "/api/v1/namespaces/" + namespace + "/secrets"
	case "ConfigMap":
		return "/api/v1/namespaces/" + namespace + "/configmaps"
	case "PersistentVolumeClaim":
		return "/api/v1/namespaces/" + namespace + "/persistentvolumeclaims"
	case "ServiceAccount":
		return "/api/v1/namespaces/" + namespace + "/serviceaccounts"
	case "Pod":
		return "/api/v1/namespaces/" + namespace + "/pods"
	}
	if group, ok := clusterWide[kind]; ok {
		return group
	}
	if group, ok := addedKinds[kind]; ok {
		return "/apis/" + group[0] + "/namespaces/" + namespace + "/" + group[1]
	}
	panic("unknown kind " + kind)
}

func place(o object) (kind, namespace, name string) {
	m := o["metadata"].(object)
	namespace, _ = m["namespace"].(string)
	return o["kind"].(string), namespace, m["name"].(string)
}

// apply creates or changes an object to be like o.
func (c *client) apply(ctx context.Context, o object) error {
	kind, ns, name := place(o)
	err := c.do(ctx, http.MethodPatch, resource(kind, ns)+"/"+url.PathEscape(name)+"?force=true&fieldManager="+owner, o, nil)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

func (c *client) names(ctx context.Context, kind, namespace string) ([]string, error) {
	var l struct {
		Items []struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
		} `json:"items"`
	}
	if err := c.do(ctx, http.MethodGet, resource(kind, namespace), nil, &l); err != nil {
		return nil, err
	}
	var out []string
	for _, i := range l.Items {
		out = append(out, i.Metadata.Name)
	}
	return out, nil
}

func (c *client) remove(ctx context.Context, kind, namespace, name string) error {
	err := c.do(ctx, http.MethodDelete, resource(kind, namespace)+"/"+url.PathEscape(name)+"?propagationPolicy=Background", nil, nil)
	if errors.Is(err, errNotThere) {
		return nil
	}
	return err
}

// pod is the part of a pod's state that is shown.
type pod struct {
	Metadata struct {
		UID       string            `json:"uid"`
		Name      string            `json:"name"`
		Namespace string            `json:"namespace"`
		Labels    map[string]string `json:"labels"`
		Notes     map[string]string `json:"annotations"`
		Deleting  *time.Time        `json:"deletionTimestamp"`
	} `json:"metadata"`
	Status struct {
		Phase      string `json:"phase"`
		Message    string `json:"message"`
		Conditions []struct {
			Type    string `json:"type"`
			Status  string `json:"status"`
			Message string `json:"message"`
		} `json:"conditions"`
		// First run one after the other before Containers start.
		First      []containerState `json:"initContainerStatuses"`
		Containers []containerState `json:"containerStatuses"`
	} `json:"status"`
}

type containerState struct {
	Name     string `json:"name"`
	Ready    bool   `json:"ready"`
	ImageID  string `json:"imageID"`
	Restarts int    `json:"restartCount"`
	State    struct {
		Waiting *struct {
			Reason  string `json:"reason"`
			Message string `json:"message"`
		} `json:"waiting"`
		Running *struct {
			Since time.Time `json:"startedAt"`
		} `json:"running"`
		Terminated *struct {
			ExitCode int `json:"exitCode"`
		} `json:"terminated"`
	} `json:"state"`
	Last struct {
		Terminated *struct {
			ExitCode int    `json:"exitCode"`
			Reason   string `json:"reason"`
		} `json:"terminated"`
	} `json:"lastState"`
}

func (c *client) pods(ctx context.Context, namespace string) ([]pod, error) {
	var l struct {
		Items []pod `json:"items"`
	}
	return l.Items, c.do(ctx, http.MethodGet, resource("Pod", namespace), nil, &l)
}

type usage struct {
	memory int64
	cpu    float64 // percent of one processor
}

// usage returns what each pod uses, by namespace and name.
func (c *client) usage(ctx context.Context) (map[string]usage, error) {
	var s struct {
		Pods []struct {
			Ref struct {
				Name      string `json:"name"`
				Namespace string `json:"namespace"`
			} `json:"podRef"`
			CPU struct {
				Nano float64 `json:"usageNanoCores"`
			} `json:"cpu"`
			Memory struct {
				Set int64 `json:"workingSetBytes"`
			} `json:"memory"`
		} `json:"pods"`
	}
	if err := c.do(ctx, http.MethodGet, "/api/v1/nodes/ngfw/proxy/stats/summary", nil, &s); err != nil {
		return nil, err
	}
	out := map[string]usage{}
	for _, p := range s.Pods {
		if p.Memory.Set == 0 {
			continue // it only started, and was not measured yet
		}
		out[p.Ref.Namespace+"/"+p.Ref.Name] = usage{p.Memory.Set, p.CPU.Nano / 1e7}
	}
	return out, nil
}
