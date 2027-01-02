package platform

import (
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

// hostUsersLabel is on a pod whose root is root of the firewall, because what it works with
// knows no other users. Only code of the firewall sets it, never a configuration.
const hostUsersLabel = "kvguard.local/host-users"

// guardPolicy is the name of the rules for what runs in UserNamespace.
const guardPolicy = "kvguard-containers"

// guard makes Kubernetes itself refuse a container of the user that could reach into the
// firewall. userContainer makes none. This is for the day that a new feature, a catalogue or
// an import does. The pods of virtual machines are made by KubeVirt, from what we give it.
func guard() []object {
	rule := func(expression, message string) object {
		return object{"expression": expression, "message": message}
	}
	all := "variables.all.all(c, !has(c.securityContext) || "
	policy := meta(guardPolicy, "")
	return []object{
		{"apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicy", "metadata": policy, "spec": object{
			"failurePolicy": "Fail",
			"matchConstraints": object{
				"namespaceSelector": object{"matchLabels": object{"kubernetes.io/metadata.name": UserNamespace}},
				"resourceRules": []object{{"apiGroups": []string{""}, "apiVersions": []string{"v1"}, "operations": []string{"CREATE", "UPDATE"},
					"resources": []string{"pods", "pods/ephemeralcontainers"}}},
			},
			"matchConditions": []object{{"name": "not-a-virtual-machine", "expression": "!request.userInfo.username.startsWith('system:serviceaccount:" + kubevirtNamespace + ":')"}},
			"variables": []object{
				{"name": "all", "expression": "object.spec.containers + (has(object.spec.initContainers) ? object.spec.initContainers : []) + (has(object.spec.ephemeralContainers) ? object.spec.ephemeralContainers.map(c, c) : [])"},
				{"name": "hostUsers", "expression": "has(object.metadata.labels) && '" + hostUsersLabel + "' in object.metadata.labels"},
			},
			"validations": []object{
				rule("!(has(object.spec.hostNetwork) && object.spec.hostNetwork) && !(has(object.spec.hostPID) && object.spec.hostPID) && !(has(object.spec.hostIPC) && object.spec.hostIPC)",
					"a container may not use the network or the processes of the firewall"),
				rule("variables.hostUsers || (has(object.spec.hostUsers) && !object.spec.hostUsers)", "root in a container may not be root of the firewall"),
				rule("has(object.spec.automountServiceAccountToken) && !object.spec.automountServiceAccountToken", "a container may not get a key to Kubernetes"),
				rule(all+"!(has(c.securityContext.privileged) && c.securityContext.privileged))", "a container may not be privileged"),
				rule(all+"!has(c.securityContext.procMount) || c.securityContext.procMount == 'Default')", "a container may not see all of /proc"),
				rule(all+"!has(c.securityContext.seccompProfile) || c.securityContext.seccompProfile.type == 'RuntimeDefault')", "a container may not switch off the filter of system calls"),
				rule(all+"!has(c.securityContext.appArmorProfile) || c.securityContext.appArmorProfile.type == 'RuntimeDefault')", "a container may not switch off AppArmor"),
				rule(all+"!has(c.securityContext.capabilities) || !has(c.securityContext.capabilities.add) || (variables.hostUsers && c.securityContext.capabilities.add.all(x, x in ['CHOWN', 'DAC_OVERRIDE', 'FOWNER', 'FSETID', 'SETUID', 'SETGID', 'KILL', 'NET_BIND_SERVICE'])))",
					"a container may not get more rights"),
				rule("variables.all.all(c, !has(c.ports) || c.ports.all(p, !has(p.hostPort) || p.hostPort == 0))", "a container may not open a port of the firewall"),
				rule("!has(object.spec.volumes) || object.spec.volumes.all(v, !has(v.hostPath) || ['"+render.VolumesDir+"/', '"+containerFiles+"/', '"+storageDir+"/'].exists(d, v.hostPath.path.startsWith(d)) || v.hostPath.path == '"+bluetoothDir+"')",
					"a container may only use its own directories of the firewall"),
			},
		}},
		{"apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicyBinding", "metadata": policy,
			"spec": object{"policyName": guardPolicy, "validationActions": []string{"Deny"}}},
	}
}

// storageDir has what is mounted from other computers.
const storageDir = "/var/lib/kvguard-storage"

// bluetoothDir has one socket, to a D-Bus with nothing but Bluetooth on it.
const bluetoothDir = "/run/kvguard-bluetooth"
