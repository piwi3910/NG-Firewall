// Package v1alpha1 is the FirewallObject resource: which addresses of a
// cluster go into which dynamic object on the firewall.
//
// +kubebuilder:object:generate=true
// +groupName=guard.kuvryn.io
package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// GroupVersion of the resource.
var GroupVersion = schema.GroupVersion{Group: "guard.kuvryn.io", Version: "v1alpha1"}

// AddToScheme registers the types.
func AddToScheme(s *runtime.Scheme) error {
	s.AddKnownTypes(GroupVersion, &FirewallObject{}, &FirewallObjectList{})
	metav1.AddToGroupVersion(s, GroupVersion)
	return nil
}

// FirewallObject keeps a dynamic address object on the firewall equal to
// addresses in this cluster. It is not namespaced, because whoever can make
// one can change what firewall rules match.
//
// +kubebuilder:object:root=true
// +kubebuilder:resource:scope=Cluster,shortName=fwo
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="Object",type=string,JSONPath=`.status.objectName`
// +kubebuilder:printcolumn:name="Ranges",type=integer,JSONPath=`.status.ranges`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Reason",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].reason`
// +kubebuilder:printcolumn:name="Message",type=string,priority=1,JSONPath=`.status.conditions[?(@.type=="Ready")].message`
type FirewallObject struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// +required
	Spec   Spec   `json:"spec"`
	Status Status `json:"status,omitempty"`
}

// Spec says which addresses go into the object.
//
// +kubebuilder:validation:XValidation:rule="has(self.objectName) == has(oldSelf.objectName) && (!has(self.objectName) || self.objectName == oldSelf.objectName)",message="objectName cannot change. Make a new FirewallObject instead"
type Spec struct {
	// Name of the dynamic address object on the firewall. It must exist there
	// already. Empty means the name of this resource.
	// +optional
	// +kubebuilder:validation:Pattern=`^[A-Za-z][A-Za-z0-9_-]{0,30}$`
	ObjectName string `json:"objectName,omitempty"`

	// Where the addresses come from. All sources are added together.
	// +required
	// +listType=atomic
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=32
	Sources []Source `json:"sources"`

	// Empty the object on the firewall when the operator has not renewed it for
	// this long. Without it, the last known addresses stay in force while the
	// cluster or the operator is down.
	// +optional
	// +kubebuilder:validation:Minimum=5
	// +kubebuilder:validation:Maximum=10080
	ExpireAfterMinutes int `json:"expireAfterMinutes,omitempty"`
}

// Source is one kind of resource to take addresses from. Set exactly one.
//
// +kubebuilder:validation:MinProperties=1
// +kubebuilder:validation:MaxProperties=1
type Source struct {
	// Addresses of nodes.
	// +optional
	Nodes *Nodes `json:"nodes,omitempty"`
	// Addresses of pods, or of the nodes they run on.
	// +optional
	Pods *Pods `json:"pods,omitempty"`
	// Addresses of services.
	// +optional
	Services *Services `json:"services,omitempty"`
	// Addresses at which ingresses are published.
	// +optional
	Ingresses *Selection `json:"ingresses,omitempty"`
	// Addresses of gateways of the Gateway API.
	// +optional
	Gateways *Selection `json:"gateways,omitempty"`
}

// Nodes selects nodes.
type Nodes struct {
	// Labels the nodes must have. Empty means all nodes.
	// +optional
	Selector *metav1.LabelSelector `json:"selector,omitempty"`
	// Which address of the node.
	// +optional
	// +kubebuilder:validation:Enum=InternalIP;ExternalIP
	// +kubebuilder:default=InternalIP
	Use string `json:"use,omitempty"`
}

// Selection selects resources in namespaces.
type Selection struct {
	// Names of namespaces. Empty means all, unless namespaceSelector is set.
	// +optional
	// +listType=set
	Namespaces []string `json:"namespaces,omitempty"`
	// Labels of namespaces, in addition to those named.
	// +optional
	NamespaceSelector *metav1.LabelSelector `json:"namespaceSelector,omitempty"`
	// Labels the resources must have. Empty means all.
	// +optional
	Selector *metav1.LabelSelector `json:"selector,omitempty"`
}

// Pods selects pods.
type Pods struct {
	Selection `json:",inline"`
	// PodIP is the address of the pod itself. NodeIP is the address of the node
	// it runs on, which is what the firewall sees when the cluster hides pods
	// behind their nodes.
	// +optional
	// +kubebuilder:validation:Enum=PodIP;NodeIP
	// +kubebuilder:default=PodIP
	Use string `json:"use,omitempty"`
}

// Services selects services.
type Services struct {
	Selection `json:",inline"`
	// LoadBalancer is the address given out by the load balancer. ClusterIP is
	// only useful if the firewall routes to those addresses.
	// +optional
	// +kubebuilder:validation:Enum=LoadBalancer;ClusterIP
	// +kubebuilder:default=LoadBalancer
	Use string `json:"use,omitempty"`
}

// Status says what is on the firewall.
type Status struct {
	// Name of the object on the firewall.
	// +optional
	ObjectName string `json:"objectName,omitempty"`
	// How many address ranges the object holds. Neighbouring addresses count as one.
	// +optional
	Ranges int `json:"ranges"`
	// The first of those ranges.
	// +optional
	// +listType=atomic
	Entries []string `json:"entries,omitempty"`
	// When the operator last changed or renewed the object.
	// +optional
	Updated *metav1.Time `json:"updated,omitempty"`
	// Ready is true while the firewall has the current addresses.
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// FirewallObjectList is a list of FirewallObjects.
//
// +kubebuilder:object:root=true
type FirewallObjectList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []FirewallObject `json:"items"`
}

// Target is the name of the object on the firewall.
func (o *FirewallObject) Target() string {
	if o.Spec.ObjectName != "" {
		return o.Spec.ObjectName
	}
	return o.Name
}
