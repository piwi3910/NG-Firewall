package controller

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
	"github.com/azrtydxb/Kuvryn-Guard/operator/v1alpha1"
)

var gatewayKind = schema.GroupVersionKind{Group: "gateway.networking.k8s.io", Version: "v1", Kind: "Gateway"}

func gateway() *unstructured.Unstructured {
	u := &unstructured.Unstructured{}
	u.SetGroupVersionKind(gatewayKind)
	return u
}

// watched lists the kinds a FirewallObject depends on.
func watched(o *v1alpha1.FirewallObject) []client.Object {
	var out []client.Object
	seen := map[string]bool{}
	add := func(obj client.Object) {
		if k := kindOf(obj); !seen[k] {
			seen[k] = true
			out = append(out, obj)
		}
	}
	in := func(s *v1alpha1.Selection, obj client.Object) {
		add(obj)
		if s.NamespaceSelector != nil {
			add(&corev1.Namespace{})
		}
	}
	for _, s := range o.Spec.Sources {
		switch {
		case s.Nodes != nil:
			add(&corev1.Node{})
		case s.Pods != nil:
			in(&s.Pods.Selection, &corev1.Pod{})
		case s.Services != nil:
			in(&s.Services.Selection, &corev1.Service{})
		case s.Ingresses != nil:
			in(s.Ingresses, &networkingv1.Ingress{})
		case s.Gateways != nil:
			in(s.Gateways, gateway())
		}
	}
	return out
}

func kindOf(obj client.Object) string {
	if _, ok := obj.(*unstructured.Unstructured); ok {
		return gatewayKind.Kind
	}
	return fmt.Sprintf("%T", obj)
}

// found collects addresses.
type found struct {
	ranges []ipset.Range
	names  []string // host names, which a dynamic object cannot hold
}

func (f *found) add(s string) {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return
	}
	a = a.Unmap()
	if a.Zone() != "" || a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() || a.IsLinkLocalUnicast() {
		return
	}
	f.ranges = append(f.ranges, ipset.Range{From: a, To: a})
}

func (f *found) publish(ip, host string) {
	if ip != "" {
		f.add(ip)
	} else if host != "" {
		f.names = append(f.names, host)
	}
}

// entries returns the merged ranges the way the firewall writes them.
func (f *found) entries() []string {
	out := []string{}
	for _, r := range ipset.Merge(f.ranges) {
		out = append(out, r.String())
	}
	return out
}

func selector(s *metav1.LabelSelector) (labels.Selector, error) {
	if s == nil {
		return labels.Everything(), nil
	}
	return metav1.LabelSelectorAsSelector(s)
}

// list fills l with the selected resources and returns which namespaces count.
func list(ctx context.Context, c client.Reader, s *v1alpha1.Selection, l client.ObjectList) (func(namespace string) bool, error) {
	sel, err := selector(s.Selector)
	if err != nil {
		return nil, err
	}
	in := func(string) bool { return true }
	if s.NamespaceSelector != nil || len(s.Namespaces) > 0 {
		names := slices.Clone(s.Namespaces)
		if s.NamespaceSelector != nil {
			nsel, err := selector(s.NamespaceSelector)
			if err != nil {
				return nil, err
			}
			var all corev1.NamespaceList
			if err := c.List(ctx, &all, client.MatchingLabelsSelector{Selector: nsel}); err != nil {
				return nil, err
			}
			for _, n := range all.Items {
				names = append(names, n.Name)
			}
		}
		in = func(ns string) bool { return slices.Contains(names, ns) }
	}
	return in, c.List(ctx, l, client.MatchingLabelsSelector{Selector: sel})
}

// resolve reads the addresses of all sources.
func resolve(ctx context.Context, c client.Reader, o *v1alpha1.FirewallObject) (*found, error) {
	f := &found{}
	for i, s := range o.Spec.Sources {
		if err := f.source(ctx, c, s); err != nil {
			return nil, failed(reasonSources, "Source %d: %v", i+1, err)
		}
	}
	slices.Sort(f.names)
	f.names = slices.Compact(f.names)
	return f, nil
}

func (f *found) source(ctx context.Context, c client.Reader, s v1alpha1.Source) error {
	switch {
	case s.Nodes != nil:
		sel, err := selector(s.Nodes.Selector)
		if err != nil {
			return err
		}
		var l corev1.NodeList
		if err := c.List(ctx, &l, client.MatchingLabelsSelector{Selector: sel}); err != nil {
			return err
		}
		use := corev1.NodeInternalIP
		if s.Nodes.Use != "" {
			use = corev1.NodeAddressType(s.Nodes.Use)
		}
		for _, n := range l.Items {
			for _, a := range n.Status.Addresses {
				if a.Type == use {
					f.add(a.Address)
				}
			}
		}
	case s.Pods != nil:
		var l corev1.PodList
		in, err := list(ctx, c, &s.Pods.Selection, &l)
		if err != nil {
			return err
		}
		for _, p := range l.Items {
			// The addresses of finished pods are given to others.
			if !in(p.Namespace) || p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
				continue
			}
			if s.Pods.Use == "NodeIP" {
				for _, a := range p.Status.HostIPs {
					f.add(a.IP)
				}
			} else if !p.Spec.HostNetwork { // otherwise it has the address of the node
				for _, a := range p.Status.PodIPs {
					f.add(a.IP)
				}
			}
		}
	case s.Services != nil:
		var l corev1.ServiceList
		in, err := list(ctx, c, &s.Services.Selection, &l)
		if err != nil {
			return err
		}
		for _, v := range l.Items {
			if !in(v.Namespace) {
				continue
			}
			if s.Services.Use == "ClusterIP" {
				for _, a := range v.Spec.ClusterIPs {
					f.add(a)
				}
				continue
			}
			// Not spec.externalIPs: whoever makes a service can write anything there.
			for _, a := range v.Status.LoadBalancer.Ingress {
				f.publish(a.IP, a.Hostname)
			}
		}
	case s.Ingresses != nil:
		var l networkingv1.IngressList
		in, err := list(ctx, c, s.Ingresses, &l)
		if err != nil {
			return err
		}
		for _, v := range l.Items {
			if in(v.Namespace) {
				for _, a := range v.Status.LoadBalancer.Ingress {
					f.publish(a.IP, a.Hostname)
				}
			}
		}
	case s.Gateways != nil:
		l := &unstructured.UnstructuredList{}
		l.SetGroupVersionKind(gatewayKind.GroupVersion().WithKind("GatewayList"))
		in, err := list(ctx, c, s.Gateways, l)
		if err != nil {
			return err
		}
		for _, v := range l.Items {
			if !in(v.GetNamespace()) {
				continue
			}
			as, _, _ := unstructured.NestedSlice(v.Object, "status", "addresses")
			for _, a := range as {
				m, _ := a.(map[string]any)
				value, _ := m["value"].(string)
				if t, _ := m["type"].(string); t == "Hostname" {
					f.publish("", value)
				} else {
					f.publish(value, "")
				}
			}
		}
	}
	return nil
}

// Trim drops what the operator never looks at, because a cluster can have many
// pods and they are all kept in memory.
func Trim(in any) (any, error) {
	switch o := in.(type) {
	case *corev1.Pod:
		return &corev1.Pod{
			TypeMeta:   o.TypeMeta,
			ObjectMeta: slim(o.ObjectMeta),
			Spec:       corev1.PodSpec{HostNetwork: o.Spec.HostNetwork},
			Status:     corev1.PodStatus{Phase: o.Status.Phase, PodIPs: o.Status.PodIPs, HostIPs: o.Status.HostIPs},
		}, nil
	case *corev1.Node:
		return &corev1.Node{TypeMeta: o.TypeMeta, ObjectMeta: slim(o.ObjectMeta), Status: corev1.NodeStatus{Addresses: o.Status.Addresses}}, nil
	case metav1.Object:
		o.SetManagedFields(nil)
	}
	return in, nil
}

func slim(m metav1.ObjectMeta) metav1.ObjectMeta {
	return metav1.ObjectMeta{Name: m.Name, Namespace: m.Namespace, UID: m.UID, ResourceVersion: m.ResourceVersion, Labels: m.Labels, DeletionTimestamp: m.DeletionTimestamp}
}

func leftOut(names []string) string {
	if len(names) == 0 {
		return ""
	}
	more := ""
	if n := len(names) - 5; n > 0 {
		names, more = names[:5], fmt.Sprintf(" and %d more", n)
	}
	return ". Left out, because they have only a host name: " + strings.Join(names, ", ") + more + ". Use an address object of the type dns for those"
}

type labelSet = labels.Set

func fromMap(m map[string]any, into any) error {
	return runtime.DefaultUnstructuredConverter.FromUnstructured(m, into)
}
