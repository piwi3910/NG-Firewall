// Package controller keeps dynamic address objects on the firewall equal to
// addresses in a Kubernetes cluster.
package controller

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"

	"github.com/azrtydxb/Kuvryn-Guard/operator/v1alpha1"
)

const (
	finalizer = "guard.kuvryn.io/empty-object"
	// A rollout changes many pods. Changes within this time go out together.
	gather = 2 * time.Second
	// How often to look whether the firewall still has what it should.
	look  = 5 * time.Minute
	retry = 30 * time.Second
	// Changes in the cluster do not cause more attempts than this after a failure.
	pause      = 10 * time.Second
	maxEntries = 20 // in the status
)

// sent is what the firewall got last for an object.
type sent struct {
	entries  []string
	ttl      int
	at       time.Time // when it was sent
	verified time.Time // when it was last seen there
}

// problem is the last failure to reach the firewall about an object.
type problem struct {
	err error
	at  time.Time
}

// Reconciler handles one FirewallObject at a time.
type Reconciler struct {
	client.Client
	Firewall *Firewall

	// watch starts following a kind, the first time an object needs it.
	watch func(client.Object) error
	now   func() time.Time
	sent  map[string]sent
	// failed holds problems by the name of the object on the firewall.
	failed map[string]problem
}

// Setup adds the controller to the manager.
func (r *Reconciler) Setup(mgr ctrl.Manager) error {
	r.now, r.sent, r.failed = time.Now, map[string]sent{}, map[string]problem{}
	c, err := controller.New("firewallobject", mgr, controller.Options{Reconciler: r, MaxConcurrentReconciles: 1})
	if err != nil {
		return err
	}
	watching := map[string]bool{}
	r.watch = func(obj client.Object) error {
		k := kindOf(obj)
		if watching[k] {
			return nil
		}
		if k == gatewayKind.Kind {
			if _, err := mgr.GetRESTMapper().RESTMapping(gatewayKind.GroupKind(), gatewayKind.Version); meta.IsNoMatchError(err) {
				return failed(reasonSources, "The cluster has no Gateway API")
			} else if err != nil {
				return err
			}
		}
		if err := c.Watch(source.Kind(mgr.GetCache(), obj, handler.EnqueueRequestsFromMapFunc(r.dependents(k)))); err != nil {
			return err
		}
		watching[k] = true
		return nil
	}
	// Another one with the same name on the firewall may take over.
	return c.Watch(source.Kind(mgr.GetCache(), client.Object(&v1alpha1.FirewallObject{}),
		handler.EnqueueRequestsFromMapFunc(r.rivals), predicate.GenerationChangedPredicate{}))
}

func (r *Reconciler) requests(ctx context.Context, want func(*v1alpha1.FirewallObject) bool) []reconcile.Request {
	var l v1alpha1.FirewallObjectList
	if err := r.List(ctx, &l); err != nil {
		log.FromContext(ctx).Error(err, "cannot list FirewallObjects")
		return nil
	}
	var out []reconcile.Request
	for i := range l.Items {
		if want(&l.Items[i]) {
			out = append(out, reconcile.Request{NamespacedName: types.NamespacedName{Name: l.Items[i].Name}})
		}
	}
	return out
}

func (r *Reconciler) dependents(kind string) handler.MapFunc {
	return func(ctx context.Context, _ client.Object) []reconcile.Request {
		return r.requests(ctx, func(o *v1alpha1.FirewallObject) bool {
			return slices.ContainsFunc(watched(o), func(w client.Object) bool { return kindOf(w) == kind })
		})
	}
}

func (r *Reconciler) rivals(ctx context.Context, obj client.Object) []reconcile.Request {
	target := obj.(*v1alpha1.FirewallObject).Target()
	return r.requests(ctx, func(o *v1alpha1.FirewallObject) bool { return o.Target() == target })
}

// owner returns the oldest FirewallObject for an object on the firewall. Only
// that one may change it, or two would overwrite each other forever.
func (r *Reconciler) owner(ctx context.Context, o *v1alpha1.FirewallObject) (string, error) {
	var l v1alpha1.FirewallObjectList
	if err := r.List(ctx, &l); err != nil {
		return "", err
	}
	first := o
	for i := range l.Items {
		x := &l.Items[i]
		if x.Target() != o.Target() {
			continue
		}
		if d := x.CreationTimestamp.Compare(first.CreationTimestamp.Time); d < 0 || d == 0 && x.Name < first.Name {
			first = x
		}
	}
	return first.Name, nil
}

// Reconcile brings the object on the firewall up to date.
func (r *Reconciler) Reconcile(ctx context.Context, req reconcile.Request) (reconcile.Result, error) {
	o := &v1alpha1.FirewallObject{}
	if err := r.Get(ctx, req.NamespacedName, o); err != nil {
		return reconcile.Result{}, client.IgnoreNotFound(err)
	}
	if !o.DeletionTimestamp.IsZero() {
		return r.remove(ctx, o)
	}
	before := o.DeepCopy()
	wait, err := r.sync(ctx, o)
	if err != nil {
		log.FromContext(ctx).Info("not in step", "reason", reasonOf(err), "message", err.Error())
		r.condition(o, metav1.ConditionFalse, reasonOf(err), err.Error())
		wait = retry
	}
	o.Status.ObjectName = o.Target()
	if !equality.Semantic.DeepEqual(before.Status, o.Status) {
		if err := r.Status().Patch(ctx, o, client.MergeFrom(before)); err != nil {
			return reconcile.Result{}, client.IgnoreNotFound(err)
		}
	}
	return reconcile.Result{RequeueAfter: wait}, nil
}

func (r *Reconciler) condition(o *v1alpha1.FirewallObject, s metav1.ConditionStatus, reason, message string) {
	if len(message) > 1000 {
		message = strings.ToValidUTF8(message[:1000], "")
	}
	meta.SetStatusCondition(&o.Status.Conditions, metav1.Condition{Type: "Ready", Status: s, Reason: reason, Message: message, ObservedGeneration: o.Generation})
}

// sync returns when to look again.
func (r *Reconciler) sync(ctx context.Context, o *v1alpha1.FirewallObject) (time.Duration, error) {
	name, err := r.owner(ctx, o)
	if err != nil {
		return 0, err
	}
	if name != o.Name {
		o.Status.Ranges, o.Status.Entries, o.Status.Updated = 0, nil, nil
		return 0, failed(reasonTaken, "The FirewallObject %s already fills %s", name, o.Target())
	}
	for _, k := range watched(o) {
		if err := r.watch(k); err != nil {
			return 0, err
		}
	}
	f, err := resolve(ctx, r, o)
	if err != nil {
		return 0, err
	}
	// Before anything is sent, so that deleting always empties the object.
	if !controllerutil.ContainsFinalizer(o, finalizer) {
		p := client.MergeFromWithOptions(o.DeepCopy(), client.MergeFromWithOptimisticLock{})
		controllerutil.AddFinalizer(o, finalizer)
		status := o.Status.DeepCopy()
		if err := r.Patch(ctx, o, p); err != nil {
			return 0, fmt.Errorf("adding the finalizer: %w", err)
		}
		o.Status = *status
	}

	want, ttl, target := f.entries(), o.Spec.ExpireAfterMinutes, o.Target()
	now, last := r.now(), r.sent[target]
	period := look
	if ttl > 0 {
		period = min(period, time.Duration(ttl)*time.Minute/3)
	}
	changed := last.at.IsZero() || last.ttl != ttl || !slices.Equal(last.entries, want)
	if changed && now.Sub(last.at) < gather {
		return gather - now.Sub(last.at), nil
	}
	// Events that change nothing should not cost the firewall anything.
	if !changed && now.Sub(last.verified) < period {
		r.report(o, want, f.names)
		return period - now.Sub(last.verified), nil
	}
	if p, ok := r.failed[target]; ok && now.Sub(p.at) < pause {
		return 0, p.err
	}
	same, all, err := r.Firewall.holds(ctx, target, want)
	if err != nil {
		return 0, r.fail(target, err)
	}
	// Every change is a line in the audit record of the firewall, so only send
	// what it needs.
	renew := ttl != last.ttl || ttl > 0 && now.Sub(last.at) >= time.Duration(ttl)*time.Minute/3
	if !same || renew || changed && !all {
		if err := r.Firewall.replace(ctx, target, want, ttl); err != nil {
			return 0, r.fail(target, err)
		}
		log.FromContext(ctx).Info("updated the firewall", "object", target, "ranges", len(want))
		last.at = now
		o.Status.Updated = &metav1.Time{Time: now}
	} else if last.at.IsZero() {
		last.at = now
	}
	last.entries, last.ttl, last.verified = want, ttl, now
	r.sent[target] = last
	delete(r.failed, target)
	r.report(o, want, f.names)
	return period, nil
}

// fail forgets what the firewall has, because that is no longer known.
func (r *Reconciler) fail(target string, err error) error {
	delete(r.sent, target)
	r.failed[target] = problem{err, r.now()}
	return err
}

func (r *Reconciler) report(o *v1alpha1.FirewallObject, want, names []string) {
	o.Status.Ranges = len(want)
	o.Status.Entries = slices.Clone(want[:min(len(want), maxEntries)])
	message := "The firewall has the current addresses"
	if len(want) == 0 {
		message = "Nothing matches the sources, so the object on the firewall is empty"
	}
	r.condition(o, metav1.ConditionTrue, reasonSynced, message+leftOut(names))
}

// remove empties the object on the firewall before the resource goes away.
func (r *Reconciler) remove(ctx context.Context, o *v1alpha1.FirewallObject) (reconcile.Result, error) {
	if !controllerutil.ContainsFinalizer(o, finalizer) {
		return reconcile.Result{}, nil
	}
	target := o.Target()
	if err := r.Firewall.replace(ctx, target, []string{}, 0); err != nil && reasonOf(err) != reasonMissing && reasonOf(err) != reasonNotDynamic {
		before := o.DeepCopy()
		log.FromContext(ctx).Info("cannot empty the object yet", "reason", reasonOf(err), "message", err.Error())
		r.condition(o, metav1.ConditionFalse, reasonOf(err), "Cannot empty the object on the firewall before deleting: "+err.Error())
		if !equality.Semantic.DeepEqual(before.Status, o.Status) {
			if err := r.Status().Patch(ctx, o, client.MergeFrom(before)); err != nil {
				return reconcile.Result{}, client.IgnoreNotFound(err)
			}
		}
		return reconcile.Result{RequeueAfter: retry}, nil
	}
	delete(r.sent, target)
	delete(r.failed, target)
	p := client.MergeFromWithOptions(o.DeepCopy(), client.MergeFromWithOptimisticLock{})
	controllerutil.RemoveFinalizer(o, finalizer)
	err := r.Patch(ctx, o, p)
	if apierrors.IsNotFound(err) {
		err = nil
	}
	return reconcile.Result{}, err
}
