// Command kvguard-operator runs in a Kubernetes cluster and keeps dynamic address
// objects on the firewall equal to addresses in that cluster. It also tells the firewall
// about services, so that its reverse proxy and load balancer can use them.
package main

import (
	"flag"
	"log/slog"
	"os"
	"strings"

	"github.com/go-logr/logr"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"github.com/azrtydxb/Kuvryn-Guard/operator/controller"
	"github.com/azrtydxb/Kuvryn-Guard/operator/v1alpha1"
)

var version = "development"

func main() {
	dir := flag.String("firewall", "/etc/kvguard-operator", "directory with url, token and optionally ca.crt and server-name")
	health := flag.String("health", ":8081", "address of the health checks")
	class := flag.String("class", "kuvryn-guard", "Ingress class that the firewall answers for")
	namespaces := flag.String("namespaces", "", "namespaces whose services the firewall hears about, with commas in between. Empty means all")
	flag.Parse()
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	ctrl.SetLogger(logr.FromSlogHandler(logger.Handler()))
	if err := run(*dir, *health, *class, strings.FieldsFunc(*namespaces, func(r rune) bool { return r == ',' || r == ' ' })); err != nil {
		logger.Error("stopped", "error", err)
		os.Exit(1)
	}
}

func run(dir, health, class string, namespaces []string) error {
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		return err
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		return err
	}
	conf, err := ctrl.GetConfig()
	if err != nil {
		return err
	}
	mgr, err := ctrl.NewManager(conf, ctrl.Options{
		Scheme:                 scheme,
		Metrics:                server.Options{BindAddress: "0"},
		HealthProbeBindAddress: health,
		Cache:                  cache.Options{DefaultTransform: controller.Trim},
	})
	if err != nil {
		return err
	}
	if err := (&controller.Reconciler{Client: mgr.GetClient(), Firewall: &controller.Firewall{Dir: dir}}).Setup(mgr); err != nil {
		return err
	}
	services := &controller.Publisher{Client: mgr.GetClient(), Secrets: mgr.GetAPIReader(), Firewall: &controller.Firewall{Dir: dir}, Class: class, Namespaces: namespaces, Version: version,
		Events: mgr.GetEventRecorderFor("kvguard-operator")}
	if err := services.Setup(mgr); err != nil {
		return err
	}
	if err := mgr.AddHealthzCheck("ping", healthz.Ping); err != nil {
		return err
	}
	slog.Info("starting", "version", version)
	return mgr.Start(ctrl.SetupSignalHandler())
}
