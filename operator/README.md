# Kubernetes operator

Runs in your own Kubernetes cluster and tells the firewall what is there: services with their
pods for load balancers, Ingresses and HTTPRoutes for the reverse proxy, and addresses for dynamic address objects. How to install and use it is in
[docs/kubernetes.md](../docs/kubernetes.md).

## Development

It is a Go module of its own, so that the firewall does not depend on the
Kubernetes libraries. After changing `v1alpha1/types.go`, run `make generate`.
`make test` runs the unit tests, and `sudo make operator-test` tries it in a real
K3s with a real firewall.

Each release publishes the image that this test used as `ghcr.io/azrtydxb/kvguard-operator`
(`publish.sh`), and `kvguard-operator.yaml`, which installs it, among the files of the release.
