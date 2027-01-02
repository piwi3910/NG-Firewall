#!/bin/bash
# Restarts a container in a real Kubernetes, and no other. Needs docker.
#   test/watchdog/container.sh
set -euo pipefail
cd "$(dirname "$0")/../.."
CGO_ENABLED=0 go test -c -o build/platform.test ./internal/platform
pause=rancher/mirrored-pause:3.6
docker pull -q $pause >/dev/null
# See test/operator/run.py for the out-of-memory setting and for older kinds of control groups.
mkdir -p build/containerd
printf "[plugins.'io.containerd.cri.v1.runtime']\n  restrict_oom_score_adj = true\n" >build/containerd/oom.toml
c=$(docker run -d --privileged --tmpfs /run --tmpfs /var/run -v "$PWD/build/containerd:/var/lib/rancher/k3s/agent/etc/containerd/config-v3.toml.d:ro" rancher/k3s:${K3S:-v1.36.8-k3s1} server --kubelet-arg=fail-cgroupv1=false --disable traefik,servicelb,metrics-server,local-storage,coredns --disable-network-policy --disable-helm-controller --flannel-backend host-gw --write-kubeconfig-mode 644 --pause-image $pause)
trap 'docker rm -fv "$c" >/dev/null; rm -rf build/kube.yaml build/containerd' EXIT
k() { docker exec -i "$c" kubectl "$@"; }
for _ in $(seq 60); do k get serviceaccount default >/dev/null 2>&1 && break; sleep 1; done
docker save $pause | docker exec -i "$c" ctr images import - >/dev/null
for app in web other; do
	k apply -f - <<YAML
apiVersion: apps/v1
kind: Deployment
metadata: { name: $app }
spec:
  selector: { matchLabels: { app.kubernetes.io/name: $app } }
  template:
    metadata: { labels: { app.kubernetes.io/name: $app } }
    spec: { terminationGracePeriodSeconds: 1, containers: [{ name: main, image: "$pause", imagePullPolicy: Never }] }
YAML
done
k rollout status deployment/web --timeout=40s || { k get events | tail -8; k describe node | grep -A8 Taints; exit 1; }
k rollout status deployment/other --timeout=90s
at=$(docker inspect -f '{{.NetworkSettings.Networks.bridge.IPAddress}}' "$c")
docker exec "$c" cat /etc/rancher/k3s/k3s.yaml | sed "s/127.0.0.1/$at/" >build/kube.yaml
KVGUARD_KUBECONFIG=$PWD/build/kube.yaml build/platform.test -test.run TestRestartLive -test.v
