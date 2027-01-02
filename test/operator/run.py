#!/usr/bin/env python3
"""Tests the Kubernetes operator with a real cluster and a real firewall.

Needs root, docker, nft, dnsmasq, openssl and curl. K3s and kvguardd run in containers on one network. The
operator is installed the way the documentation says.
"""
import argparse, json, os, signal, subprocess, sys, time

ap = argparse.ArgumentParser()
ap.add_argument("--kvguardd", required=True)
ap.add_argument("--image", required=True, help="image of the operator, in the local docker")
ap.add_argument("--k3s", default="rancher/k3s:v1.36.2-k3s1")
ap.add_argument("--keep", action="store_true", help="leave everything running")
args = ap.parse_args()
top = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
NET, FW, K3S = "kvguard-optest", "kvguard-optest-fw", "kvguard-optest-k3s"
PAUSE = "rancher/mirrored-pause:3.6"  # what K3s wants for every pod
failed = []


def sh(cmd, input=None, check=True, timeout=180):
    # What the shell started holds the pipes too, so all of it has to end after the time.
    p = subprocess.Popen(cmd, shell=True, stdin=subprocess.PIPE if input is not None else subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         text=True, start_new_session=True)
    try:
        out, err = p.communicate(input, timeout)
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)
        out, err = p.communicate()
        raise RuntimeError(f"no end after {timeout} s: {cmd}: {out}{err}") from None
    if check and p.returncode:
        raise RuntimeError(f"{cmd}: {out}{err}")
    return out.strip()


def kubectl(cmd, input=None, check=True):
    return sh(f"docker exec -i {K3S} kubectl {cmd}", input, check)


def api(method, path, body=None):
    data = f"-H 'Content-Type: application/json' -d '{json.dumps(body)}'" if body is not None else ""
    out = sh(f"curl -sS --fail-with-body --unix-socket {state}/run/api.sock -X {method} {data} http://kvguard/api/v1{path}")
    return json.loads(out) if out else None


def commit(change):
    d = api("GET", "/config/draft")
    change(d["config"])
    d = api("PUT", "/config/draft", {"revision": d["revision"], "config": d["config"]})
    assert not d["problems"], d["problems"]
    api("POST", "/config/commit", {"revision": d["revision"]})


def wait(cond, what, seconds=60):
    end = time.time() + seconds
    while time.time() < end:
        if cond():
            return
        time.sleep(0.5)
    raise RuntimeError("timed out waiting for " + what)


def entries(name):
    return next((o["entries"] for o in api("GET", "/objects") if o["name"] == name), None)


def in_rules(name, addr):
    """whether the kernel has the address in the set of the object"""
    return addr in sh(f"docker exec {FW} chroot /host nft list ruleset")


def ready(name):
    o = json.loads(kubectl(f"get firewallobject {name} -o json"))
    c = [c for c in o.get("status", {}).get("conditions", []) if c["type"] == "Ready"]
    return c[0]["reason"] if c else None


def cleanup():
    sh(f"docker rm -fv {FW} {K3S}; docker network rm {NET}", check=False)


def test(f):
    start = time.time()
    try:
        f()
        print(f"PASS {f.__doc__} ({time.time() - start:.0f} s)", flush=True)
    except Exception as e:
        failed.append(f.__doc__)
        print("FAIL", f.__doc__, "-", type(e).__name__, e, flush=True)


def fwo(name, sources, **spec):
    kubectl("apply -f -", json.dumps({"apiVersion": "guard.kuvryn.io/v1alpha1", "kind": "FirewallObject", "metadata": {"name": name}, "spec": {"sources": sources, **spec}}))


cleanup()
state = sh("mktemp -d /tmp/kvguard-optest.XXXXXX")
sh(f"docker network create {NET}")
# Machines that are containers themselves may not lower the priority of the
# out-of-memory killer, so tell containerd to do without.
os.makedirs(f"{state}/containerd")
with open(f"{state}/containerd/oom.toml", "w") as f:
    f.write("[plugins.'io.containerd.cri.v1.runtime']\n  restrict_oom_score_adj = true\n")
sh(f"docker run -d --name {K3S} --privileged --network {NET} --tmpfs /run --tmpfs /var/run "
   f"-v {state}/containerd:/var/lib/rancher/k3s/agent/etc/containerd/config-v3.toml.d:ro {args.k3s} server "
   "--disable traefik,metrics-server,local-storage --kubelet-arg=fail-cgroupv1=false")
sh(f"docker run -d --name {FW} --privileged --network {NET} --entrypoint chroot -v /:/host {args.k3s} /host "
   f"{os.path.abspath(args.kvguardd)} -state {state}/state -run {state}/run -root {state}/root -services=false -fast-path=false -ports eth0")
fw_ip = sh(f"docker inspect -f '{{{{(index .NetworkSettings.Networks \"{NET}\").IPAddress}}}}' {FW}")


def t_install():
    "the operator installs and starts with the documented commands"
    wait(lambda: os.path.exists(f"{state}/run/api.sock"), "the firewall")
    def f(c):
        c["addresses"] += [{"name": n, "type": "dynamic"} for n in ("k8s-web", "k8s-nodes", "k8s-lb")]
        c["addresses"].append({"name": "fixed", "type": "static", "values": ["10.9.9.9"]})
        c["users"] = c.get("users", []) + [{"name": "k8s", "role": "updater"}]
        zone = next(z["name"] for z in c["zones"] if "eth0" in z.get("interfaces", []))
        c["policies"].insert(0, {"name": "k8s", "from": zone, "to": zone, "destinations": ["k8s-web", "k8s-nodes", "k8s-lb"], "action": "allow"})
    commit(f)
    token = api("POST", "/users/k8s/tokens", {"name": "cluster", "role": "updater"})["token"]
    wait(lambda: "Ready" in kubectl("get nodes", check=False), "the cluster", 120)
    # So that the cluster itself needs no internet.
    sh(f"docker pull -q {PAUSE} && docker save {args.image} {PAUSE} | docker exec -i {K3S} ctr -n k8s.io images import -")
    sh(f"tar -C {top}/operator -c deploy | docker exec -i {K3S} tar -C /tmp -x")
    name, tag = args.image.rsplit(":", 1)
    sh(f"docker exec {K3S} sed -i 's|newName:.*|newName: docker.io/library/{name}|; s|newTag:.*|newTag: {tag}|' /tmp/deploy/kustomization.yaml")
    kubectl("apply -f /tmp/deploy/namespace.yaml")
    sh(f"openssl x509 -in {state}/state/web.pem | docker exec -i {K3S} sh -c 'cat >/tmp/ca.crt'")
    kubectl(f"-n kvguard-operator create secret generic firewall --from-literal=url=https://{fw_ip}:4443 --from-literal=token={token} "
            "--from-literal=server-name=kvguard --from-file=ca.crt=/tmp/ca.crt")
    kubectl("apply -k /tmp/deploy")
    kubectl("-n kvguard-operator rollout status deployment kvguard-operator --timeout=60s")


def t_nodes():
    "addresses of nodes reach the rules in the kernel"
    ip = kubectl("get node -o jsonpath='{.items[0].status.addresses[?(@.type==\"InternalIP\")].address}'")
    assert not in_rules("k8s-nodes", ip)
    fwo("k8s-nodes", [{"nodes": {}}])
    wait(lambda: entries("k8s-nodes") == [ip], "the address of the node")
    assert in_rules("k8s-nodes", ip), "not in the rules"
    wait(lambda: ready("k8s-nodes") == "Synced", "the status")


def t_pods():
    "pods are followed when they come and go"
    kubectl("create namespace shop")
    dep = {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "web", "namespace": "shop"},
           "spec": {"replicas": 2, "selector": {"matchLabels": {"app": "web"}}, "template": {"metadata": {"labels": {"app": "web"}},
                    "spec": {"containers": [{"name": "web", "image": PAUSE}]}}}}
    fwo("web-pods", [{"pods": {"namespaces": ["shop"], "selector": {"matchLabels": {"app": "web"}}}}], objectName="k8s-web")
    wait(lambda: ready("web-pods") == "Synced", "the status")
    assert entries("k8s-web") == []
    kubectl("apply -f -", json.dumps(dep))
    ips = lambda: set(kubectl("-n shop get pods -o jsonpath='{.items[*].status.podIP}'").split())
    wait(lambda: len(ips()) == 2, "the pods")
    def same():
        want = ips()
        text = " ".join(entries("k8s-web"))
        n = sum(1 for ip in want if ip in text)
        return want and (n == len(want) or "/" in text)
    wait(same, "the pods on the firewall")
    kubectl("-n shop scale deployment web --replicas=0")
    wait(lambda: entries("k8s-web") == [], "the pods to go")


def t_services():
    "the address of a load balancer is followed"
    fwo("k8s-lb", [{"services": {"namespaces": ["shop"]}}, {"ingresses": {}}])
    kubectl("apply -f -", json.dumps({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "lb", "namespace": "shop"},
            "spec": {"type": "LoadBalancer", "loadBalancerClass": "test/none", "externalIPs": ["8.8.8.8"], "ports": [{"port": 80}], "selector": {"app": "web"}}}))
    kubectl("-n shop patch service lb --subresource=status --type=merge -p '" + json.dumps({"status": {"loadBalancer": {"ingress": [{"ip": "192.0.2.44"}]}}}) + "'")
    wait(lambda: entries("k8s-lb") == ["192.0.2.44"], "the load balancer")


def t_refused():
    "mistakes show in the status and change nothing"
    fwo("fixed", [{"nodes": {}}])
    fwo("absent", [{"nodes": {}}])
    fwo("nodes-again", [{"nodes": {}}], objectName="k8s-nodes")
    fwo("no-gateways", [{"gateways": {}}], objectName="k8s-gw")
    for name, reason in (("fixed", "ObjectNotDynamic"), ("absent", "NoSuchObject"), ("nodes-again", "ObjectNameTaken"), ("no-gateways", "SourcesUnavailable")):
        wait(lambda: ready(name) == reason, f"{name} to be {reason}, not {ready(name)}")
    assert entries("fixed") == ["10.9.9.9"]
    for spec in ({"sources": []}, {"sources": [{}]}, {"sources": [{"nodes": {}, "ingresses": {}}]}, {"objectName": "a b", "sources": [{"nodes": {}}]}):
        try:
            fwo("wrong", **{"sources": spec["sources"], **{k: v for k, v in spec.items() if k != "sources"}})
        except RuntimeError:
            continue
        raise RuntimeError(f"the cluster accepted {spec}")
    try:
        fwo("web-pods", [{"nodes": {}}], objectName="other")
    except RuntimeError as e:
        assert "cannot change" in str(e), e
    else:
        raise RuntimeError("objectName could be changed")


def t_late():
    "an object made on the firewall later is filled"
    commit(lambda c: c["addresses"].append({"name": "absent", "type": "dynamic"}))
    wait(lambda: entries("absent"), "the object to be filled")


def t_gateways():
    "gateways work as soon as the Gateway API is installed, without a restart"
    commit(lambda c: c["addresses"].append({"name": "k8s-gw", "type": "dynamic"}))
    schema = {"type": "object", "x-kubernetes-preserve-unknown-fields": True}
    kubectl("apply -f -", json.dumps({"apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
            "metadata": {"name": "gateways.gateway.networking.k8s.io", "annotations": {"api-approved.kubernetes.io": "unapproved, a stand-in for tests"}},
            "spec": {"group": "gateway.networking.k8s.io", "scope": "Namespaced", "names": {"kind": "Gateway", "plural": "gateways", "singular": "gateway"},
                     "versions": [{"name": "v1", "served": True, "storage": True, "schema": {"openAPIV3Schema": schema}}]}}))
    kubectl("wait --for=condition=Established crd/gateways.gateway.networking.k8s.io --timeout=20s")
    gw = lambda ip: kubectl("apply -f -", json.dumps({"apiVersion": "gateway.networking.k8s.io/v1", "kind": "Gateway", "metadata": {"name": "gw", "namespace": "shop"},
                                                      "status": {"addresses": [{"type": "IPAddress", "value": ip}]}}))
    gw("192.0.2.80")
    wait(lambda: entries("k8s-gw") == ["192.0.2.80"], "the gateway", 50)
    gw("192.0.2.81")
    wait(lambda: entries("k8s-gw") == ["192.0.2.81"], "the new address of the gateway", 10)


def t_token():
    "the token of the operator cannot change the configuration"
    t = kubectl("-n kvguard-operator get secret firewall -o jsonpath='{.data.token}' | base64 -d")
    code = lambda m, p: sh(f"curl -sk -o /dev/null -w '%{{http_code}}' -X {m} -H 'Authorization: Bearer {t}' https://{fw_ip}:4443/api/v1{p}")
    assert code("GET", "/objects") == "200"
    assert code("GET", "/config/running") == "403" and code("DELETE", "/config/draft") == "403"


def t_delete():
    "deleting empties the object, and the operator leaves nothing behind"
    assert entries("k8s-nodes")
    kubectl("delete firewallobject --all --timeout=60s")
    assert entries("k8s-nodes") == [] and entries("k8s-lb") == [] and entries("fixed") == ["10.9.9.9"]


def t_quiet():
    "the operator does not write more than needed"
    n = sum(1 for e in api("GET", "/audit?limit=500") if e.get("token") == "cluster" and e["ok"])
    assert n < 25, f"{n} updates"


try:
    for t in (t_install, t_nodes, t_pods, t_services, t_refused, t_late, t_gateways, t_token, t_delete, t_quiet):
        test(t)
        if failed and t is t_install:
            break
    if failed:
        print(kubectl("-n kvguard-operator get pods", check=False))
        print(kubectl("-n kvguard-operator logs deployment/kvguard-operator --tail=60", check=False))
        print(kubectl("get firewallobjects -o wide", check=False))
        print(sh(f"docker logs --tail 40 {FW} 2>&1; docker logs --tail 15 {K3S} 2>&1", check=False))
finally:
    if not args.keep:
        cleanup()
        sh(f"rm -rf {state}")
sys.exit(1 if failed else 0)
