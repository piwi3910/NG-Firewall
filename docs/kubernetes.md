# Objects from a Kubernetes cluster

The operator runs in your own Kubernetes cluster and keeps dynamic address objects on the
firewall equal to addresses in that cluster: nodes, pods, services, ingresses
and gateways. Rules, NAT and routes on the firewall use those objects by name
and follow the cluster without a commit.

It is not for the small Kubernetes that runs on the firewall itself.

## Install

**1. On the firewall**, make the objects and a user that can fill them. The
operator never makes objects itself, so the firewall decides which exist.

=== "Web interface"

    1. **Policies and objects › Address objects**: **Add address object** of the type **Dynamic** for each.
    2. **Users and devices › Users and groups**: **Add user** with the role **Updater**, and commit.
    3. Make a token for this user with the command line. The web interface makes tokens for the user who is signed in.

    ![A dynamic object](images/gui/kubernetes/addresses+k8s-web.png)

    ![The user for the operator](images/gui/kubernetes/users+k8s.png)

=== "Command line"

    ```
    fw# set address k8s-web type dynamic
    fw# set address k8s-nodes type dynamic
    fw# set user k8s role updater
    fw# commit
    fw# exit
    fw> token add k8s home-cluster updater
    ```

The zone in which the cluster is needs access to the web interface (`https`).
The role `updater` reads and changes dynamic objects and nothing else, but it
covers **every** dynamic object, also those that other things fill.

**2. In the cluster**, build the image or take it from a
[build](https://github.com/azrtydxb/Kuvryn-Guard/actions), put it where the
cluster can fetch it, and set that place in `operator/deploy/kustomization.yaml` of the
[repository](https://github.com/azrtydxb/Kuvryn-Guard).

```
docker build -f operator/Dockerfile -t registry.example.com/kvguard-operator:0.1 .
docker push registry.example.com/kvguard-operator:0.1
```

Then say where the firewall is. It starts with a certificate it made itself, for
the name `kvguard`. Copy it as `ca.crt` with this command on the firewall:
`openssl x509 -in /var/lib/kvguard/web.pem`. With a certificate that computers
trust already, leave out `ca.crt` and `server-name`.

```
kubectl apply -f operator/deploy/namespace.yaml
kubectl -n kvguard-operator create secret generic firewall \
  --from-literal=url=https://192.168.1.1:4443 \
  --from-literal=token=... \
  --from-file=ca.crt=ca.crt --from-literal=server-name=kvguard
kubectl apply -k operator/deploy
```

The operator needs the [port of the API](install.md#port-of-the-web-interface-and-api) in the address. One from before that port existed stops
at port 443 until you update it or add the port.

A changed secret is used within a minute or two, without a restart.

## Use

```yaml
apiVersion: guard.kuvryn.io/v1alpha1
kind: FirewallObject
metadata:
  name: web-shop
spec:
  objectName: k8s-web        # on the firewall. The name above if left out
  sources:                   # added together
    - services:              # what the load balancer gave out
        namespaces: [shop]
        selector: { matchLabels: { app: web } }
    - ingresses:
        namespaceSelector: { matchLabels: { team: shop } }
```

| Source | Addresses | `use` |
| --- | --- | --- |
| `nodes` | Nodes | `InternalIP` (default), `ExternalIP` |
| `pods` | Pods, or the nodes they run on | `PodIP` (default), `NodeIP` |
| `services` | Services | `LoadBalancer` (default), `ClusterIP` |
| `ingresses` | Where an ingress is published | |
| `gateways` | Gateways of the Gateway API | |

All but `nodes` take `namespaces`, `namespaceSelector` and `selector`. Nodes
take `selector`. Leaving them out means all.

**Which one for traffic that leaves the cluster?** Most clusters hide pods
behind the address of their node, so the firewall sees nodes. Then use `pods`
with `use: NodeIP`, and remember that other pods on those nodes match as well.
`PodIP` only helps when the firewall routes to the pod network.

`kubectl get firewallobjects -o wide` shows whether the firewall has the current
addresses, and if not, why.

## Good to know

- **The cluster or the operator is down:** the last addresses stay in force.
  With `expireAfterMinutes` the object empties itself instead. That is safer in
  a rule that allows, and the wrong choice in a rule that blocks.
- **Deleting** a FirewallObject empties the object on the firewall first. Delete
  them before the operator. If the firewall is gone for good, remove the
  finalizer `guard.kuvryn.io/empty-object`.
- **Several clusters** need an object each. Join them on the firewall in a group.
  Two operators that fill the same object overwrite each other.
- **Who can change rules this way:** FirewallObjects are not in a namespace, so
  only administrators of the cluster can make them. But whoever can make pods or
  services with the right labels decides what is in the object. Name namespaces
  in a source when not everybody in the cluster is trusted.
- `spec.externalIPs` of services is ignored, because anybody can write any
  address there. Load balancers that have only a host name are listed in the
  status. Use an object of the type `dns` for those.
- Changes go out together, at most every two seconds. Every five minutes the
  operator checks that the firewall still has the right addresses. Only real
  changes are written, and each is a line in `show audit`. With
  `expireAfterMinutes`, renewing adds a line three times in that period.
