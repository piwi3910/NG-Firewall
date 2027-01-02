# Your Kubernetes clusters

The operator runs in your own Kubernetes cluster and tells the firewall what is there. Everything follows the
cluster without a commit:

- **[Load balancers](#services-behind-a-load-balancer)** get the pods of a service as their servers.
- **[Websites](#ingresses-as-websites)** come from the Ingresses and HTTPRoutes of the cluster, with its certificates.
- **[Address objects](#address-objects)** hold its nodes, pods, services, ingresses and gateways, for rules, NAT and routes.

The small Kubernetes on the firewall itself needs no operator. A load balancer can use its
[containers](#containers-on-the-firewall) directly.

## Install

**1. On the firewall**, add the cluster, with the zone of its nodes and a user for its operator. Each cluster needs its own.

=== "Web interface"

    1. **Apps and modules › Kubernetes clusters**: **Add cluster**. Choose the zone, and add a user with the role **Updater** from the same menu.
    2. Commit, and click **Connect** next to the cluster. It makes a token and shows the command that tells the cluster about the firewall.

    ![The cluster](images/gui/kubernetes/kubernetes-clusters=home.png)

=== "Command line"

    ```
    fw# set user k8s role updater
    fw# set kubernetes-cluster home zone inside user k8s
    fw# commit
    fw# exit
    fw> token add k8s home-cluster updater
    ```

The zone in which the cluster is needs the access `api`, or `https` for the web interface as well.
The role `updater` fills dynamic objects and clusters and nothing else. It covers **every** dynamic object, also those
that other things fill, but only the clusters that name this user or none.

**2. In the cluster**, run the command that **Connect** shows. It tells the operator where the firewall is and
which of its clusters this one is, and installs the operator in the version of the firewall. Run its last line again
with the new version after an update of the firewall.

By hand, it goes as follows. The firewall starts with a certificate it made itself, for
the name `kvguard`. Copy it as `ca.crt` with this command on the firewall:
`openssl x509 -in /var/lib/kvguard/web.pem`. With a certificate that computers
trust already, leave out `ca.crt` and `server-name`.

```
kubectl create namespace kvguard-operator
kubectl -n kvguard-operator create secret generic firewall \
  --from-literal=url=https://192.168.1.1:4443 \
  --from-literal=token=... --from-literal=cluster=home \
  --from-file=ca.crt=ca.crt --from-literal=server-name=kvguard
kubectl apply -f https://github.com/azrtydxb/Kuvryn-Guard/releases/latest/download/kvguard-operator.yaml
```

Use the address with the [port of the API](install.md#port-of-the-web-interface-and-api). Port 443 only works while nothing is published on it.

The image is `ghcr.io/azrtydxb/kvguard-operator`, for amd64 and arm64, with a tag for each version of the firewall.

A changed secret is used within a minute or two, without a restart. Then the firewall lists the services:

=== "Web interface"

    ![A cluster with its services and websites](images/gui/kubernetes/kubernetes-clusters.png)

=== "Command line"

    ```
    fw> show kubernetes
    ```

### Build the image yourself

For a cluster without internet, or with changes of your own. Build it from the
[repository](https://github.com/azrtydxb/Kuvryn-Guard) and put it where the cluster can fetch it:

```
docker build -f operator/Dockerfile -t registry.example.com/kvguard-operator:1 .
docker push registry.example.com/kvguard-operator:1
```

Set that place in `operator/deploy/kustomization.yaml`, and use this in place of `kubectl apply -f`:

```
kubectl apply -k operator/deploy
```

## Services behind a load balancer

A load balancer that follows a service has its ready pods as servers, while they come, go and move. Policies,
[reverse proxies](published-services.md) and the web firewall use it like any other load balancer.

=== "Web interface"

    **Policies and objects › Load balancer**: **Add load balancer**. Choose the cluster at **Server source**, then the service and its port.

    ![A load balancer that follows a service](images/gui/kubernetes/server-pools=shop.png)

=== "Command line"

    ```
    fw# set server-pool shop kubernetes cluster home namespace shop service web port http
    ```

| `reach` | How the firewall gets there |
| --- | --- |
| `node-port` | To the nodes on which ready pods run. The service needs the type `NodePort` or `LoadBalancer` |
| `load-balancer` | To the address that the cluster gave the service |
| `pod` | Straight to the pods. The firewall needs a route to them, such as over [BGP](routing.md) |

Without it, the firewall takes the first of these that the service has.

## Containers on the firewall

A load balancer can also follow a [container](containers.md) or [virtual machine](virtual-machines.md) on the firewall
itself. It keeps working when that gets another address.

=== "Web interface"

    **Policies and objects › Load balancer**: choose **Container or VM on this firewall** at **Server source**.

=== "Command line"

    ```
    fw# set interface br0 type bridge mode static address 192.168.70.1/24
    fw# set container wiki image example.com/wiki:1 interface br0 address 192.168.70.10
    fw# set server-pool wiki kubernetes container wiki port 8080
    ```

## Ingresses as websites

The firewall can answer for the Ingresses and HTTPRoutes of a cluster. You say once which host names the cluster
may use and who may visit them. After that, the people who work with the cluster publish websites themselves.

=== "Web interface"

    1. **Policies and objects › Reverse proxy**: **Add reverse proxy**. Choose the cluster at **Kubernetes Ingress source** instead of a load balancer, and enter the host names it may use.
    2. **Policies and objects › Policies**: **Add policy** from the zone of the visitors, with the part **Reverse proxy** and this one chosen. The web firewall and the sign-in of the policy count for all these websites.

    ![A reverse proxy for a cluster](images/gui/kubernetes/reverse-proxy=cluster.png)

=== "Command line"

    ```
    fw# set acme accept-terms
    fw# set certificate apps domain apps.example.com challenge http zone outside
    fw# set reverse-proxy cluster cluster home cluster-certificates certificate apps host-name *.apps.example.com redirect-http
    fw# set policy cluster-websites from outside service https action allow send-to reverse-proxy cluster
    fw# set policy cluster-websites web-firewall mode detect
    ```

The other settings of the reverse proxy, such as routes, headers, limits and HTTP/3, count for every website of the
cluster. A cache is divided among them. **TLS passthrough** needs a [load balancer that follows the
service](#services-behind-a-load-balancer) instead, because Ingresses also choose by path.

In the cluster, an Ingress names the class `kuvryn-guard`:

```yaml
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: shop
  namespace: shop
spec:
  ingressClassName: kuvryn-guard
  tls:
    - hosts: [shop.apps.example.com]
      secretName: shop-tls
  rules:
    - host: shop.apps.example.com
      http:
        paths:
          - path: /
            pathType: Prefix
            backend: { service: { name: web, port: { name: http } } }
```

For the Gateway API, run `kubectl apply -f https://raw.githubusercontent.com/azrtydxb/Kuvryn-Guard/main/operator/deploy/gateway-class.yaml`
and use the GatewayClass `kuvryn-guard`. The
address at which visitors find the firewall is in the status of the Ingress or Gateway, unless the internet provider
hands it out.

**Certificates.** With `cluster-certificates`, visitors see the certificate that the Ingress or Gateway names, such as
one of cert-manager. The operator may not read secrets until you also run
`kubectl apply -f https://raw.githubusercontent.com/azrtydxb/Kuvryn-Guard/main/operator/deploy/certificates.yaml`,
because Kubernetes can't limit that right to certificates. Names without one get the certificate of the reverse proxy.

**What the firewall refuses.** A cluster never gets a host name outside the list, or one that something else
on the firewall answers to. It can't send visitors to the firewall itself or to addresses of other zones. The reason is
in an event of the Ingress, in the status of an HTTPRoute, and on the page of the cluster.

**Not possible yet.** Paths of the type `Exact`, and in HTTPRoutes: filters, weights, services of other namespaces,
and matches on headers, methods or queries. A service that speaks HTTPS itself needs the annotation
`guard.kuvryn.io/backend-protocol: HTTPS`.

## Address objects

Make the objects on the firewall first. The operator never does, so the firewall decides which exist.

=== "Web interface"

    **Policies and objects › Address objects**: **Add address object** of the type **Dynamic** for each.

    ![A dynamic object](images/gui/kubernetes/addresses+k8s-web.png)

=== "Command line"

    ```
    fw# set address k8s-web type dynamic
    fw# set address k8s-nodes type dynamic
    fw# commit
    ```

Then say in the cluster what belongs in them:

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

- **The cluster or the operator is down:** the last servers and addresses stay in force. For address objects,
  with `expireAfterMinutes` the object empties itself instead. That is safer in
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
