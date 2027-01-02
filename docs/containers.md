# Containers and app catalogue

For whole systems such as Ubuntu or Windows, see [Virtual machines](virtual-machines.md).

Your own programs can run on the firewall as containers. Each is a device with its own address on a
bridge, and the zone of the bridge decides what it may do:

=== "Web interface"

    1. **Network › Interfaces**: **Add interface** with the type **Bridge**, and put it in a zone of its own.
    2. **Apps and modules › Containers**: **Add container**.

    ![A container](images/gui/containers/containers+web.png)

=== "Command line"

    ```
    fw# set interface apps type bridge mode static address 192.168.50.1/24
    fw# set zone apps interface apps
    fw# set container web image docker.io/library/nginx:1.29 interface apps address auto
    ```

`auto` takes a free address in the network of the bridge. If that network is a subnet in
[IPAM](address-plan.md), the address is noted there under the name of the container, and policies, DNS
and published services know it by that name. An address such as `192.168.50.10` works too.

With an IPv6 network on the bridge, a container has IPv6 too. `host-part ::10` fixes
the end of its address. An address object of the type `interface` with the same
`host-part` stands for it in policies, also after the provider changed the prefix.

What this needs in memory is described in [Modules](modules.md).

A container with a memory limit above 128 MB gets half of it as shared memory (`/dev/shm`), shared by its pod. What is
in there counts as memory of the container. Video recorders and databases need that: if Frigate stops
with `Bus error`, raise its memory limit.

## What an app cannot do

Everything you run here is treated as if it could be broken into: containers, apps of the catalogue, imported projects and
virtual machines. A mistake in one, or an attacker inside, must not stop the firewall or open it.

| An app that | Meets this |
| --- | --- |
| takes all memory or starts endless processes | All apps together never get the part that is reserved for the firewall: an eighth of the memory, 1 to 2 GB, and a quarter of the processes. A container without `memory-mb` may use half of the memory, and each pod 4096 processes. The kernel ends apps first, then modules such as intrusion prevention, never the firewall |
| keeps all processors busy | All containers together get as much processor time as the services of the firewall when both want it. Modules come before your containers |
| fills the disk | A tenth of the disk, 3 to 20 GB but at most a quarter, stays free for logs and settings. An app then gets "Disk quota exceeded". Outside its volumes, a container may write 5 GB. One that leaves Kubernetes itself no room there is stopped for 10 minutes and loses what it wrote there |
| opens endless connections | 10000 open connections and 500 new ones each second for each app, after the first 5000. What is over that is dropped and logged |
| wants the firewall itself | No web interface, SSH or API, also when its zone may use them. Kubernetes is never reachable. Root in a container is nobody on the firewall. With a [disk on a file share](storage.md) it is root, with only the rights to give files an owner and start as another user |
| wants another app | On a bridge without members a policy must allow it. The containers of one imported project, and of one app of the catalogue, reach each other without |
| poses as another device | Packets with another MAC or IP address than its own are dropped, as are its answers as DHCP server or IPv6 router |

When Kubernetes itself hangs for 5 minutes, the firewall restarts it. Your containers keep running meanwhile.

**Let apps reach each other**, such as Zigbee2MQTT and its broker Mosquitto, with a policy from their zone to the same zone:

=== "Web interface"

    **Policies**: **Add policy** with the zone of the apps as source and as destination, the address of the broker, and its service.

=== "Command line"

    ```
    fw# set address mosquitto value 192.168.50.20
    fw# set service mqtt protocol tcp port 1883
    fw# set policy apps-mqtt from apps to apps destination mosquitto service mqtt action allow
    ```

An app that manages the firewall, such as a monitor of its web interface, needs a policy to the zone `firewall` with the service `https`.

- On a bridge **with** members, and on a port, an app is a device like those next to it. They reach each other directly, without a policy.
  Use a bridge without members for anything that you don't fully trust.
- Between apps on a bridge without members only IPv4 works, also with a policy.

## Pods: containers that belong together

Some programs need a second one, such as a database. Put it in the same pod as a companion:

=== "Web interface"

    **Apps and modules › Containers**: open the container, and add the other one under **Sidecar containers**.

    ![A container with its database](images/gui/containers/containers+wiki.png)

=== "Command line"

    ```
    fw# set container wiki image docker.io/requarks/wiki:2 interface apps address auto wait-for 127.0.0.1:5432
    fw# set container wiki environment DB_HOST value 127.0.0.1
    fw# set container wiki companion db image docker.io/library/postgres:17 volume /var/lib/postgresql/data
    fw# set container wiki companion db environment POSTGRES_PASSWORD value "a long password"
    ```

- All containers of a pod share one address and reach each other at `127.0.0.1`. Let a database listen only
  there, if it can. Other devices then don't reach it, whatever the policies say.
- Companions start first. `wait-for` holds the main container back until the database answers.
- Each companion has settings, directories, a memory limit and updates of its own. Its data is kept apart
  from that of the main container, and follows when you rename either.
- A change of one part restarts the whole pod.
- **Once.** A companion with `once` is an init container: it prepares something and ends, and only then the next ones start.
- **Disks on a NAS.** `disk /downloads profile nas` keeps a directory on a [storage profile](storage.md#add-a-disk).
- **Shared volumes.** `shared-directory /data name data` keeps a directory for the whole pod. Companions that use the same
  name have the same files, all of it or only a `directory` in it, and `read-only` if you like.

### Files, commands and names

| Setting | What it does |
| --- | --- |
| `file /etc/app.conf text "..."` | A file that the program reads, up to 1 MB. It is hidden like a password, and a change restarts the pod |
| `command`, `argument`, `working-directory` | Another program than the image names, its arguments, and where it starts |
| `user`, `group` | Number of the user and group that run it |
| `read-only` | The program can only write to its volumes |
| `host db address 192.168.50.11` | A name that only this pod resolves |

In the web interface, they are under **More settings** of a container.

## Import Docker Compose, Kubernetes and Helm

<!-- pictures: set interface apps type bridge mode static address 192.168.50.1/24; set container blog image docker.io/library/wordpress:6 interface apps address 192.168.50.20 description "From a Helm chart, pod blog/blog, wordpress 24.1.0"; set container blog-mariadb image docker.io/library/mariadb:11 interface apps address 192.168.50.21 description "From a Helm chart, pod blog/blog-mariadb, wordpress 24.1.0" -->

Many programs come with a file for Docker Compose, a manifest for Kubernetes or a Helm chart. The firewall makes its own
settings of each: containers, server pools, policies and names, which you see in the draft and can change like all others.

=== "Web interface"

    1. **Apps and modules › Containers**: choose **Import project**, and then Docker Compose, Kubernetes manifest or Helm chart.
    2. Paste or choose the file, or name the chart. Select the **Allowed source zones**, which may use what it publishes.
    3. **Add to draft**, and commit.

    ![Import a project](images/gui/containers/containers!import-project.png)

=== "Command line"

    `app apply` reads files on your own computer, with `kvguard -connect`. `app chart` works everywhere:

    ```
    fw# app apply immich/docker-compose.yml from inside firewall-address
    fw# app apply wiki.yaml from inside certificate home
    fw# app chart oci://registry-1.docker.io/bitnamicharts/wordpress name blog from inside
    fw# app chart grafana repository https://grafana.github.io/helm-charts version 10.1.0 values grafana.yaml
    fw# commit
    fw# app remove blog
    ```

- **Where it is published.** With **Port mapping on the firewall address**, or `firewall-address`, devices use the address of
  the firewall and the port in the file. Without it, each service gets an address of its own. When a port is taken already,
  nothing changes and the firewall says by what.
- **The same again** updates what was made before: a newer image, another port. What you added to its policies stays, such as a
  sign-in. For Docker Compose and Helm, the name says what belongs together, so containers that are no longer there go too.
- **To remove it**, choose the bin in **Imported projects**, or `app remove` with its name. The web interface lists what goes
  and asks whether its volumes go too, like for [one container](virtual-machines.md#delete-one). On the command line, say `app remove blog delete-data`.

    ![Remove a project](images/gui/containers/containers!remove-blog.png)

- Nothing is changed when something is not possible here, and the firewall lists all of it.
- Images have to come from a registry that needs no password.

### Docker Compose

| In the file | On the firewall |
| --- | --- |
| `services` | A pod for each. Those that share a volume or a network, or wait until another has ended, are one pod |
| Names of services, `container_name`, aliases | Names that only the pods of the project know |
| `ports` | Published to the allowed source zones |
| `volumes` | Volumes on the firewall, empty at first. What is in your directories is not copied, except small text files |
| `configs`, `secrets`, `env_file`, files in `volumes` | Files and environment variables. The command line finds them beside the file, and the web interface asks for them under **Referenced files** |
| `${NAME}` | Comes from `.env` |
| `deploy.resources.limits.memory`, `mem_limit` | Memory limit |

- Not possible: `build`, `privileged`, `devices`, the network of the host, the Docker socket, `include` and directories of the
  firewall itself.
- `healthcheck` and the order of `depends_on` have no effect. A program that ends because its database is not ready starts again.

### Helm charts

The firewall runs the chart like `helm template`, and then treats the result as a Kubernetes manifest. The chart can be an
`oci://` address, a name in a repository, or a `.tgz` file. `values` is what you would put in `values.yaml`.

- Nothing is installed in Kubernetes, so `helm list` does not know it, and `lookup` finds nothing.
- Passwords that a chart makes up stay the same when you import it again.
- A chart that needs a job, such as a hook before the installation, is refused. Its tests are left out.
- Charts that install an operator, or whose programs talk to Kubernetes, are not possible.

### Kubernetes manifests

| In the file | On the firewall |
| --- | --- |
| Deployment, StatefulSet, DaemonSet, Pod | A container with its companions. Its address comes from [IPAM](address-plan.md). It runs once, whatever `replicas` says |
| `initContainers` | Companions that run `once`, or that keep running with `restartPolicy: Always` |
| Service | A DNS name, so programs find each other. That includes names such as `db.default.svc.cluster.local` |
| Service of the type `LoadBalancer` or `NodePort` | The load balancer of the firewall answers at an address from the plan, or at `loadBalancerIP` in any of your networks |
| Ingress | The [reverse proxy](published-services.md) answers for its host names and paths |
| ConfigMap, Secret | Environment variables and files |
| PersistentVolumeClaim, `emptyDir` | A directory that is kept on the firewall. The size is not limited |

- **From the internet**, both answer at the internet address of the firewall, if you choose that zone.
- **The same file again** keeps containers that it no longer has until you delete them, like `kubectl apply`. A file for
  another namespace can't change them. `app apply wiki.yaml remove` takes away what is in the file.
- **An Ingress with `tls`** needs a certificate on the firewall first. The one with the name of its host or its
  `secretName` is used, or the one you choose.
- **Ports.** A service with another port than its program has that port only at the load balancer and the reverse proxy.
  Other containers use the port of the program, and the firewall says so.
- **Checks.** A `readinessProbe` that asks for a page decides which servers the reverse proxy uses. Other probes have
  no effect, and the firewall says so.
- UDP goes to one program directly, without the load balancer.
- Not possible: jobs, something from a Secret in `args` or `command`, the `pathType` `Exact`, directories and the network of the
  firewall itself, more rights, a claim that two pods share, and everything that talks to Kubernetes itself.

## App catalogue

Ready-made apps need no image name or settings to look up: Omada
Controller, Home Assistant, Uptime Kuma, Grafana, ntfy, Vaultwarden and LibreSpeed. UniFi OS Server and
systems such as Ubuntu and Debian are there too, as [virtual machines](virtual-machines.md#ready-made-systems). Each entry says whether it is a container
or a virtual machine, which versions there are, and where its website, documentation and source code are.

=== "Web interface"

    **Apps and modules › App catalogue**: choose **Install** at an app, who may open it, where devices find it, and **Add to draft**.
    The buttons above the list show only the containers or only the virtual machines.

    ![The app catalogue](images/gui/containers/catalog.png)

    ![Install Omada Controller](images/gui/containers/catalog!install-omada-controller.png)

=== "Command line"

    ```
    fw> show app-catalog
    fw> show app-catalog omada
    fw# app install omada firewall-address from inside accept-terms
    fw# app install ntfy from inside
    fw# app install grafana publish charts.example.com certificate home publish-to inside set PASSWORD=...
    fw# commit
    fw> show containers
    ```

- Installing adds ordinary containers, objects and policies to the draft, so you can see
  and change all of it before the commit. The network for apps is a bridge and
  zone called `apps`, which may use the internet. `from` names zones that may open the app.
- The network for apps and the address of each app are noted in [IPAM](address-plan.md). If the plan has a
  subnet with nothing but subnets in it, the network for apps is a free part of it. Otherwise it is a free
  `192.168.x.0/24`. On a central server they are not noted, because its plan is for all firewalls.
- **UniFi Network (legacy)** stays at version 10.6. Install [UniFi OS Server](virtual-machines.md#ready-made-systems)
  instead, also for UniFi Network 11 or newer. An installed one keeps working.
- UniFi Network and its MongoDB are one pod. Both images get updates: UniFi comes from
  [LinuxServer.io](https://docs.linuxserver.io/images/docker-unifi-network-application/). Apps installed before
  pods existed keep their two containers, and `app update` and `app remove` work for them as before.
- The firewall names the exact image, and downloads it from Docker Hub at the commit. It is
  not part of Kuvryn Guard and has its own license. UniFi, Omada and the MongoDB they use
  are not open source, so `accept-terms` says that you agree to their terms.
- Newer versions wait for `app update`, or for **Update** in the web interface. See below. Going
  back to an earlier configuration brings the earlier image back, but not earlier data. Make a
  [backup](vm-backup.md) before you update it.
- Deleting an app or a container, on any page or with `app remove` or `delete container`, also deletes the policies,
  addresses, objects and services that are only there for it. The web interface lists them first. What also serves something else stays.
  The network `apps` goes with the last app or machine in it.
- Its volumes go too if you want, see [Delete one](virtual-machines.md#delete-one). On the command line, say
  `app remove ntfy delete-data`. The images that nothing else uses are deleted in any case.
- An app has no more rights than your own containers: no USB, no Bluetooth, no Wi-Fi.
- UniFi and Omada need a processor with AVX, or ARMv8.2 such as in a Raspberry Pi 5.

### Where devices find an app

| Choice in **Network attachment** | Command line | What happens |
| --- | --- | --- |
| **Port mapping on the firewall address** | `firewall-address` | The app runs in a network of its own. The firewall forwards the ports of the app from its own address, so the app seems to run on the firewall |
| **At an address of its own** on an interface | `interface eth1 address 192.168.1.50` | The same, but the firewall answers at one more address in that network, only for this app |
| The same, on a bridge with a fixed address | `interface lan address 192.168.1.50` | The app itself joins the network. Devices there also find it with a search (broadcast), but reach it without a policy |
| **Container network only** | none | Devices use the address of the app itself. They need a route there, which they have when this firewall is their router |

- This is for containers. A [virtual machine](virtual-machines.md#network-and-address) always has a whole address of its own, and nothing is forwarded.
- The firewall forwards only from the zones that may open the app, with a policy for each. What
  else policies can do, such as intrusion prevention, works there too.
- When the firewall already uses the port itself or for another app, an app with a single
  port gets another one, and the firewall says which. An app with several ports needs an address of its own then.
- On an interface that gets its address from a router (DHCP), choose an address that this router does
  not hand out. It stands next to the one from the router, with `/32`, also under **Network › Interfaces**.
- Forwarding carries no broadcasts, so access points and switches do not find a controller by themselves. Give
  each the address of the controller, or hand it out with DHCP. In UniFi, also set the
  inform host to the address that devices use, because the app only knows its own.
- Only IPv4 is forwarded.

### Publish an app under a name

**Publish through the reverse proxy** offers the web page of the app through the [reverse proxy](published-services.md)
of the firewall, with a certificate if you choose one. This is separate from where devices find the app:
only the web page is published, and its other ports are not.

- It adds a load balancer and a policy for each zone, which you can change like any other: more servers to
  balance the load, a sign-in, or the web application firewall.
- **For zones inside**, the proxy answers at one more address in the network for apps, and the DNS of the firewall leads the
  name there. The other addresses of the firewall keep showing its own web interface.
- **For the internet**, the proxy answers at the internet address of the firewall. Let the name lead there at
  your DNS provider.
- `app remove` takes all of this away again.

### Newer apps and versions

The catalogue has a repository of its own, [Kuvryn-Guard-Apps](https://github.com/azrtydxb/Kuvryn-Guard-Apps), so new apps and
versions do not wait for an update of the firewall. Every night, a program there looks for newer versions at the makers, starts
each one, also with the data of the version before, and publishes those that work.

- The firewall fetches the catalogue once a day, when it looks for [updates](updates.md). **Refresh** above the list, or
  `update check`, does it at once. `show app-catalog` and the page say how old it is.
- It is signed, and the firewall refuses one from somebody else or an older one. An app in it can't ask for more rights than
  your own containers have: the firewall leaves such an app out.
- What is installed stays as it is. A newer version waits until you take it, and you can go on with an app that is
  no longer in the catalogue.
- **Version** in the form, or `version` on the command line, installs the one before the newest, if there is trouble with that.
- Without internet, the firewall uses the catalogue that it came with.
- A firewall that does not [look for updates](updates.md) does not fetch the catalogue by itself either.

To add an app, or correct one, open a pull request in that repository. It says what to check first.

## Arguments, and deleting a container

- `argument` of a container or a companion gives the program in the image its arguments, one `argument` for each. Empty
  uses those of the image.
- Deleting a container also takes away policies, addresses and objects that are only there for it. `show removal` says
  which ones, and the web interface shows the same before it deletes.
- `update app-catalog` fetches the newest app catalogue now, instead of with the next look for updates.

```
fw# set container web argument nginx-debug argument -g argument "daemon off;"
fw# commit
fw# exit
fw> show removal web
fw> update app-catalog
```
