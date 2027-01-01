# Containers and app catalogue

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
    fw# set container web image docker.io/library/nginx:1.29 interface apps address 192.168.50.10
    ```

With an IPv6 network on the bridge, a container has IPv6 too. `host-part ::10` fixes
the end of its address. An address object of the type `interface` with the same
`host-part` stands for it in policies, also after the provider changed the prefix.

What this needs in memory is described in [Modules](modules.md).

## App catalogue

Ready-made apps need no image name or settings to look up: UniFi Network, Omada
Controller, Home Assistant, Uptime Kuma, Grafana, ntfy, Vaultwarden and LibreSpeed.

=== "Web interface"

    **Apps and modules › App catalogue**: choose **Install** at an app, who may open it, where devices find it, and **Add to draft**.

    ![The app catalogue](images/gui/containers/catalog.png)

    ![Install UniFi Network](images/gui/containers/catalog!install-unifi-network.png)

=== "Command line"

    ```
    fw> show app-catalog
    fw> show app-catalog unifi
    fw# app install unifi firewall-address from inside accept-terms
    fw# commit
    fw> show containers
    ```

- Installing adds ordinary containers, objects and policies to the draft, so you can see
  and change all of it before the commit. The network for apps is a bridge and
  zone called `apps`, which may use the internet. `from` names zones that may open the app.
- The firewall names the exact image, and downloads it from Docker Hub at the commit. It is
  not part of NG Firewall and has its own license. UniFi, Omada and the MongoDB they use
  are not open source, so `accept-terms` says that you agree to their terms.
- New versions of apps that we tried come with new versions of the firewall and wait for `app update`. The
  page [Updates](updates.md#containers) shows newer ones from the registry. Going
  back to an earlier configuration brings the earlier image back, but not earlier data. Make a
  backup in the app before you update it.
- `app remove` keeps the data. `show container-data` lists it, and `clear container-data`
  deletes it.
- An app has no more rights than your own containers: no USB, no Bluetooth, no Wi-Fi.
- UniFi and Omada need a processor with AVX, or ARMv8.2 such as in a Raspberry Pi 5.

### Where devices find an app

| Choice in **Where devices find it** | Command line | What happens |
| --- | --- | --- |
| **At the address of the firewall** | `firewall-address` | The app runs in a network of its own. The firewall forwards the ports of the app from its own address, so the app seems to run on the firewall |
| **At an address of its own** on an interface | `interface eth1 address 192.168.1.50` | The same, but the firewall answers at one more address in that network, only for this app |
| The same, on a bridge with a fixed address | `interface lan address 192.168.1.50` | The app itself joins the network. Devices there also find it with a search (broadcast), but reach it without a policy |
| **Only in the network for apps** | none | Devices use the address of the app itself. They need a route there, which they have when this firewall is their router |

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

`internal/catalog/apps.yaml` describes the apps, and says what to check before adding one.
