# Dashboards and finding your way

The web interface begins with a dashboard: a page of cards that show what the firewall does. There
are several, and everybody arranges their own. They are saved on the firewall with your account, so
they are the same on every computer.

![The dashboard Status](images/gui/dashboards/overview.png)

| Dashboard | Shows |
|---|---|
| **Status** | The machine, traffic, ports, what protects the network, and who uses the line |
| **Security** | The security check, attacks, blocked connections, quarantine and how much each policy is used |
| **Network** | Internet lines, sites and VPNs as a diagram, the routing table, routing neighbors, ports, and addresses in use |
| **Devices** | Devices by kind and system, new ones, and the busiest devices and users |

## Arrange a dashboard

- **Add cards** at the top right opens the list of all cards. Some can be there more than once, such as
  the traffic of two interfaces, or the routing tables of two VRFs.
- Drag a card by its title to move it, and by its lower right corner to change its size. With the
  keyboard, go to the handle of the card and press the arrow keys.
- The menu of a card has its settings, a large view, its width and height, and **Remove from dashboard**.
  The settings say, for example, which interface the card shows, or whether it is a list or a ring.
- **Hour**, **Day**, **Week** and **Month** count for all graphs on the page.
- Click a bar, a device or a row to open the page or the part of the log that it is about.

![All cards](images/gui/dashboards/_add-cards.png)

## More dashboards

**New dashboard** in the menu makes an empty one. The menu at the top right of a dashboard renames,
copies or deletes it, makes it the first page after signing in, or brings back the dashboards that
the firewall came with. The status of the [load balancer](load-balancer.md#cards-and-reports) makes a
dashboard for it with one button.

![The dashboard Network](images/gui/dashboards/_network.png)

## Menu, favourites, back and forward

- The menu on the left has one section open at a time. Looking into another one does not leave the page.
  The button at its bottom makes it slim, with only icons.
- The moon or sun next to it changes between light and dark. Light is the default, and the browser remembers your choice.
- **DNS filtering**, **AI gateway**, **DNS** and **Load balancer** have several pages, which stand as tabs above the page.
- The star next to a page adds it to **Favourites** at the top of the menu. With tabs, the star at their end adds the one that is
  open.
- The arrows at the top go back and forward between pages, and say which page that is.
- Ctrl K, or ⌘ K on a Mac, searches pages, settings, objects and devices. Before you type, it lists the
  pages you had open last.

## Diagrams

Many pages have a diagram below their title. It shows where the feature of the page stands, such as from route source to next hop, or
from client to policy, reverse proxy and server. The box of the open page has a frame.

- Numbers and states are those of this firewall, such as how many BGP neighbors or servers are up. What is off or not set up is pale.
- Click a name to open its page.
- **Hide diagram**, the button next to the title, takes it away, and **Show diagram** brings it back. Pages with the same diagram follow.
  The browser remembers it.

![The diagram of the routing protocols](images/gui/dashboards/routing.png)

## Help

A question mark stands next to most titles and settings. Point at it to read what the setting
does, its default and its limits. Click it to keep the text open, for example to copy a value. In a form, F1 does the same for
the input that you are in, and Esc closes the text. The link below each text opens the page of this documentation about it.

## Other firewalls, clusters and sites

The name of the firewall above the menu opens a list of what is connected to it:

![Choosing a firewall](images/gui/dashboards/_firewalls.png)

- [Managed firewalls](central-management.md): the same page opens for that firewall. Its name stays above
  the menu, and a bar says that you are working on it.
- Shared configurations, for several firewalls at once.
- The other members of a [cluster](cluster.md) open in a new tab, with their own sign-in.
- [Sites](sd-wan.md) open their settings.

The card **Firewalls and sites** shows the same as a diagram.

## Limits

- Dashboards belong to one person. They cannot be shared with others, only copied within your own.
- They are not part of the configuration, so going back to an earlier version does not change them.
  They stay after an update. Members of a cluster each have their own.
- On a phone, cards stand below each other in the same order, and their size cannot be changed by
  dragging.
