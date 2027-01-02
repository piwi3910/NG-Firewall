# Wi-Fi card

A Wi-Fi card in the firewall can be one of these:

- An **access point**: it makes a Wi-Fi network that phones and laptops join.
  Alone, or in a bridge with a cable, so both are one network.
- A **client**: it joins a Wi-Fi network of somebody else, for example as a way to
  the internet, or as a backup of the main line.
- **Both at once**, when the card is able to.

The firewall asks the card what it can do. The page Interfaces offers only that, and a
commit that asks for more is refused with the reason, also from the command line and the
API. The card is off until you choose. For Wi-Fi at home, a separate access point in the
middle of the house usually reaches further than a card in a cupboard.

## Make a Wi-Fi network

=== "Web interface"

    1. **Network › Interfaces**: edit the Wi-Fi card. If it is listed as a port, choose the type **Wi-Fi**.
    2. Under **Mode**, choose **Access point**. Enter a name and a password, and choose your country.
    3. Give it a fixed IPv4 address. **Save to draft**.
    4. **Policies and objects › Zones**: add a zone with this interface. **Network › DHCP**: give its devices addresses.
    5. **Policies and objects › Policies**: allow the zone to the internet. Then commit.

    ![The Wi-Fi card as an access point](images/gui/wifi/interfaces=wlan0.png)

=== "Command line"

    ```
    fw# set interface wlan0 type wifi mode static address 192.168.30.1/24 password "blue horse 17"
    fw# set interface wlan0 wifi role access-point ssid Home country BE
    fw# set zone wireless interface wlan0
    fw# set zone wireless access dns
    fw# set zone wireless access ping
    fw# set dhcp wlan0 start 192.168.30.100 end 192.168.30.199
    fw# set policy wireless-to-internet from wireless to outside action allow
    fw# commit
    fw> show wifi
    ```

The page Interfaces shows below the list what the card can do, who is connected, and
which networks are around.

![The Wi-Fi cards of the firewall](images/gui/wifi/interfaces~radios.png)

- **Security** takes WPA2 and WPA3 unless you choose otherwise. **An account for
  everybody** uses the names and passwords of the page [802.1X accounts](wifi-accounts.md),
  and the built-in RADIUS server then runs by itself. Or choose
  [a remote RADIUS server](wifi-accounts.md#a-remote-radius-server). The VLAN of an account has no effect here, only on other access points.
- **Band**: 5 GHz unless you choose otherwise. 2.4 GHz reaches further and is slower.
  6 GHz needs WPA3 and a card that can be an access point there.
- **Channel** and its width are chosen for you: 6, 36 or 37. When the neighbors use the same,
  choose another one. After the commit with your country, the list has only the channels
  that it allows.
  Before a country is chosen, only the rules that hold everywhere count, and the list
  of the cards says **choose a country first** next to most bands. That is no limit of the card.
- **Another network on the same card**, such as for guests, is one more interface of the
  type Wi-Fi, with the card under **Radio**. Many cards can send only one, and then this is
  not offered. **Maximum SSIDs** says how many yours can.
- For a login page for guests, see [Captive portal](guest-wifi.md).

## Put it in one network with a cable

An access point can be a member of a bridge. Devices on Wi-Fi and on the cable then share
addresses and see each other.

=== "Web interface"

    1. **Network › Interfaces**: edit the Wi-Fi card, choose **None** for IPv4 and **Off** for IPv6. Do the same with the port.
    2. Add an interface of the type **Bridge** with both as members, and with the address that the port had.
    3. Put the bridge in the zone and in DHCP, in place of the port. Then commit.

    ![A bridge of a port and the Wi-Fi card](images/gui/wifi/interfaces+home.png)

=== "Command line"

    ```
    fw# set interface wlan0 type wifi mode none ipv6-mode off password "blue horse 17"
    fw# set interface wlan0 wifi role access-point ssid Home country BE
    fw# set interface eth3 type ethernet mode none ipv6-mode off
    fw# set interface home type bridge member eth3 member wlan0 mode static address 192.168.40.1/24
    fw# set zone home interface home
    fw# commit
    ```

## Join a Wi-Fi network

=== "Web interface"

    1. **Network › Interfaces**: **Scan** below the list shows the networks in reach.
    2. Edit the Wi-Fi card. Under **Mode**, choose **Client**. Choose the network and enter its password.
    3. **Policies and objects › Zones**: put the card in the zone **outside** when the network leads to the internet. Then commit.

    ![The Wi-Fi card as a client](images/gui/wifi/interfaces=wlan0--client.png)

=== "Command line"

    ```
    fw> show wifi networks wlan0
    fw# set interface wlan0 type wifi mode dhcp password "their password"
    fw# set interface wlan0 wifi role client ssid Neighbors
    fw# set zone outside interface wlan0
    fw# commit
    fw> show wifi
    ```

A client in a **bridge** works only when the other access point has 4-address mode, often
called WDS. Turn on **Can be in a bridge** then. Most access points do not have it, because
ordinary Wi-Fi knows only one device behind each client. Without it, give the card an
address and a zone of its own.

Some cards can't do this at all, and then the choice is not there.

## Both on one card

The card is the access point. The client is one more interface on it, with an address and
a zone of its own.

=== "Web interface"

    1. Make the card an access point, as above.
    2. **Add interface**: choose the type **Wi-Fi**, a name such as `uplink`, and **Client**. Under **Radio**, choose the card.
    3. Choose the network and enter its password. Put the new interface in the zone **outside** when it leads to the internet. Then commit.

    ![A client next to the access point](images/gui/wifi/interfaces+uplink.png)

=== "Command line"

    ```
    fw# set interface wlan0 type wifi mode static address 192.168.30.1/24 password "blue horse 17"
    fw# set interface wlan0 wifi role access-point ssid Home country BE
    fw# set interface uplink type wifi parent wlan0 mode dhcp password "their password"
    fw# set interface uplink wifi role client ssid Neighbors
    fw# set zone outside interface uplink
    fw# commit
    fw> show wifi
    ```

- Many cards have one channel for both. The access point then uses the channel of the
  network that the client joins, whatever its own band and channel say. When that network
  moves, ours is away for up to half a minute and moves too.
- When the access point can't use that channel, such as one with radar, it stays off and
  says so. The client goes first.
- Both share the time of one radio, so each is slower than alone.

## What it cannot do

- An access point does not use channels where it must listen for radar (52 to 144 on 5 GHz)
  when the card cannot listen for it, which is common.
- As a client, the firewall cannot join a network that asks for a user name, or one with a
  page where you must sign in.
- Some cards can be an access point only on 2.4 GHz, or not at all. Cards for laptops,
  such as those from Intel, often refuse 5 GHz. The list **Radios** shows it for yours.
- A card that is built in after the installation may miss its firmware, which updates do
  not bring. The page then says so.

## Isolation and bridges

In the web interface these are in the same form, rarely used ones under **More settings**.

| Setting | Meaning |
| --- | --- |
| `isolate` | Clients of this network cannot reach each other, for example for guests |
| `four-address` | Lets a client interface be a member of a bridge. The other access point must have 4-address mode or WDS too, which most do not |
