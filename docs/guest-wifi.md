# Captive portal

<!-- pictures: set interface eth2 mode static address 192.168.20.1/24; set zone guest interface eth2 access dns access ping -->

Devices in the zones you choose see a page of the firewall first. They get
further once somebody accepts your terms, enters a voucher or signs in as a user.
It works with any access points, as long as guests have their own zone, such as a
VLAN. It is off until you turn it on.

=== "Web interface"

    1. **Users and devices › Captive portal**: choose **On**. Under **Settings**, choose the zone and how guests get in. **Save to draft**.
    2. **Policies and objects › Policies**: allow the zone to reach the internet, and commit.
    3. **Create vouchers** on the page Captive portal. **Print** puts them on paper.

    ![The settings for guests](images/gui/guest-wifi/guests~settings.png)

    ![Create vouchers](images/gui/guest-wifi/guests!create-vouchers.png)

=== "Command line"

    ```
    fw# set guest-access enabled zone guest method terms method voucher
    fw# set guest-access title "Seaside Guest House" terms "Use this network fairly."
    fw# set policy guest-internet from guest to outside action allow
    fw# commit
    fw# confirm
    fw# exit
    fw> voucher add count 10 hours 48 for "Room 12"
    fw> show guests
    ```

- The zone needs a fixed IPv4 address, `dns` in its access settings, and a policy
  that says where guests may go. `test policy` tells whether a device waits on
  the page.
- **Vouchers** count from the first use. They work at once, without a commit, and
  the web interface prints them. Deleting one, or `clear guest <hardware
  address>`, ends its devices and their connections within seconds.
- **Signing in with a password** works for the users and groups you list, also
  from LDAP and RADIUS, but not with Google or SAML. The page then needs a
  `certificate`. The first name in it becomes the address of the page, which the
  firewall itself answers for guests. Policies can name these users.
- With a certificate, new phones and laptops also find the page through DHCP
  (RFC 8910). Without one they find it because pages without TLS lead there.
- `allow` lists address objects that everybody reaches before signing in, and
  `devices` lists devices that never sign in, such as a printer.

Limits: a device is known by its hardware address, which can be faked, so this
keeps honest guests in order and is no lock. Names can be looked up before
signing in. The buttons of the page are in English. Guests who get their address
from another router than this firewall cannot use it.

## Text, and withdrawing a voucher

`welcome` is a few words below the title of the page. A voucher can be withdrawn, which also ends the access of its devices:

```
fw# set guest-access welcome "Ask at the desk for a voucher."
fw# commit
fw# exit
fw> show vouchers
fw> voucher delete ABCD-EFGH
```
