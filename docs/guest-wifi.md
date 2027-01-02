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
signing in. What the page says about errors and the time left is in English. Guests who get their address
from another router than this firewall cannot use it.

## Design the login page

Guests see a page in the style of Kuvryn Guard until you design your own. What you
see in the editor is the page as the firewall serves it to them.

=== "Web interface"

    1. **Users and devices › Captive portal › Login page**: choose a **Template**, or start from the one that is there.
    2. Drag components from the left onto the page, such as a text box, a logo or a link button. Drag those on the page to move them. On **Desktop**, drop one at the left or right edge of another to put them side by side, and drag the handle at its edge to change the width.
    3. Double-click a text to write in place. Everything else about a component is on the right. Click next to the page for its background, colors and typeface.
    4. Look at it as **Phone**, **Tablet** and **Desktop**, and **Before login**, **Login failed** and **After login**. **Save to draft**, and commit.

    ![The editor for the login page](images/gui/guest-wifi/guest-page.png)

=== "Command line"

    ```
    fw# set guest-access page template hospitality background "#f4ebdf" background-end "#cdb391"
    fw# set guest-access page card-color "#fffdf9" card-opacity 95 card-width 480 corners 20
    fw# set guest-access page button-color "#7a4a2b" text-color "#2b1d12" font serif
    fw# set guest-access page block logo type image height 120 align center
    fw# set guest-access page block title type heading size large align center
    fw# set guest-access page block rooms type text text "The code is on your key card." width 6 color "#7a4a2b" shown before
    fw# set guest-access page block code type voucher text "Room code" button "Connect" width 6
    fw# set guest-access page block staff type user password-label "Staff password"
    fw# set guest-access page block menu type link button "Breakfast menu" url https://example.com/menu
    fw# commit
    ```

    Without blocks, the page has those of the template. `move` changes their order.

- **Components** are `heading`, `text`, `image`, `link`, `divider`, `space`, the box with the `terms`, and the forms
  `voucher`, `user` and `accept` of the methods. A heading without text shows the title, and a text without one the
  welcome text.
- **Guests can always sign in.** What a chosen method needs is on the page whatever you design, and the terms stand
  there if you have any. Labels and inputs keep a color that can be read. In the editor, adding or deleting a form also
  turns its method on or off.
- **Images** are PNG, JPEG or WebP, up to 1 MB each. The editor makes larger ones smaller. On the command line,
  `portal-image add hotel.png` stores one and says the name to use, as `image` of a block or as `background-image`.
  `show portal-images` lists them, `portal-image save` copies one to a file, and `portal-image delete` removes one that no page shows.
- The page has no scripts and loads nothing from the internet, which guests cannot reach yet. A link works before
  signing in only if `allow` has its address.

A backup of the configuration has the images that the page shows, up to 8 MB together, and loading it brings them
back. A central server sends its firewalls the images of the pages that it shares: upload them on the server. The
members of a cluster give them to each other. A page whose image is missing shows without it.

## Text, and withdrawing a voucher

`welcome` is a few words below the title of the page. A voucher can be withdrawn, which also ends the access of its devices:

```
fw# set guest-access welcome "Ask at the desk for a voucher."
fw# commit
fw# exit
fw> show vouchers
fw> voucher delete ABCD-EFGH
```
