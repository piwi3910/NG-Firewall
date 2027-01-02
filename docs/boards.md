# Small ARM boards

Boards without UEFI get a disk image of their own, `kuvryn-guard-VERSION-BOARD.img.xz`.
They are meant for low power, not for inspecting a gigabit line. **So far they only ran
on emulated machines, not on the boards themselves.** Please report how yours does.

| Image | Boards | Ports |
| --- | --- | --- |
| `raspberry-pi` | Raspberry Pi 4, 400, Compute Module 4, 3 | 1 |
| `orangepi-5-plus` | Orange Pi 5 Plus | 2 × 2.5 Gbit/s |
| `orangepi-r1-plus-lts` | Orange Pi R1 Plus LTS | 2 |
| `orangepi-zero3` | Orange Pi Zero 3 | 1 |
| `bananapi-r2-pro` | Banana Pi R2 Pro | 5 |
| `bananapi-m64` | Banana Pi M64 | 1 |

1. Write the image to a card of 16 GB or more, with Raspberry Pi Imager or balenaEtcher.
   The first start divides the rest of the card and restarts once. A card of 8 GB works
   as well, but has no room for the second system that updates need.
2. Without a screen on the board, open `kvguard-setup.txt` on the card first and write a
   password for the web interface and for root in it. They are set at the next start
   and removed from the file. This also helps when you forget one. Until you
   set one, root cannot sign in.
3. With one port, use a managed switch and VLANs to separate inside and outside, or
   add a USB network adapter **before the first start**. Its port then becomes the inside.

The Raspberry Pi 5 is missing: its network port needs a newer kernel than Debian 13 has.
The images for the Orange Pi 5 Plus and Banana Pi R2 Pro contain closed programs of
Rockchip that start the processor and memory, because no free ones are in Debian yet.
The boot loader itself is not updated together with the firewall.

`iso/board/build.sh` makes the images. `iso/board/boards.sh` says how to add a board.

Then go on with the [first sign-in](install.md#5-first-sign-in) in the web interface.

For the command line, sign in on the console or with SSH (`ssh admin@192.168.1.1`) as `admin`, or
another user of the firewall:

```
fw> configure
fw# set zone guest interface eth2
fw# set policy guest-web from guest to outside service web action allow
fw# show | compare
fw# commit
fw# confirm
```

`commit` goes back to the previous version after 5 minutes, unless you type `confirm`.
So a change that cuts off your own connection undoes itself. `commit confirmed 20`
waits 20 minutes. Scripts use `commit permanent`, which keeps the change without asking.
