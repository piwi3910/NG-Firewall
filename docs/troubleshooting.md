# When something is wrong

## A change locked me out

Wait. A commit that nobody confirms goes back after 5 minutes. If it was confirmed, sign in at the
machine as `admin` and go back to the version before. If the web interface still opens, **Go back to this
version** on the page History does the same.

```
fw> configure
fw# discard
fw# rollback 1 commit
fw# confirm
```

## I forgot the password

- **Of the web interface:** sign in at the machine as `root`, type `kvguard`, then `password admin`. If the
  second factor is lost too, type `two-factor reset admin`.
- **Of root:** start the machine from the USB stick with the ISO, choose **Rescue an installed
  system**, and open a shell in the system on the disk. There, type `passwd`. On a small ARM board,
  write a new one into [`kvguard-setup.txt`](boards.md) on the card.

## The web interface does not open

1. Use `https://`, not `http://`, and the address with the port from the login screen of the firewall,
   such as `https://192.168.1.1:4443`. Port 443 only leads there while nothing is published on it.
2. The computer must be in a zone with `https` access. A new firewall has it on the inside only.
3. Try another port of the firewall. `show interfaces` at the machine tells which has a link.
4. Look at the computer: with 192.168.1.1 as the firewall it needs an address such as 192.168.1.100.

## No internet

Work from the line inwards, at the machine or with SSH:

1. `show interfaces`: has the internet port or PPPoE interface a link and an address?
    - It also names the problem below the list, such as a password the provider refuses, or the same
      network on the internet port and the inside.
    - PPPoE without an address: check the name, the password and the VLAN number of the provider. As
      root, `journalctl -u 'kvguard-pppoe@*'` shows what the provider answers.
    - Some providers accept a new router only after their modem was off for a few minutes.
2. `show routes`: is there a route to `0.0.0.0/0`?
3. `test policy from 192.168.1.10 to 1.1.1.1 protocol tcp port 443`: does a policy allow it? After
   moving from DHCP to PPPoE, the PPPoE interface must be in the zone `outside`.
4. Does `https://1.1.1.1` open, but no names work? Then look at the DNS settings.
5. Some sites hang and others work: set a smaller `mtu` on the internet interface, such as 1480.

## A device or app does not work

- `show log follow` while you try it. Policies write entries only with `log`, so turn that on for the
  one that decides.
- With intrusion prevention, `show log ips`. Add an exception for a signature that is wrong on the page
  Intrusion prevention.
- With malware scanning, `show log malware`. Add the site under `antivirus except-host` when a file is stopped
  by mistake.
- With DNS filtering, **Protection › DNS filtering › Activity** shows what the device asked for and what was blocked. Enter its
  address there.
- With threat blocking, `show threats`. With decryption, `show decryption` lists what refuses it.

## It is slow

- The numbers on the dashboard **Status** tell whether the processor is busy.
- Traffic that is shaped, limited, inspected or decrypted needs the processor. Turn these off one by
  one to find the reason.
- `show interfaces` tells the speed of each link. 100 Mbit/s on a gigabit port is often a bad cable.

## A service does not run

`show status` and `show alerts` name it. As root, `systemctl status 'kvguard*'` and `journalctl -u kvguardd`
tell more.

## An update did not work

The firewall goes back to the version before by itself. If the screen stays dark before Linux starts,
switch the machine off and on. See [Updates](updates.md).

## Report a problem

Open an [issue](https://github.com/azrtydxb/Kuvryn-Guard/issues/new/choose) with the version from `show
status` and what you did. Remove passwords and public addresses first. A hole in security belongs in a
[private report](https://github.com/azrtydxb/Kuvryn-Guard/security/policy) instead.
