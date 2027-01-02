# Honeypot

Malware and intruders look around before they attack: they try one address after
the other. A decoy, also called a honeypot, is an address that nobody uses, where
the firewall pretends to be a computer. Nobody has a reason to connect to it, so a
connection is a clear sign. It is off until you turn it on:

=== "Web interface"

    1. **Protection › Honeypot**: choose **On**.
    2. Under **Settings**, add a free address on each network you want to watch, outside the DHCP range.

    ![The page Honeypot](images/gui/decoy/decoy.png)

=== "Command line"

    ```
    fw# set decoy enabled address 192.168.1.250
    fw# commit
    fw> show alerts
    ```

- A connection raises an [alert](monitoring.md) of the kind `attack`, at most one an
  hour for each device.
- The starter rules of [quarantine](quarantine.md) isolate a device that connects, once quarantine is on. Otherwise
  add a rule with the trigger `decoy`: `set quarantine rule honeypot trigger decoy action isolate`.
- Apps that search the network, such as network scanners and some smart home
  programs, connect too. Watch the alerts for some days before you let the decoy
  cut devices off, and add an [override](quarantine.md#overrides) for such a device.
- The decoy answers a ping, and connections to the ports that attackers try first:
  21, 22, 23, 80, 443, 445, 1433, 3306, 3389, 5900 and 8080. A ping alone raises no
  alert, and neither do other ports, which stay silent.
- It works for devices in all zones, whatever the policies say. What they send
  goes nowhere, and nothing of the firewall itself shows on the address.
- This finds who scans within one network too, which the firewall cannot see
  otherwise. A visitor from the internet does not get there.
- Decoys have IPv4 addresses only, because nobody can try all addresses of an IPv6
  network. They need an interface outside VRFs. Where another router gives the firewall
  its address, choose that interface too (`set decoy interface eth1`), and an address that this router gives to
  nobody else.
