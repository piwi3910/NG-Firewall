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
    fw> show honeypot
    ```

- Each sender is [listed](#see-who-connected) with what it tried, and can be
  [blocked with a policy](#use-the-senders-in-policies).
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
- It works for devices in all zones, whatever the policies say. Nobody can sign in, and
  nothing of the firewall itself shows on the address.
- This finds who scans within one network too, which the firewall cannot see
  otherwise. A visitor from the internet does not get there.
- Decoys have IPv4 addresses only, because nobody can try all addresses of an IPv6
  network. They need an interface outside VRFs. Where another router gives the firewall
  its address, choose that interface too (`set decoy interface eth1`), and an address that this router gives to
  nobody else.

## See who connected

=== "Web interface"

    **Protection › Honeypot** lists the senders of the last 30 days under **Senders**. Select one to see
    each decoy and port that it connected to.

    ![Who connected to the honeypot](images/gui/decoy/decoy~senders.png)

=== "Command line"

    ```
    fw> show honeypot
    fw> show honeypot 192.168.1.31
    ```

- Each sender shows its name, hardware address and zone, the services it connected to, the
  number of connections, and the first and last time.
- **Attempted** holds user names (SSH, FTP, Telnet, HTTP, MySQL and RDP), the path of web requests,
  the program if it says its name, and the fingerprint of SSH keys. The decoys never keep passwords,
  because somebody who connects by mistake can type a real one.
- SMB and SQL Server only show that somebody connected.
- **Protection › Honeypot** has a switch to the log, where each new service, user name and request is
  an entry of its own. Log servers get them too.
- **Remove**, or `honeypot forget 192.168.1.31`, removes a sender from the list and from the address objects.
  If it connects again, it is back.

## Use the senders in policies

An address object of the type `honeypot` holds everyone who connected to the honeypot lately. It
fills itself within seconds, without a commit, and works in every policy:

=== "Web interface"

    1. **Protection › Honeypot**: choose **Create policy for all senders**. For one sender, choose **Create policy** in its line.
    2. Choose the zones, and **Block now** or **Edit before applying**. The firewall makes the address object if there is none.

    ![A policy for all senders](images/gui/decoy/decoy!create-policy-for-all-senders.png)

=== "Command line"

    ```
    fw# set address honeypot-senders type honeypot hit-hours 48
    fw# set policy block-honeypot-senders from inside to outside source honeypot-senders action reject log
    fw# commit
    ```

    The command `policy-from-traffic block from inside to outside honeypot` does the same, and puts the policy
    above those that allow the traffic.

- A sender leaves the object 24 hours after its last connection, or after `hit-hours`, up to 720.
- The firewall knows a device on its own networks by its hardware address. So the object has its IPv6 addresses too, and
  follows the device to another address. Behind another router only the IP address is known.
- A policy is for one pair of zones. Make one for each zone that the senders should not reach.
- To cut a device off from everything at once, use [quarantine](quarantine.md) instead.

## Services and exceptions

=== "Web interface"

    **Protection › Honeypot**: under **Settings**, choose **Emulated services** and **Exempt senders**.

    ![Services and exceptions](images/gui/decoy/decoy~settings.png)

=== "Command line"

    ```
    fw# set address scanner value 192.168.1.20
    fw# set decoy service ssh service http service smb
    fw# set decoy exception scanner
    fw# commit
    ```

- Without a choice, the decoys offer all services. Choose those that fit the network, such as SMB and RDP among
  Windows servers.
- The decoys answer a sender in **Exempt senders**, such as a vulnerability scanner, but do not record it. It raises no alert
  and does not go into quarantine because of the honeypot.
