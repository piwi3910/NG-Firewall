# Intrusion prevention

<!-- pictures: set interface eth2 mode static address 192.168.20.1/24; set zone guest interface eth2 access dns access ping; set policy guest-web from guest to outside service web action allow log -->

Each policy that allows traffic can also look for attacks in it. `detect` raises
an alert, `block` also stops the connection:

=== "Web interface"

    1. **Protection › Intrusion prevention**: choose **Detect only**, which stops nothing. The first time, all policies that let traffic through are inspected.
    2. Under **Traffic to inspect**, change the choice of a single policy. It is the same setting as **Attacks in this traffic** in the policy itself.
    3. Commit. If the log shows only real attacks after some days, choose **Detect and block**, for all inspected policies at the top or for one of them below.

    ![The switch of intrusion prevention](images/gui/intrusion-prevention/ips~look-for-attacks.png)

    ![The policies that are inspected](images/gui/intrusion-prevention/ips~traffic-to-inspect.png)

    ![A policy that blocks attacks](images/gui/intrusion-prevention/policies=guest-web.png)

=== "Command line"

    ```
    fw# set ips enabled
    fw# set policy guest-web ips block
    fw# commit
    fw> show ips
    fw> show log follow
    ```

The engine looks at a connection until one side has sent 1 MB. After that the
connection takes the fast path, so large transfers run at full speed. An attack
that comes later in the same connection is not found.

Until then the engine itself sets the speed. With all 54,000 free signatures it
inspected 4.6 Gbit/s on one connection and 9.7 on eight, measured in a virtual
machine with 4 processors that also made the traffic. That is on amd64, where the
engine uses Hyperscan. Without it the same machine reached 0.7 and 1.7 Gbit/s.

`set ips on-failure deny` stops the traffic of blocking policies while the engine
starts or is down. Without it, that traffic passes without inspection.

The first start with new signatures takes the engine a while, because it prepares
them for the processor. It keeps the result on the disk, at most 1 GB for each of
`detect` and `block`, so later starts and updates of the signatures are faster.

The engine is Suricata 8. It is a [module](modules.md) and takes 450 to 700 MB of memory, next to what
modules need together. Most traffic is encrypted, so inspection sees more with
[SSL inspection](decryption.md).

When a signature stops something harmless, add an exception for it: the page Intrusion prevention
has a list of them, and so has `set ips exception`.
