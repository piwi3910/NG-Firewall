# Automatic blocklist

Whoever on the internet keeps guessing passwords is blocked for a while, for
everything and not only for signing in. Other systems use fail2ban for this. It is
off until you turn it on:

=== "Web interface"

    1. **Protection › Automatic blocklist**: choose **On**. This picks the zones where the firewall hides inside addresses.
    2. Under **Settings**, add your office or another fixed address to **Allowlist**.

    ![The page Automatic blocklist](images/gui/automatic-blocks/blocked.png)

=== "Command line"

    ```
    fw# set block-attackers enabled zone outside minutes 60
    fw# commit
    fw> show blocked
    ```

- `sign-in`, which counts unless you choose otherwise: five failed sign-ins within
  five minutes, in the web interface, with SSH, on the SSH bastion or on the page for
  guests. Failed sign-ins to a VPN, and to your own servers behind the firewall, do
  not count. For those servers, [limit how often](limits.md) a sender may connect.
- The list also has senders that went over the limits of a policy.
- `set block-attackers reason sign-in reason attack` also blocks senders of a major or
  critical attack that [intrusion prevention](intrusion-prevention.md) finds.
  The sender of a single UDP packet can be forged, so somebody could get another
  address blocked this way. Add addresses you depend on to **Allowlist**.
- A blocked sender gets no answer to anything, and its open connections end. Nobody
  inside gets an answer from it either. The time counts from the last time.
- With IPv6, the whole /64 network of the sender is blocked, because one attacker
  has all of it. That does not happen to the network the firewall itself is in.
- Senders in other zones are never blocked here. A device inside that attacks goes
  into [quarantine](quarantine.md), if you turn that on.
- By hand, for a while: `block 203.0.113.5 minutes 1440 for "Keeps trying"`, and
  `unblock 203.0.113.5`. After that, nothing the firewall finds blocks it for an hour.
  To block somebody for good, use a [policy](policies.md) that denies it. Deny drops
  silently, like a black hole.
- Repeated failed sign-ins raise the [alert](monitoring.md) `sign-in`. Blocks as such
  raise none, because the internet is full of such senders. The log has each of them, and
  when its time is over: **Log** at the top of the page, or `show log event:sender-blocked,sender-over`.
