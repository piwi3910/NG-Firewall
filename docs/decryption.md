# Decryption

<!-- pictures: set ips enabled -->

Most traffic is encrypted, so inspection sees little of it. A policy can open its
connections first:

=== "Web interface"

    1. **Firewall › Decryption**: turn on **Decrypt**, then **Save to draft**.
    2. **Firewall › Policies**: edit a policy that looks for attacks and turn on **Look into encrypted connections**.
    3. After the commit, install the certificate on the devices. The page Decryption has it, with instructions.

    ![The page Decryption](images/gui/decryption/decryption.png)

    ![A policy that decrypts](images/gui/decryption/policies=inside-to-internet.png)

=== "Command line"

    ```
    fw# set decryption enabled
    fw# set policy inside-to-internet ips block
    fw# set policy inside-to-internet decrypt
    fw# commit
    fw> show decryption
    ```

Every device whose traffic is decrypted has to trust the certificate that the
firewall makes. `https://<firewall>/certificate` explains that for each kind of
device and needs no sign-in. The key never leaves the firewall and is not part of
the configuration, so a new installation has a new certificate.

- `set decryption except-host example.com` and `except-address <object>` leave
  sites and devices alone. So are services known to refuse decryption and sites
  with an extended validation certificate, unless `decrypt-all` is set.
- An app that refuses the certificate fails once, and is then left alone for a day.
  `set decryption on-failure deny` stops such connections instead.
- A site whose own certificate is not in order gives the same warning as before.
- QUIC is refused on policies that decrypt, so browsers use TCP.
- A policy can name apps and decrypt, for example only social media. Where the app
  decides, connections to the encrypted ports go through the proxy, which reads the
  app from their first data and follows the policy for it.
- The log names the server and says whether a connection was decrypted, and why not.

Port forwards are never decrypted, and zones with interfaces in a VRF cannot be yet.
The way out of a policy applies to decrypted connections too. Servers see the address of the firewall for
decrypted connections, and a change of the sender with a `from` zone does not apply to them. A
connection to an exception is recognised by the name that the client asks for,
which a malicious program can make up.
