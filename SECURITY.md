# Security

## Report a problem

Please do not open an issue for a hole in security. Use
[Report a vulnerability](https://github.com/azrtydxb/Kuvryn-Guard/security/advisories/new), which only the
maintainers can read. If that page is not available, open an issue that asks for a private contact, and
leave out all details.

Tell us:

- the version, from `show status`
- what somebody can do, and what they need for it, such as access to a zone or an account
- the steps, or the part of the configuration that is needed. Leave out passwords and keys.

## Versions

This is an early version. Only the newest release, or the newest build of `main` while there is none, gets
fixes.

## What counts

Anything that lets traffic pass against the policies, gives somebody more rights than their role, reveals
secrets, or lets somebody stop the firewall from outside. Known limits are written in the
[documentation](https://azrtydxb.github.io/Kuvryn-Guard/) of each feature.

## How we look for weaknesses ourselves

See [Hardening](https://azrtydxb.github.io/Kuvryn-Guard/hardening/).
