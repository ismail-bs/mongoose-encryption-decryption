# Security policy

## Supported versions

| Version | Supported |
| --- | --- |
| 2.x | Yes |
| 1.2.x | Security fixes only, until 2.x has been `latest` for 6 months. 1.2.1 stores `$set` and `updateMany` values in plaintext and does not detect changed values: upgrade to 2.x. |
| < 1.2 | No |

## Reporting a vulnerability

Please do not open a public issue. Report privately through GitHub: on the
repository page open **Security → Report a vulnerability** (GitHub private
vulnerability reporting). Include what you found, the affected versions and
how to reproduce it, with fake keys and data only.

You can expect an acknowledgement within 7 days and a fix or mitigation plan
within 30 days for confirmed issues. Fixes are developed in a private
advisory fork, released in a coordinated way, credited if you wish, and a
CVE is requested when warranted. The process is in
[docs/RELEASING.md](docs/RELEASING.md#security-incident).

## Scope

In scope: reading an encrypted field without the key, changing one without
detection (v2 format), getting a value stored unencrypted through the
plugin, and leaking values or keys through errors, warnings or logs.

Out of scope: the limits documented in
[docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md) (an attacker with the key,
copying values between documents, metadata such as length, the documented
weaknesses of the 1.x format).

This package has not had an independent security audit.
