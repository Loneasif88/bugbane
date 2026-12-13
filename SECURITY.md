# Security policy

## Reporting a vulnerability in Bugbane
Please **do not open a public issue** for security problems. Use GitHub's private reporting:
*Security tab -> Report a vulnerability*. Include steps to reproduce and the affected version.
You will get a response as soon as possible; fixes are credited in the changelog if you wish.

## Scope
Bugbane's web UI binds to `127.0.0.1` by default, rejects cross-site requests, validates archive paths
(zip-slip) and limits archive sizes. Reports about bypassing any of these are very welcome.

## Responsible use
Only scan code you own or are authorised to test.
