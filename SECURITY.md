# Security policy

Please do not report security vulnerabilities in public issues.

Report them through [GitHub's private vulnerability reporting](https://github.com/fuenfwerk/faultline/security/advisories/new)
or by e-mail to security@5werk.de. Include the affected version, the steps to reproduce and what an attacker gains.
We confirm receipt within three working days and keep you informed until the fix is released. If you want to be
credited in the advisory, tell us the name to use.

## Supported versions

Fixes go into the latest release and `main`. Older releases do not get backports; update to the latest release.

## Scope

In scope is the code in this repository: the server, the web interface, the MCP server, the container images and
the bundled Caddy configurations. Vulnerabilities in your own setup (reverse proxy, database, exposed ports) or
in dependencies that Faultline does not use in an affected way are out of scope.

Test only against instances you run yourself.
