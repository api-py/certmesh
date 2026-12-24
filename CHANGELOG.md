# Changelog

This project follows [semantic versioning](https://semver.org).

## 4.0.0

A rewrite for unattended work. [docs/migration.md](docs/migration.md) explains how to upgrade.

### Added

* Durable requests. The private key is stored before the authority hears of the request, and an
  interrupted request is finished by the next run.
* Retries by cause of failure, a deadline for each operation, one circuit breaker and a parallel limit
  for each upstream, with patient limits for Venafi.
* State and certificates in files, Vault or AWS Secrets Manager.
* A renewal run with a lease, a limit, isolation of failures, exit codes and metrics.
* An MCP server that only reads unless changes are allowed.
* ACME with `http-01` and with `dns-01` through Route 53.
* A container image, Amazon ECS task definitions, a Helm chart and a Python example.
* Python 3.15.

### Changed

* All providers share the same commands, and exit codes have a fixed meaning.
* Settings are validated strictly. Unknown names and wrong types stop the run.
* The REST API accepts signing requests only, answers at once and requires a token on every route.

### Fixed

* `digicert order` lost the private key and could place two orders after a timeout.
* `renewal check` succeeded without contacting any provider.
* `venafi download` renewed the certificate.
* Rewritten key files kept permissions that were too open.
* A mistyped value could switch TLS verification off.

### Removed

* The web UI and its settings.
* The API key exchange and the rate limiter inside the API.
* Python 3.10, 3.11 and 3.12.
