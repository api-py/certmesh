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
* Renewal runs for chosen providers with a lease each, and a CronJob per provider in the chart.
* Export of ACM certificates during the renewal run, also after AWS renewed them by itself.
* Path templates per provider and field names of your choice for certificates in Vault.
* An audit trail that names the user, the run, the place and the Vault role.
* A history of renewal runs, and API routes that start a run and tell its result.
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

The review before the release also found and fixed these:

* A refusal after an unclear attempt deleted the private key of an order that may exist.
* Many open requests, or a listing without an end, could keep due certificates from being renewed.
* A certificate that nobody renewed counted as a success until it had expired.
* A stop signal right before a long pause was noticed only at its end.
* A single `404`, for example from a proxy, gave up an accepted request.
* An authority that hangs could take every thread of the API, the readiness probe included.
* The API answered `401` while the identity provider was down. It now answers `503`.
* `config check` accepted settings that cannot issue. It now logs in to each provider.

### Removed

* The web UI and its settings.
* The API key exchange and the rate limiter inside the API.
* Python 3.10, 3.11 and 3.12.
