# certmesh

[![CI](https://github.com/api-py/certmesh/actions/workflows/ci.yml/badge.svg)](https://github.com/api-py/certmesh/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/certmesh)](https://pypi.org/project/certmesh/)
[![Python 3.13, 3.14 and 3.15](https://img.shields.io/badge/python-3.13%20%7C%203.14%20%7C%203.15-blue)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

certmesh issues, delivers and renews TLS certificates from DigiCert, Venafi, HashiCorp Vault, AWS and
ACME authorities such as Let's Encrypt. It is built for unattended work: a timeout, a restart in the
middle of an order or a full disk never costs you a private key or a second order.

Public certificates may live 200 days today, 100 days from March 2027 and 47 days from March 2029.
Renewal becomes something no person can watch. certmesh is the part that has to be boring.

![Architecture](docs/diagrams/architecture.svg)

## Quick start

```console
pip install certmesh
```

```console
export CM_PROVIDERS_ENABLED=vault-pki
export CM_VAULT_URL=https://vault.example.com
export CM_VAULT_AUTH_METHOD=token CM_VAULT_TOKEN=...
export CM_VAULT_PKI_ROLE=web

certmesh config check                                   # settings, storage and destinations
certmesh issue vault-pki --cn api.example.com --san www.example.com
certmesh renew                                          # run this on a schedule
```

The certificate, its chain and the key are now in `certificates/api.example.com/current/`. Every
authority uses the same commands. Only the settings differ.

| Install | Adds |
| --- | --- |
| `certmesh` | Command line and Python library |
| `certmesh[api]` | REST API with metrics |
| `certmesh[mcp]` | MCP server for AI assistants |
| `certmesh[all]` | Both |

## What it guarantees

Each promise is held by the named test. The build fails when a test in this table does not exist.

| Promise | Test |
| --- | --- |
| The key is stored before the authority hears of the request | `test_the_key_is_stored_before_the_authority_hears_of_it` |
| A lost answer never leads to a second order | `test_a_timeout_never_orders_twice` |
| A crash at any point is finished by the next run | `test_a_crash_around_the_order_orders_once` |
| A certificate that does not match the key is never delivered | `test_a_foreign_certificate_is_never_stored` |
| Certificate and key change together, or not at all | `test_a_failed_write_keeps_the_previous_version` |
| Two renewal runs for one authority never overlap | `test_runs_overlap_only_for_different_providers` |
| One failing certificate does not stop the others | `test_one_failure_does_not_stop_the_others` |
| Orders that wait for an approval do not delay the others | `test_slow_orders_do_not_starve_the_others` |
| An order that vanished at the authority is replaced | `test_a_lost_order_is_replaced` |
| One broken Venafi object is not taken for an outage | `test_a_certificate_in_an_error_state_is_no_outage` |
| A typing mistake never switches TLS verification off | `test_tls_verification_never_fails_open` |
| No API route answers without a valid token | `test_every_route_refuses_strangers` |
| A certificate that AWS renewed by itself reaches the destinations | `test_acm_certificates_follow_a_renewal_by_aws` |
| An audit event never contains a key | `test_deliveries_leave_an_audit_trail_without_secrets` |
| A stopped container releases its lease and exits | `test_termination_unwinds_and_releases_the_lease` |

![How a certificate is issued](docs/diagrams/issuance.svg)

## Slow and unreliable upstreams

Trust Protection Platform can take a minute to answer. certmesh expects that by default.

| Pattern | What it does | Venafi default | Other upstreams |
| --- | --- | --- | --- |
| Patient timeout | Waits for one answer | 120 seconds | 30 seconds |
| Total deadline | Bounds an operation with its login, retries and answer | 600 seconds | 120 seconds |
| Retry by cause | Repeats reads. Repeats an order only when it certainly did not arrive | 4 attempts | 4 attempts |
| Backoff | Grows with full jitter and honours `Retry-After` | 1 to 30 seconds | same |
| Circuit breaker | Stops asking an upstream that is down | after 5 failures, for 60 seconds | same |
| Parallel limit | A slow upstream cannot occupy every worker | 10 requests | same |
| Lookup | Finds an order whose answer was lost | by policy folder and name | DigiCert by public key, the rest can be repeated safely |

Everything is a setting. For an exceptionally slow installation:

```yaml
venafi:
  read_timeout_seconds: 240
  operation_deadline_seconds: 1800
```

The REST API answers a new request at once with `202` and works in the background, so callers never
hold a connection open while an authority thinks.

## Renewal

`certmesh renew` continues open requests and renews every managed certificate of which less than a
third of its lifetime remains. It takes them in turn and starts everything before it waits, so a slow
order holds up no other. When half of the time for a renewal is over and there is still no new
certificate, the run fails, so you hear of it weeks before the certificate expires. Run it as often as you like: it does nothing when nothing is due.

```console
certmesh renew --dry-run     # exit code 8 when there is work
certmesh managed             # what is kept renewed
certmesh pending             # what is still open
certmesh history             # past runs, whoever started them
certmesh history --name api.example.com
```

`--provider` limits a run to certain authorities. Each authority has its own lease, so a slow one can
have its own schedule while the others carry on. The Helm chart does that under `renew.providers`:

```yaml
renew:
  providers:
    venafi: {schedule: "5 1 * * *", activeDeadlineSeconds: 7200, runDeadlineSeconds: 6900}
```

### Certificates that AWS renews

ACM renews its own certificates and tells nobody. Name them, and every run compares what ACM holds with
what was delivered last, exports what differs and reports a certificate that AWS has not renewed in time.
The key is decrypted in memory only.

```yaml
acm:
  export: [api.example.com, "*.shop.example.com"]   # or ["*"] for everything exportable
```

### Where certificates go

Files, Vault and AWS Secrets Manager, alone or together. Paths in Vault are templates and may differ by
authority, and the fields can have the names your applications expect:

```yaml
output:
  destinations: [vault]
  vault_path: certificates/{provider}/{year}/{month}/{name}
  vault_paths: {acm: "aws/{name}"}
  vault_fields: {fullchain: full_chain}
```

A path with a date changes with every renewal. Leave the date out when applications read it directly.

### Audit trail

Every request, delivery, export, renewal and revocation writes one structured line to the logger
`certmesh.audit`, whatever the log level is. It names the user, the way in (command line, API or MCP),
the run, the certificate and the place. For Vault it adds the role and the version of the server.

```json
{"event": "certificate_delivered", "source": "api", "user_name": "ann@example.com", "certificate": "api.example.com", "destination": "vault", "location": "secret/certificates/venafi/2026/12/api.example.com", "vault_role": "approle:approle:certmesh"}
```

Set `logging.format` to `json` and let your log platform keep it. `user_name` can be personal data, and
`api.auth.user_name_claims` decides which claim it comes from.

| Exit code | Meaning | Reaction |
| --- | --- | --- |
| 0 | Success | None |
| 1 | Failed, repeating does not help | Alert |
| 2 | Wrong usage | Fix the command |
| 3 | Wrong configuration | Fix the setting named in the message |
| 4 | Not authorized | Fix the credentials |
| 5 | Not found | Check the identifier |
| 6 | Try again later, or the outcome is still unknown | Repeat |
| 7 | Some certificates failed or wait for their next attempt | Read the report |
| 8 | A dry run found work | Run without `--dry-run` |
| 70 | Internal error | Report a bug |

## Containers

The image runs as an unprivileged user, needs no capability and works on a read only file system.
Inside a container, keep state in Vault, in AWS Secrets Manager or on a volume.

```console
docker run --rm --read-only --cap-drop=ALL --env-file certmesh.env ghcr.io/scgis-wales/certmesh:4.0.0 renew
```

* **Amazon ECS**: [task definitions, a schedule and a minimal role](deploy/ecs/README.md).
* **Kubernetes**: a chart with a CronJob and an optional API.

  ```console
  helm install certmesh deploy/helm/certmesh --values my-values.yaml
  ```

* **Your own Python program**: certmesh is a library too.

  ```python
  from certmesh import IssueRequest, issue, open_app, renew

  app = open_app()
  issue(app, "venafi", IssueRequest("api.example.com"))
  report = renew(app)
  print(report.count("renewed"), "renewed,", report.count("failed"), "failed")
  ```

  [`examples/renew_in_python.py`](examples/renew_in_python.py) is a complete program for a scheduled
  task, with signal handling and exit codes.

## REST API

```console
export CM_API_AUTH_ISSUER=https://login.example.com CM_API_AUTH_AUDIENCE=certmesh
certmesh serve
```

| Route | Scope |
| --- | --- |
| `GET /v1/providers` | `certmesh.read` |
| `GET /v1/providers/{provider}/certificates` and `/{certificate_id}` | `certmesh.read` |
| `POST /v1/requests` with a signing request | `certmesh.write` |
| `GET /v1/requests/{identifier}` | `certmesh.read` |
| `POST /v1/renewals` starts a renewal run | `certmesh.write` |
| `GET /v1/renewals`, `GET /v1/renewals/{identifier}` | `certmesh.read` |
| `GET /v1/managed` with the date of the next renewal | `certmesh.read` |
| `POST /v1/revocations` | `certmesh.admin` |
| `GET /healthz`, `GET /readyz` | none |

A renewal run is answered with `202` and an identifier to ask for. Send an `Idempotency-Key`, and a
repeated call returns the same run instead of starting another. The history lives in the state store, so
every server knows every run, those of the CronJobs included.

The server accepts signing requests only, so private keys never travel. It refuses to start without
authentication unless it listens on a loopback address. Metrics are served on their own port. Rate
limits belong to the gateway in front of it.

The command line can use an API in place of the authorities:

```console
certmesh --remote https://certmesh.example.com issue venafi --cn api.example.com
certmesh --remote k8s://platform/certmesh-api:80 list venafi
```

## MCP server

`certmesh mcp` lets an AI assistant answer questions such as "which certificates expire this month?".

```json
{
  "mcpServers": {
    "certmesh": {
      "command": "certmesh",
      "args": ["--config", "/etc/certmesh/certmesh.yaml", "mcp"]
    }
  }
}
```

It only reads. Tools that issue, renew or revoke exist only when `mcp.allow_changes` is true, and
private keys are never part of an answer.

## Authorities

| Provider | List | Issue | Renew | Revoke | Verified against |
| --- | --- | --- | --- | --- | --- |
| `digicert` | yes | yes | yes | yes | Recorded answers built from the vendor documentation |
| `venafi` | yes | yes | yes | yes | Recorded answers built from the vendor documentation, and a slow local server |
| `vault-pki` | yes | yes | yes | yes | A real Vault server |
| `acme` | no | yes | yes | yes | Pebble, the ACME test server, with refused nonces |
| `acm` | yes | `certmesh acm request` | by AWS | no | The `moto` simulator |
| `acm-pca` | no | yes | yes | yes | Recorded answers |

There is no public sandbox for DigiCert and Venafi. Try them against your own test instance before you
rely on them.

## Configuration

Settings live in one YAML file or in the environment, and secrets only in the environment or in mounted
files. A setting that does not exist or has a wrong type stops certmesh, with its name and a suggestion.

* [Configuration reference](docs/configuration.md)
* [Command reference](docs/commands.md)
* [Example file](examples/certmesh.yaml)
* [Migration from version 3](docs/migration.md)
* [Design and reasoning](docs/rfc/0001-reliability-and-resilience.md)

## Development

```console
uv sync
uv run pytest
uv run ruff check . && uv run mypy
```

[CONTRIBUTING.md](CONTRIBUTING.md) explains the conventions, [SECURITY.md](SECURITY.md) how to report a
vulnerability. certmesh is released under the [MIT license](LICENSE).
