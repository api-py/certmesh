# Migration from version 3

Version 4 is a rewrite. Plan an hour, and test against a test instance first.

## Before you upgrade

1. Version 4 needs Python 3.13 or newer.
2. The REST API of version 3 does not check credentials on every route. Keep it away from untrusted
   networks until it is replaced.
3. Version 3 did not record what it issued. List your certificates and decide which ones certmesh
   should keep renewing.

## Commands

All providers share the same commands.

| Version 3 | Version 4 |
| --- | --- |
| `certmesh digicert list` | `certmesh list digicert` |
| `certmesh digicert describe` | `certmesh show digicert ID` |
| `certmesh digicert download` | `certmesh download digicert ID` |
| `certmesh digicert order` | `certmesh issue digicert --cn NAME` |
| `certmesh venafi request`, `certmesh vault-pki issue` | `certmesh issue venafi --cn NAME`, `certmesh issue vault-pki --cn NAME` |
| `certmesh venafi renew`, `certmesh venafi renew-bulk` | `certmesh renew` |
| `certmesh renewal check` | `certmesh renew --dry-run` |
| `certmesh renewal run` | `certmesh renew` |
| `certmesh dashboard` | Removed |

Exit codes changed too. The README lists them.

## Settings

Print the new defaults with `certmesh config defaults`, copy what differs from your old file, then run
`certmesh config check`. It names every setting it does not know.

| Change | Reason |
| --- | --- |
| `providers.enabled` must name each provider in use | Nothing contacts a service you do not use |
| Vault is optional | It is needed only for Vault PKI, for state or for credentials |
| All `CM_DASHBOARD_*` and `CM_LOG_S3_*` variables are gone | The web UI was removed |
| Environment names follow the path of the setting | `vault.tls_verify` is `CM_VAULT_TLS_VERIFY` |

## Existing certificates

certmesh renews what it issued. To take over certificates that exist already, choose one of these:

* Issue them once with version 4. From then on they are renewed.
* Set `renewal.scope` to `discovered`. Every certificate the provider lists is then considered. Start
  with `certmesh renew --dry-run` and keep `renewal.max_per_run` low.

## REST API

* Clients send a JWT of your identity provider. The API key exchange is gone.
* `POST /v1/requests` takes a signing request and answers with `202`. Ask for the result at
  `GET /v1/requests/{identifier}`.
* The server no longer creates private keys.
