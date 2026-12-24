# Security policy

## Supported versions

| Version | Supported |
| --- | --- |
| 4.x | yes |
| 3.x and older | no, please upgrade |

## Report a vulnerability

Please use [private vulnerability reporting](https://github.com/api-py/certmesh/security/advisories/new)
and do not open a public issue. Describe the version, the setup and the steps that show the problem.
You will get an answer within seven days.

## What certmesh protects

* Private keys are stored with mode 0600, in Vault or in AWS Secrets Manager. They never appear in
  output, logs, error messages, API answers or MCP answers.
* Open requests contain private keys as well. Protect the state store like the certificates themselves.
* TLS verification is on. Only the exact words for "no" switch it off.
* The API refuses to start without authentication unless it listens on a loopback address.
* The image runs without privileges and works on a read only file system.
