# RFC 0001: Reliability and resilience

| Field | Value |
| --- | --- |
| Status | Accepted, implemented in 4.0.0 |
| Author | Dejan Gregor |
| Date | 24 December 2026 |

## 1. Summary

certmesh 4 is a rewrite for unattended work. An audit of 3.0.38 found that the features people rely on
most did not hold under real conditions. This document records what was found, which rules follow from
it, how the new design meets them and what was decided against.

## 2. Motivation

### 2.1 Certificates renew far more often

The CA/Browser Forum ballot `SC-081v3` shortens the lifetime of public TLS certificates.

| From | Maximum lifetime |
| --- | --- |
| 15 March 2026 | 200 days |
| 15 March 2027 | 100 days |
| 15 March 2029 | 47 days |

A certificate that was renewed once a year will be renewed eight times or more. Nobody watches that.
Automation is then only as good as its behaviour on a bad day.

### 2.2 What the audit of 3.0.38 found

Each finding has a test in version 4.

| Finding in version 3 | Test in version 4 |
| --- | --- |
| The REST API answered provider routes without checking credentials | `test_every_route_refuses_strangers` |
| `renewal check` succeeded without contacting any provider | `test_a_certificate_is_renewed_once_when_due` |
| `digicert order` reported success and stored neither key nor certificate | `test_issue_delivers_and_remembers` |
| One read timeout made `digicert order` send a paid order twice | `test_a_timeout_never_orders_twice` |
| The DigiCert download accepted only a ZIP archive, although PEM is the documented format | `test_downloads_may_be_zip_or_pem` |
| Listing certificates crashed on real answers | `test_listing_reads_every_page` |
| The circuit breaker never opened, because its state was created again on every call | `test_the_breaker_is_shared_between_operations` |
| HTTP 500, 502, 503 and 504 were not retried | `test_reads_survive_transient_answers` |
| `venafi download` renewed the certificate | `test_download_does_not_renew` |
| A mistyped value switched TLS verification off | `test_tls_verification_never_fails_open` |
| Rewritten key files kept permissions that were too open | `test_files_are_private_even_when_they_existed` |
| A bulk renewal succeeded when every renewal failed | `test_failed_renewals_exit_seven` |
| API handlers waited up to 30 minutes for an authority inside one request | `test_a_request_is_answered_at_once_and_finished_in_the_background` |
| The renewal kept no state and took no lock | `test_runs_never_overlap` |
| The Let's Encrypt provider could not complete a challenge | `test_acme_with_real_validation` |

### 2.3 Why a passing suite missed it

The old suite had 1,650 tests and 86 per cent coverage. Each layer was tested against a stand in for its
neighbour, so no test saw what a user sees. Coverage measured which lines ran, not whether the product
worked.

## 3. Rules

| Rule | Statement |
| --- | --- |
| Durable key first | A key is stored before any request that depends on it leaves the process |
| Success means verified | Success is reported after key and certificate match and every destination has them |
| At most once | An unclear order is looked up, never sent again |
| Every call is bounded | Timeouts, retries, deadline, breaker and parallel limit for every upstream |
| Complete or absent | A failed write never damages the previous version |
| Fail early | Configuration is validated before the first side effect |
| Exit codes are a contract | Automation can tell a repeatable failure from a final one |
| Runs converge | `renew` can run at any time, and an interrupted command continues instead of ordering again. A finished `issue` that is repeated orders a new certificate on purpose |
| Closed by default | No API request reaches a provider without a valid token |
| Claims are tested | References are generated, and promises in the README name their test |

## 4. Design

![Architecture](../diagrams/architecture.svg)

### 4.1 One interface for every authority

A provider is a frozen record of functions: `submit`, `poll`, `find`, `list_certificates`, `describe`,
`download` and `revoke`. An operation that an authority does not offer is absent. The command line, the
library, the API and the MCP server work with this interface only. A remote certmesh API is one more
implementation of it.

### 4.2 Guard for each upstream

`resilience.execute` surrounds every call to another system.

1. **Retry by cause.** Failures are classified once, at the edge: configuration, authentication, not
   found, rejected, transient. Only transient failures are repeated. A request that creates something is
   repeated only when it certainly was not processed: no connection was made, or the server answered 429.
2. **Backoff** grows with full jitter and honours `Retry-After`.
3. **Deadline.** Retries, pauses and the reading of an answer stop when the time for the operation is
   used up. A submission has one limit for everything it needs, a login and a queue included, and
   nobody else touches the request before that limit has passed.
4. **Breaker.** One for each upstream, created when the application starts. Rejections do not count,
   and neither does an error that concerns a single certificate, such as the error state of Venafi.
5. **Bulkhead.** A limit for parallel requests keeps one slow upstream from taking every worker.

Venafi Trust Protection Platform regularly needs up to a minute for an answer. It therefore has its own
timeout of two minutes and a deadline of ten. When an answer is lost anyway, the request is found
again by its policy folder and name.

### 4.3 Durable requests

![Issuance](../diagrams/issuance.svg)

A request is a record with a stage: pending, submitted, issued. Every change is a write that succeeds
only on the expected version. Two processes can therefore never work on the same request.

An interrupted `pending` record is ambiguous: the order may have arrived. The next run waits until the
first attempt must have ended, then looks the order up. It orders only when the authority does not know
the request. An order that no longer exists at the authority is given up and replaced. ACM Private CA
recognises a repeated request for a few minutes only, so a crash can cost a second certificate there,
for the same key. Where an authority has no lookup and repeating is not harmless, certmesh stops and says so.

### 4.4 Storage

State lives in files, Vault KV version 2 or AWS Secrets Manager. The interface is small: read, write on
version, delete, list. Secrets Manager has no conditional write, but moving the current label away from a
named version is conditional, and that is used instead.

Files are written to a temporary name, flushed and renamed. A certificate is a directory below
`versions`, and the link `current` is switched when all of its files are complete.

### 4.5 Renewal

A run takes one lease per authority, which expires by itself, finishes open requests, then renews what is due. The
threshold is a fraction of the lifetime, so it fits 200 days as well as 47. A limit for each run keeps a
mass expiry from becoming a mass order.

### 4.6 REST API

The API takes signing requests, so it never sees a key. It records the request, answers with `202` and
works in the background within a limit. The record store holds the state, so every replica can answer.

### 4.7 MCP server

The server offers the same operations to AI assistants. Reading is always possible. Tools that change
something are registered only when `mcp.allow_changes` is true, so an assistant cannot be talked into
using them.

## 5. Decisions

| Decision | Reason |
| --- | --- |
| Remove the web UI | Unattended work does not need it, and it was a large part of the code and of the attack surface |
| Same commands for every provider | Less to learn, less to test |
| Functions and closures instead of classes | State is passed visibly. Classes carry data only |
| `requests` instead of `hvac`, `httpx` and `acme` | One transport with one set of rules for failures |
| No `tenacity` | Its decorators cannot express a deadline, a breaker and "only if not processed" together |
| No queue and no database | The state store with conditional writes is enough |
| Rate limits stay outside | The gateway in front of the API knows its clients better |

## 6. Verification

| Part | Verified against |
| --- | --- |
| Vault PKI, KV and login | A real Vault server |
| ACME | Pebble, which refuses every fifth nonce |
| ACM, Route 53, Secrets Manager | The `moto` simulator |
| Amazon ECS files | The service model of the AWS SDK |
| DigiCert, Venafi | Answers built from the vendor documentation |

The suite interrupts the issuance at each stage and each file system operation of a delivery, and runs on
Python 3.13, 3.14 and 3.15.

## 7. Known limits

1. DigiCert and Venafi were not tested against a live service.
2. Secrets Manager lists new names after a delay. A request that was opened a moment ago may be missing
   from a list, but never from a direct read.
3. A Vault token that is given directly is not renewed. Use a login method for long running processes.

## 8. References

1. [Ballot SC-081v3](https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/)
2. [RFC 8555, Automatic Certificate Management Environment](https://www.rfc-editor.org/rfc/rfc8555)
3. [RFC 9457, Problem Details for HTTP APIs](https://www.rfc-editor.org/rfc/rfc9457)
4. [Model Context Protocol](https://modelcontextprotocol.io)
