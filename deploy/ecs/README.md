# certmesh on Amazon ECS

| File | Purpose |
| --- | --- |
| `renew-task.json` | One renewal run. Starts, finishes open requests, renews what is due, exits |
| `renew-schedule.json` | EventBridge Scheduler entry that starts the run every six hours |
| `api-task.json` | The REST API as a service |
| `task-role-policy.json` | What the task role may do, and nothing more |

Replace the account `111122223333`, the region, the network identifiers and the
Venafi address with your own, then register them:

```console
aws ecs register-task-definition --cli-input-json file://renew-task.json
aws scheduler create-schedule --cli-input-json file://renew-schedule.json
```

## Why this survives a stopped task

ECS can stop a Fargate task at any time. Nothing of value lives in it:

* State, keys and certificates are in Secrets Manager. The root file system is
  read only and the task has no volume.
* The private key is stored before the authority hears of the request. The next
  run finds the open request and finishes it instead of placing a second order.
* On `SIGTERM` the process unwinds, releases its lease and exits with code 143.
  If it is killed instead, the lease expires by itself.
* Two runs at the same time are harmless. The second one finds the lease taken
  and exits with code 6, "try again later".

A slow authority can have a schedule of its own: add `--provider venafi` to the command of
a second schedule. To export certificates from ACM, set `CM_ACM_EXPORT` and give the task role
`acm:ListCertificates` and `acm:ExportCertificate`.

Exit code 7 means that some certificates have a problem and the rest are fine. Alarm
on that code, or on `certmesh_renewal_success` when you use a Pushgateway.
