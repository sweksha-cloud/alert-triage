# When an alert fires

The commands assume the local cluster. Set this first:

```sh
alias k="kubectl --context kind-triage -n triage"
```

Dashboard: `kubectl --context kind-triage -n monitoring port-forward svc/grafana 3000`, then open http://127.0.0.1:3000.

If something was released in the last hour, undo it first and ask why later: `k rollout undo deployment/web deployment/worker`.

## Scans are late or failing

1. `k get pods`. Workers that restart with `OOMKilled` need a higher memory limit in `deploy/k8s/worker.yaml`.
2. `k logs -l app=worker --tail=200 | grep failed` shows the reason for each failure.
3. If the queue is long and there are six workers, it's simply busy. Raise `maxReplicaCount`, after checking the AI rate limit can take it.
4. If the failures name one outside service (OSV, GitHub, PyPI, Claude), check its status page. Scans are retried after 5, 20 and 80 seconds, then given up on. When the service is back, follow "Scans were given up on".

## The queue is stuck

1. `k get pods -l app=worker`. None running: `k describe scaledobject worker` says why the autoscaler isn't adding any.
2. Workers running but idle: `k logs -l app=worker --tail=50`. Repeated `database_down` means the database is the real problem.
3. See what's being worked on:
   ```sh
   k exec postgres-0 -- psql -U triage -c "select id, repo, attempts, worker, lease_until from scans where status = 'running'"
   ```
   A lease in the past is picked up by the next free worker. Nothing needs to be unlocked by hand.

## Scans were given up on

```sh
k exec postgres-0 -- psql -U triage -c "select id, repo, error from scans where status = 'dead' and finished > now() - interval '1 day'"
```

A repo that doesn't exist, or a mistake in its `.alert-triage.toml`, will fail again, so tell its owner. If the cause is fixed, send them round again:

```sh
k exec postgres-0 -- psql -U triage -c "update scans set status = 'queued', attempts = 0, run_after = now(), finished = null where status = 'dead' and finished > now() - interval '1 day'"
```

## The website is down

1. `k get pods -l app=web`. `Init:Error` is the migration: `k logs deploy/web -c migrate`.
2. Pods running but not ready: `k describe pod -l app=web`.
3. GitHub doesn't resend webhooks by itself. Afterwards, use "Redeliver" in the repo's webhook settings, or the next push will cover it. Sending one twice is harmless.

## The database is unreachable

1. `k get pod postgres-0` and `k logs postgres-0`.
2. If it's restarting, wait. Web pods answer 503 meanwhile, workers keep retrying, and neither needs a restart.
3. If its data is damaged, restore last night's backup into an empty database. Scans asked for since then are lost, so push or ask again. I practiced these steps on December 31, 2026, and they took about a minute.
   ```sh
   k scale deployment/web statefulset/postgres --replicas=0
   k annotate scaledobject worker autoscaling.keda.sh/paused-replicas=0
   k delete pvc data-postgres-0                      # this deletes the damaged data
   k scale statefulset/postgres --replicas=1
   k create job restore --from=cronjob/backup --dry-run=client -o json \
     | jq '.spec.template.spec.containers[0].args = ["pg_restore -h postgres -U triage -d triage --exit-on-error \"$(ls -1t /backups/*.dump | head -1)\""]' \
     | k apply -f -
   k wait --for=condition=complete job/restore --timeout=120s
   k scale deployment/web --replicas=2
   k annotate scaledobject worker autoscaling.keda.sh/paused-replicas-
   ```
