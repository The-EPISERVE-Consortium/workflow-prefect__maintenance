# workflow-prefect__maintenance

Nightly Prefect flow `maintenance` (08:00 Europe/Berlin) that checks the EPISERVE platform and mails
one report when something is wrong. It repairs nothing. It writes only its Prefect variables, the
artifact `maintenance-findings` and the mail.

## Checks

| Check | Finding |
|---|---|
| `schema.missing_descriptions` | a data file, or a column, without a description |
| `datasets.stale` | a dataset whose record was not updated for 2 days (`weekly`: 8; `limits`: own number of days; `static`: never) |
| `downloads.failed_runs` | failed `download__*` runs since the last report |
| `flows.failed_runs` | failed runs of the other deployments since the last report |
| `flows.stuck_runs` | runs Pending or Running for over 6 h, or Late by over 6 h |
| `health.backups` | a Velero schedule missing, paused, overdue or failed |
| `health.certificates` | a certificate expiring within 14 days or not Ready (not those in `kube-*` namespaces) |
| `health.github_token` | the cluster's `GITHUB_TOKEN` expiring within 14 days (warning), rejected by GitHub (critical) or not set |

Settings, exceptions and thresholds are in `config.yaml`.

## Reporting

- One mail per run with findings; on Mondays an all-clear when there is nothing to report. Every mail
  links the latest report (the artifact).
- A check's watermark (`maintenance__watermark__*`) moves only when the check saw everything, nothing
  of it was withheld and the run was reported. The first run looks back 24 h, never more than 7 days.
- Every check runs in its own process group with a time limit (default 120 s).
- Failed backups are remembered once reported (`maintenance__seen__health__backups`), since Velero
  records no time of failure.
- The artifact starts with a table (each check, what it examined, its findings by severity) and ends
  with `Tested`: every item looked at, by category, with result and detail; problems first.
- After a failed cursor read nothing is written in that run.
- Everything released is sanitized with gitleaks and the flow's own secret values are masked. This
  lowers the risk; it is no guarantee. If sanitizing fails, the text is withheld.
- Parameters: `test_mail=True` only sends a test mail; `debug=True` adds the checks' sanitized output
  to the log.

Mail settings come from the Kubernetes secret `maintenance-mail` (`host`, `port`, `user`, `password`,
`to`), readable by the service account `maintenance` (`episerve-k8s/apps/maintenance/`).

## Add a check

Write a function in `checks/<category>.py`; it yields `Finding`, `Incomplete` (it could not see
everything), one `Tested` per item it looks at, an `Examined` count and, with `needs=("window",)`, a `Cursor`. Import a new module in `checks/__init__.py`,
add a test and its `config.yaml` lines.

```python
@check("health", "disk")
def disk(ctx, settings, cursor):
    yield Finding("health", "disk", "warning", "subject", "message")
```

## Run locally

```bash
python -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/pytest            # needs gitleaks 8.30.1 on PATH for the integration tests
PREFECT_API_URL=https://prefect.episerve.zib.de/api .venv/bin/python -m maintenance.local flows.stuck_runs
kubectl proxy --port=8765 &  # for the health checks
K8S_API_URL=http://127.0.0.1:8765 .venv/bin/python -m maintenance.local health.backups
```

## Deploy

CI builds the image from `main`. Register the deployment with
`PREFECT_API_URL=https://prefect.episerve.zib.de/api python deploy.py`.
