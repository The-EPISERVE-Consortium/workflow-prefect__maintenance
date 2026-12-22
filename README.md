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
| `code.secrets` | a possible secret (file and line, never the value) in a new commit |
| `code.llm_review` | what `zib/konrad-1x` finds in a new commit: security problems, documentation made wrong |
| `code.dependencies` | HIGH or CRITICAL vulnerabilities with a fix in the images of the running pods and of the flows |

Settings, exceptions and thresholds are in `config.yaml`.

## Code checks

- Repositories: the organisation's public ones that are not forks or archived, plus `extra` (private)
  and `forks` in `config.yaml`. In a fork only what is not in the upstream branch is looked at.
- `secrets` and `llm_review` go along the first-parent commits of the default branch from a checkpoint.
  A first run sets the checkpoint to the head and reviews nothing; a run takes at most 50 commits per
  repository. A step too large for one night continues the next one.
- A unit (a commit to scan, one model call, listing the units of a step) that fails on 3 nights is reported
  as not checked and passed.
- A checkpoint is given up only when the server says it no longer has the commit; a fetch that fails for
  any other reason keeps it. A repository counts as successfully checked only when no new commit is left.
  What is not reviewed (excluded path, binary, too large, possible secret) is listed.
- Each review labels diff and context lines with IDs such as `[L1]`. The model cites an ID and Python
  resolves it to a file, side and line number. Unknown IDs are dropped and counted.
- Each request allows `max_tokens` (16 000 including thinking) and a read timeout of `model_timeout_seconds`
  (300 seconds). After a token cutoff or read timeout the workflow retries once with thinking disabled,
  unless `reasoning_effort: none` is already set. The mail flags fallback reviews as "reviewed without thinking"
  and `findings.json` marks their findings with `without_thinking`. Failed retries follow the three-night rule.
- Model call counts include retries and exclude skipped units. With `debug=True`, look for `llm_call` in the
  pod log for request duration, outcome, thinking mode and token counts. Unavailable counts are null.
  These entries omit prompts, answers and reasoning text.
- A further LLM review of the same commits is one more entry under `code.llm_review.reviews`.
- The mail is an overview (for an image: the counts); `findings.json`, attached to it, has every
  finding with its details (for an image each vulnerability: id, severity, package, installed and fixed
  version, target, advisory link; at most 1000 per image).
- `dependencies` reports every night what is there, also what it reported before; accepted
  vulnerability IDs go to `ignore`. Java libraries are not checked. The vulnerability database takes
  about 2 GB of the pod's disk.
- Each repository (and review) or image has a Prefect variable `maintenance__item__code__<check>__<hash>`
  with its attempts and checkpoint. The flow never deletes one, so a repository that is missing for a
  night keeps its checkpoint; delete the variable of a repository that is gone for good by hand.

## Reporting

- One mail per run with findings; on Mondays an all-clear when there is nothing to report. Every mail
  links the latest report (the artifact).
- A check's watermark (`maintenance__watermark__*`) moves only when the check saw everything, nothing
  of it was withheld and the run was reported. The first run looks back 24 h, never more than 7 days.
- Every check runs in its own process group with a time limit (default 120 s; the code checks 30 to
  60 minutes, with a limit per repository, image or model call).
- Failed backups are remembered once reported (`maintenance__seen__health__backups`), since Velero
  records no time of failure.
- The artifact can be read without a login, so it holds for the code checks only counts and the names
  of what was looked at; their findings are in the mail and its `findings.json`.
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
.venv/bin/pytest            # needs gitleaks 8.30.1 and trivy 0.77.0 on PATH for the integration tests
PREFECT_API_URL=https://prefect.episerve.zib.de/api .venv/bin/python -m maintenance.local flows.stuck_runs
kubectl proxy --port=8765 &  # for the health checks
K8S_API_URL=http://127.0.0.1:8765 .venv/bin/python -m maintenance.local health.backups
# code checks: GITHUB_TOKEN (and ZIB_API_KEY for the review) in the environment, gitleaks on PATH
.venv/bin/python -m maintenance.local code.llm_review --back 3 --only episerve_specs
```

## Deploy

CI builds the image from `main`. Register the deployment with
`PREFECT_API_URL=https://prefect.episerve.zib.de/api python deploy.py`.
