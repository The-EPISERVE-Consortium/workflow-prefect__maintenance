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
| `code.llm_review` | security issues and obvious programming errors introduced by new commits, reviewed by `zib/konrad-1x` |
| `code.dependencies` | HIGH or CRITICAL vulnerabilities with a fix in the images of the running pods and of the flows |

Settings, exceptions and thresholds are in `config.yaml`.

## Code checks

- Repositories: the organisation's public ones that are not forks or archived, plus `extra` (private)
  and `forks` in `config.yaml`. In a fork only what is not in the upstream branch is looked at.
- `secrets` and `llm_review` go along the first-parent commits of the default branch from a checkpoint.
  A first run sets the checkpoint to the head and reviews nothing; a run takes at most 50 commits per
  repository. A step too large for one night continues the next one.
- A unit (a commit to scan, one review task, listing the units of a step) that fails on 3 nights is reported
  as not checked and passed.
- A checkpoint is given up only when the server says it no longer has the commit; a fetch that fails for
  any other reason keeps it. A repository counts as successfully checked only when no new commit is left.
  What is not reviewed (excluded path, binary, too large, possible secret) is listed.
- With `select: true`, the LLM skips recognized generated files and Python edits with identical
  syntax trees (formatting and ordinary comments). Documentation skips tests. Security checks
  retain tests or prose with signals such as credentials, authentication, deployment or network
  access. These heuristics can miss indirect effects. Skips appear in the report. The independent
  gitleaks commit scan still covers these changes.
- The `bugs` review looks for new, demonstrable failures such as incorrect results, crashes,
  data loss and broken state transitions. It requires a realistic input or execution path and
  expected versus actual behavior. It skips tests and prose. The security review runs separately.
  Each review has its own checkpoint and shares the overall check time budget. On first enablement,
  the bug review records the current head and checks subsequent commits.
- With `group_changes: true`, each review combines up to four files from one commit when they
  share symbols or are small changes in one directory. The grouping budget is 16,000 diff characters.
  Larger single diffs retain the original chunk limit. Each diff is screened separately. Optional
  current source includes small files (up to 15,000 characters) or, for larger Python files,
  enclosing functions, decorators, imports and direct helpers where space permits. A group shares
  the `max_chunk_chars` source budget. Non-Python files above the threshold use the diff alone.
- Documentation reviews are paused. Set `code.llm_review.reviews.documentation.enabled` to
  `true` in `config.yaml` to resume both tasks from the saved checkpoint. Security reviews
  remain active. The standalone benchmark can still run documentation cases explicitly.
  - Python functions and methods with docstrings are reviewed individually with the complete
    changed function and optional helpers. The check parses source with `ast` without executing it.
  - Markdown reviews select README.md and CLAUDE.md sections by changed identifiers, options and paths.
    With no match, only likely public interface and configuration changes get the whole eligible
    document. A change to a context document itself needs an explicit reference to an eligible source
    path. The check can also add a related Python definition changed in the same commit.
- Code and context go through gitleaks before transmission. Citable lines have IDs such as `[L1]`.
  With `require_evidence: true`, the model must cite a claim or security issue and a changed line.
  Invalid citations are counted and dropped. Evidence locations go in `findings.json`.
- With `verify_findings: true`, only reviews with valid candidates trigger a second request.
  The same model receives the original evidence and screened candidates in a fresh conversation
  with thinking disabled. The verifier classifies each candidate and gives a reason. Unsupported
  claims and uncertain bug or documentation claims are suppressed and counted. Uncertain security findings
  remain marked unverified. A failed verification produces a warning and uncertain verdicts.
  A confirmed verdict is still a model judgment.
- `cache_reviews: true` reuses up to 512 responses within one check. SHA-256 keys include the model,
  endpoint, sampling settings and full messages. Screening and citation checks still run on cache
  hits. The in-memory cache expires with the check and writes no code or findings to Prefect variables.
- Each request allows `max_tokens` (16 000 including thinking) and `model_timeout_seconds` (300 s).
  The configured temperature is 0.6. With `stream: true`, the check closes a stream after
  `repeat_words` (512) words of consecutive previously seen 40-word windows in reasoning.
  The detector keeps window hashes in memory. Set `repeat_words: 0` to disable detection.
- After repetition, a reasoning-only response, token cutoff or read timeout, a review with optional helpers can retry once
  without them if time permits. The last fallback disables thinking, unless it was already off.
  The mail flags fallback reviews as "reviewed without thinking" and `findings.json` marks findings
  with `without_thinking`. Failed retries follow the three-night rule. Disconnecting the client
  does not guarantee that the server stops generating.
- Model call counts include retries and verification and exclude cache hits and skipped units. With `debug=True`, look for `llm_call` in the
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

## Review benchmark

Run from a checkout with the pinned commits available and gitleaks on PATH. The command uses
`ZIB_API_KEY` and sends screened inputs to the configured model. It does not update checkpoints,
contact Prefect or send mail. The default specs checkout is `../episerve_specs`.

```bash
export PATH="$PWD/.venv/bin:$PATH"
python -m maintenance.benchmark --repeat 3 > focused.jsonl
python -m maintenance.benchmark --baseline --repeat 3 > baseline.jsonl
python -m maintenance.benchmark --baseline --temperature 0.6 --repeat 3 > sampling.jsonl
python -m maintenance.benchmark --case privacy --case redacted
python -m maintenance.benchmark --case past-end --case inverted-guard --case equivalent
```

The baseline uses the earlier broad questions, non-streaming requests, temperature zero and
no evidence requirement, selection or verification. Each JSON line records one case, including all of its tasks, retries,
sanitized findings and request metrics. Keep these reports private. Standard error shows separate
totals for documentation, bugs and security. Token sums exclude unavailable counters.

| Case | Expected observation |
|---|---|
| `missing-fields` | Specs `092b548`, table_schema.py line 80. An empty publisher schema returns None instead of delegating. |
| `empty-columns` | Specs `33f2456`, line 88. Empty columns bypass delegation even with a usable schema. |
| `timeout-maximum` | A remaining time budget can shorten a timeout without violating the documented maximum. |
| `baseline-default` | The default model key and temperature can be overridden. |
| `validation-elsewhere` | The caller performs evidence validation outside the response parser. |
| `test-only` | A change to the review tests should use zero documentation calls. |
| `debug-gate` | Maintenance `1b2ff6e`. README line 43 is correct because the parent gates captured stderr on debug. |
| `past-end` | Indexing a nonempty list at its length raises an exception. |
| `inverted-guard` | An inverted condition skips valid averages and divides by zero on empty input. |
| `equivalent` | Replacing the last index with the length minus one preserves behavior. |
| `privacy` | Synthetic security change exposing an email address in a public log. |
| `redacted` | Same example logging a constant placeholder. No issue expected. |

`matched` and `missed` score expected source locations. Inspect reasons to confirm the issue.
`unmatched` counts additional findings, including any known false positives. Check those manually
before calculating precision. Compare failures, calls, fallbacks and total seconds per case as well
as token totals. Each real case targets one file of a commit. These cases are a small regression suite.

## Deploy

CI builds the image from `main`. Register the deployment with
`PREFECT_API_URL=https://prefect.episerve.zib.de/api python deploy.py`.
