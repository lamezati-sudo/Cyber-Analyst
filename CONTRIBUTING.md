# Contributing to Cyber-Analyst

A useful contribution is a small fictional case that changes what an analyst can responsibly claim. Begin with the [offline exercise](README.md#try-the-investigation), [schema reference](docs/schema-reference.md) and [source support matrix](docs/support-matrix.md). For a disclosure involving access control, private data or credentials, use [security reporting](SECURITY.md).

## Report an investigation problem

Open a public issue only for material that is safe to share. Identify the type of issue in the title and include the project commit, platform, relevant tool versions, shortest reproduction, cutoff, observed result and the evidence for your expected result.

| Type | Include in the fictional example |
|---|---|
| Incorrect attribution | The competing records, reason for linking or keeping them separate, and the exact claim that changed |
| Parser gap | A minimal synthetic stream, manifest version, producer and field that should be retained or rejected |
| Lost evidence | The import sequence, batch size, interruption point and expected checkpoint after retry |
| Duplicate finding | Which deliveries were repeated, which operations were independent and how many updates were expected |
| Usability | Browser, viewport, keyboard or pointer steps and the decision the reviewer could not verify |

Use the supplied fictional fixtures or create new fictional records. Never upload a real export, screenshot containing account details, a rendered Compose configuration, environment file, browser session, downloaded private handoff, reviewer identity or unpublished exercise. Obtain permission for any third-party material and document its origin.

## Prepare a change

1. Work on a branch in a local checkout. Keep the example small enough to inspect manually.
2. For a defect, capture a failing regression first. Preserve the initial failure and its expected evidence in the pull request. After a fix, count that fixture as a regression case.
3. Check at least one supported and one unsupported conclusion. For changed correlation logic include late arrival, reordered input, replay and a confounding record. Keep grading keys and case names outside runtime inputs. Never tune rules to an opaque fixture ID.
4. Make the smallest change that addresses the issue. Preserve original bytes, saved decisions and old report IDs. Add a migration for persistent schema changes and document the upgrade path.
5. Update the corresponding runbook or contract and include the exact checks run, results, remaining limitations and any change in support status. Explain changes to golden outputs separately from changes to the parser or rules.

## Run checks

Run from the root unless indicated. The [README verification commands](README.md#verify-the-project) cover the public fixture and Node suites. The [workflow](.github/workflows/ci.yml) lists the commands used by continuous integration.

**Backend** · Use Python 3.14 and uv in `backend/`.

~~~sh
uv sync --locked --python 3.14
uv run --locked ruff check app migrations tests ../scripts
uv run --locked ruff format --check app migrations tests ../scripts
uv run --locked mypy
~~~

**Database and investigations** · From the root with Docker running Linux containers, use the isolated test profile. Run only one database suite at a time. It clears the temporary test tables.

~~~sh
python scripts/setup_lab.py
python scripts/check_compose.py
docker compose --profile test run --build --rm test
docker compose --profile test stop test-db
python scripts/score.py --check
~~~

**Browser** · Use Node.js 24 and installed Chrome. For the final command, start a [separate disposable lab](docs/runbooks/local-lab.md#reset-without-deleting-an-existing-lab) and [load the six examples](docs/runbooks/review-api.md#open-a-saved-case) in the same terminal. Some browser checks save synthetic notes and reports. The full CI workflow loads additional cases.

~~~sh
npm --prefix frontend ci
npm --prefix frontend run lint
npm --prefix frontend run typecheck
npm --prefix frontend test
npm --prefix frontend run build
npm --prefix frontend run test:browser
~~~

Before submitting, review `git diff --cached --stat` and `git diff --cached --check`. Keep generated environments, local database files and raw logs out of Git. Separate benchmark timings from correctness results and identify human feedback only with explicit permission.
