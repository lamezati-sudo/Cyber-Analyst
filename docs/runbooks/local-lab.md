# Local workspace lab

The web app signs two synthetic users into separate PostgreSQL workspaces. Each starts with one example dataset. Use the [import CLI](evidence-import.md) to add synthetic evidence and inspect provenance, or run the [offline exercise](../../README.md#try-the-investigation) for evidence review. Live monitoring and alert delivery are future work.

## Start from the repository root

Use Docker with Linux containers and the Compose plugin. The host needs Python 3.11 or newer for the helper scripts. The first build downloads public images and packages. No cloud account, provider token, host database or npm installation is needed to start the app.

### Windows PowerShell

Start Docker Desktop with the WSL 2 Linux engine. Open a new PowerShell window after installation. If Docker is missing from the command path, run `$env:Path = "C:\Program Files\Docker\Docker\resources\bin;$env:Path"` in that window.

~~~powershell
docker version
docker compose version
python scripts/setup_lab.py
docker compose --profile test config --quiet
python scripts/check_compose.py
docker compose up --build -d web
python scripts/check_stack.py
~~~

### Ubuntu Linux

Use the Docker Engine and Compose plugin with a user who can already run Docker.

~~~sh
docker version
docker compose version
python3 scripts/setup_lab.py
docker compose --profile test config --quiet
python3 scripts/check_compose.py
docker compose up --build -d web
python3 scripts/check_stack.py
~~~

The startup order is PostgreSQL, a one-shot migration and seed job, FastAPI, then nginx serving the React app. An exited bootstrap container with exit code zero is expected. The smoke test uses separate sessions and signs out. It leaves the application running.

## Try both accounts

Open [127.0.0.1:8080](http://127.0.0.1:8080/). Use that exact host, because the API checks the browser origin. Open the generated `.env` privately in your editor. Copy just the password value for the chosen username. Sign out before switching users or use separate browser profiles.

| Username | Password entry | Workspace | Role | Expected Case 014 summary |
|---|---|---|---|---|
| `north` | `NORTH_PASSWORD` | NovaBank Lab | analyst | Portal summary request |
| `south` | `SOUTH_PASSWORD` | Harbor Lab | reader | Statement export review |

Both users display as Alex Morgan. Both datasets share the same ID. The server checks session validity and current membership on each workspace request. A request for another organization gets the same 404 as an unknown organization. PostgreSQL enforces organization-specific integration references. The API uses a restricted database role. Its read access spans both demo workspaces, so application authorization remains essential.

The analyst opens the investigation queue. The reader opens Datasets. A clean queue is empty until the CLI publishes an investigation. Follow the [review walkthrough](review-api.md) to load six synthetic examples and compare the browser with the saved report.

## Operation and recovery

- Run `docker compose ps -a` for service state. `GET /health/ready` returns an empty 204 when ready and an empty 503 when the API cannot verify the schema or database. A starting or stopped proxy can also cause connection errors.
- Run `docker compose run --rm bootstrap` to repeat migration and seeding. Existing matching users are verified without resetting passwords. Unexpected workspace identities or credentials stop bootstrap. `docker compose run --rm bootstrap alembic upgrade head` only applies migrations.
- Run `docker compose stop` to stop services. Repeat `docker compose up --build -d web` to resume. The named database volume persists. Keep its original `.env`. Setup preserves existing files. Changing a password in the file does not rotate it in PostgreSQL.
- If port 8080 is busy, set an available `LAB_PORT` in `.env` and repeat startup. Use the same port in the browser. Clear conflicting exported variables first. Never publish expanded Compose configuration, the environment file, browser cookies or database logs.
- If the database stops, run `docker compose start db` and repeat the smoke test. During an outage neither a valid cookie nor a new login can retrieve workspace data. An already loaded page may still display earlier results.

## Troubleshooting

| Symptom | Check |
|---|---|
| The Docker command or daemon is unavailable | Run `docker version` and `docker compose version`. Start the Linux engine and wait for both client and server details. The first build needs network access to registries. |
| Startup fails before containers start | Run `python scripts/setup_lab.py` and `docker compose --profile test config --quiet` from the repository root. Keep the generated file alongside `compose.yaml`. Clear conflicting shell variables or start a fresh terminal. |
| Bootstrap exits | Exit code 0 after migration is normal. For a failure check `docker compose ps -a` and inspect `docker compose logs --tail 40 bootstrap` privately. Confirm the project and original credentials. Keep logs private. |
| Sign-in fails or the page shows 401 | The initial sign-in challenge is expected. Use `127.0.0.1`, the configured port, lowercase usernames and only the password value. Check for expired or revoked sessions. Wait for the rate limit to clear after repeated attempts. |
| Original credentials are lost | Preserve the old volume. A new password file will not recover access. Start a separate disposable lab using the steps below. |
| Queue is empty or missing | Sign in as `north` and run the [example loader](review-api.md#open-a-saved-case), then choose **Refresh**. Check that the importer was built in the same Compose project. The reader sees only the catalog. |
| The lab is not ready after restart | Wait for the database and API to become healthy, then repeat `python scripts/check_stack.py`. If upgrading the code, rebuild the web service and importer. |

## Reset without deleting an existing lab

A reset here means a new workspace, with the original volume retained. Different checkouts alone can still select the same project because the Compose file names it explicitly. Stop the original lab and sign out before switching. Use a new browser profile for the fresh lab because cookies for a host can be shared across ports.

1. In a **new terminal** use a fresh checkout of the same revision. Leave the old checkout and its `.env` intact. Run `docker compose ls -a` and `docker volume ls`. Choose a previously unused project name and an available loopback port. The examples assume `cyber-analyst-practice` and `18081` are unused. Change both as needed.
2. Set the following variables for this terminal. Keep using this terminal for all commands in the new project.

**Windows PowerShell**

~~~powershell
$env:COMPOSE_PROJECT_NAME = "cyber-analyst-practice"
$env:LAB_PORT = "18081"
~~~

**Ubuntu shell**

~~~sh
export COMPOSE_PROJECT_NAME=cyber-analyst-practice
export LAB_PORT=18081
~~~

3. Repeat the [startup steps](#start-from-the-repository-root) from the new checkout. Setup generates its own credentials. Open the selected port, for example `http://127.0.0.1:18081/`. Verify the queue begins empty before loading examples.
4. To stop this exercise run `docker compose stop` in the same terminal. Save the project name, port and corresponding checkout for reuse. To resume the original lab, return to its checkout in the original terminal and run `docker compose up -d web`.

This procedure retains both volumes. It does not purge evidence. Removing volumes is destructive. Avoid global cleanup commands and never remove the original volume to troubleshoot credentials.

## Safety boundary

The only published port is nginx on IPv4 loopback. PostgreSQL uses an internal Docker network and has no host port. The test profile has its own internal network, independent password and temporary PostgreSQL data in memory. Only use fictional data on a trusted, single-user machine. Local administrators and Docker operators can inspect credentials and data.

Migration 011 adds published investigation files, indexed pivots and a case journal. See the [NovaBank walkthrough](investigations.md) for the optional second analyst, demo import and ownership handoff.

Readiness is the sole public status endpoint. An anonymous browser receives a 401 sign-in challenge. The session creation endpoint accepts same-origin credentials. Static workspace assets and workspace data require authentication. Session cookies are HTTP-only, SameSite Strict and expire after two hours. Credentials use Argon2id and the server stores session token digests. Migration 010 deletes sessions when an account is disabled. Reactivation requires a new login. A browser may still show previously loaded content until it refreshes.

HTTP on loopback is unencrypted. Keep this port local. Do not use port forwarding, sharing tunnels or public ingress. Before any nonlocal pilot, require authenticated TLS for the browser and protected transport across service boundaries, enforce Secure cookies and the exact HTTPS origin, and review identity, secret management, isolation and logging. This lab is for synthetic data only.

The database volume retains original evidence, quarantine, reports, notes and audit history until explicitly removed. There is no automatic expiry of evidence. Restrict local access to the volume, input directory, credentials and downloads. See the [review and reproduction steps](../evaluation/security-review.md) for scope and limits.

## Verification

~~~sh
docker compose --profile test run --build --rm test
docker compose --profile test stop test-db
~~~

The test runner migrates the separate `lab_test` database twice, checks for schema drift and exercises login, expiry, revocation and tenant isolation. It clears tables in its disposable database. Never point it at a persistent database.

For frontend checks use Node 24 and installed Chrome. Run `npm --prefix frontend ci`, then use `npm --prefix frontend run lint`, `npm --prefix frontend run typecheck`, `npm --prefix frontend test`, `npm --prefix frontend run build` and `npm --prefix frontend run test:browser`. The browser test needs a running lab. For backend checks run `uv sync --locked --python 3.14` in `backend/`, followed by `uv run ruff check app migrations tests ../scripts`, `uv run ruff format --check app migrations tests ../scripts` and `uv run mypy`.

The [workflow](../../.github/workflows/ci.yml) uses a disposable `cyber-analyst-ci` project on a clean runner. Only there, `scripts/check_stack.py --cycle` restarts the stack, stops the database, checks that access fails closed and restores the database. The regular smoke test never stops services. A separate nine-test regression job replays the original behavioral scenarios using public fixtures. Fourteen checkpoint tests compare the public observations against the benchmark keys. The running app has no access to these keys. The same disposable job runs `scripts/check_boundaries.py` against loaded cases to check audit permissions and look for private markers in deployed assets, logs, errors and handoffs.
