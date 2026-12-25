# Restore the synthetic lab without replacing the original

**Compatibility** · The candidate uses PostgreSQL 17 and schema `010`. At review time there was no previous release tag. The fallback is [dd17f43](https://github.com/lamezati-sudo/Cyber-Analyst/commit/dd17f43a00a656c7a898f640c240231b252c4651), the [verified Week 15 checkout](https://github.com/lamezati-sudo/Cyber-Analyst/actions/runs/51746543953). It uses the same schema, engine and web sources. This procedure is for fictional records on one trusted computer. Never restore an untrusted database archive.

## Before a change

1. Sign out. Stop imports, edits and other writers. Preserve the checkout, original Compose project name, port and the matching ignored `.env`. Keep credentials and backups outside the repository with access restricted to the operator. The logical archive contains account hashes, source bytes, audit history and private notes.
2. Record `git rev-parse HEAD`, `docker compose ps -a`, the PostgreSQL major version, the schema revision and counts below. Retain a redacted exported report and its report ID for comparison. Use a new protected backup directory. In PowerShell, set `$backup` to the absolute path of an unused file there.
3. Run these commands from the original checkout with that project's variables active. Stop if any step fails or the schema differs. The custom archive excludes active session rows. File copying avoids shell-dependent binary redirection.

~~~powershell
docker compose stop web api
docker compose exec -T db psql -U postgres -d lab -Atc "SELECT version_num FROM alembic_version; SELECT count(*) FROM source_events; SELECT count(*) FROM case_reports; SELECT count(*) FROM review_audit"
if (Test-Path -LiteralPath $backup) { throw "Choose an unused archive path" }
docker compose exec -T db pg_dump -U postgres -Fc --exclude-table-data=public.sessions -f /tmp/lab-010.backup lab
if ($LASTEXITCODE) { throw "Backup failed" }
docker compose exec -T db pg_restore --list /tmp/lab-010.backup | Out-Null
if ($LASTEXITCODE) { throw "Invalid archive" }
docker compose cp db:/tmp/lab-010.backup "$backup"
if ($LASTEXITCODE) { throw "Copy failed" }
Get-FileHash -Algorithm SHA256 -LiteralPath $backup
docker compose exec -T db rm /tmp/lab-010.backup
~~~

Keep the digest with a private recovery record and verify it again before restoration. A successful listing alone cannot prove recoverability. Leave the original volume intact. If a healthy original lab is needed immediately, run `docker compose up -d web` in its original checkout and verify `python scripts/check_stack.py`.

## Restore into a separate project

Use a fresh checkout of the known-good commit in a new terminal. Restore the matching credentials file privately. Generate no replacement credentials. Set `$backup` to the verified archive path. Inspect `docker compose ls -a` and `docker volume ls` and choose an unused project name and free loopback port. Keep this shell separate from the original lab.

~~~powershell
$env:COMPOSE_PROJECT_NAME = "cyber-restore-practice"
$env:LAB_PORT = "18179"
docker compose --profile test config --quiet
docker compose up -d --wait db
~~~

Only start the **empty database** at first. The database initialization script creates `lab_api`. Create the restricted importer role before restoring grants. Normal bootstrap sets its password from the restored settings. Check that the following query returns zero before continuing.

~~~powershell
docker compose exec -T db psql -U postgres -d lab -Atc "SELECT count(*) FROM pg_tables WHERE schemaname='public'"
~~~

Stop on any existing table or error. Never use `--clean` against the original database.

~~~powershell
docker compose exec -T db psql -U postgres -d lab -v ON_ERROR_STOP=1 -c "CREATE ROLE lab_import LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE"
if ($LASTEXITCODE) { throw "Role setup failed" }
docker compose cp "$backup" db:/tmp/lab-010.backup
if ($LASTEXITCODE) { throw "Copy failed" }
docker compose exec -T db pg_restore -U postgres -d lab --single-transaction --exit-on-error /tmp/lab-010.backup
if ($LASTEXITCODE) { throw "Restore failed" }
docker compose exec -T db rm /tmp/lab-010.backup
docker compose exec -T db psql -U postgres -d lab -Atc "SELECT version_num FROM alembic_version; SELECT count(*) FROM source_events; SELECT count(*) FROM case_reports; SELECT count(*) FROM review_audit; SELECT count(*) FROM sessions"
~~~

Match the schema and all three counts to the private record. Expect zero sessions. Only then continue.

~~~powershell
docker compose up --build -d web
python scripts/check_stack.py
docker compose --profile tools build importer
~~~

Use a fresh browser profile at the new port. Check the queue, evidence citations, prior cutoff and history. Download the **same archived report** and compare its SHA-256 to the saved copy. Keep the original project and volume until recovery is accepted. If anything differs, stop the recovery project, retain its diagnostic information privately and return to the untouched original checkout and volume. Do not downgrade a newer database in place. If the original schema is incompatible, use a matching pre-change backup in another project.

## Automated rehearsal

The [stack job](../../.github/workflows/ci.yml) calls [check_restore.py](../../scripts/check_restore.py) after the browser test, with the populated, disposable `cyber-analyst-ci` project as its only permitted source. It passes the dump through memory, creates an independently named database volume and compares counts and ordered content hashes for all public application tables except sessions, including both stored export formats. An existing cookie must fail, a fresh login must work and the API queue must match. The test tears down only its own generated recovery target. This rehearsal checks a bounded dataset. It does not verify long-term backup media, encryption, off-site storage or arbitrary cross-version upgrades.
