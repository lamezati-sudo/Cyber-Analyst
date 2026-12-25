# Dependency review · 0.1.0

The local archives contain project sources, lockfiles, synthetic evidence and selected documentation. They exclude installed packages, compiled web assets, databases and container images. The walkthrough shows the lab running on fictional examples. It contains no soundtrack or vendor recordings.

| Surface | Review evidence |
|---|---|
| Browser | [npm lock](../../frontend/package-lock.json) records 170 package paths. The runtime packages React, React DOM and scheduler declare MIT. The lock also lists Apache-2.0, MPL-2.0, ISC, BSD-2-Clause, BSD-3-Clause and BlueOak-1.0.0 across development and platform-specific dependencies. |
| API and analysis | [Python lock](../../backend/uv.lock) contains 47 registry entries. Installed metadata includes MIT for FastAPI, SQLAlchemy and Alembic, BSD-3-Clause for Uvicorn, and LGPL-3.0-only for psycopg and psycopg-binary. Review the bundled native libraries separately before distributing wheels or images. |
| Validation | [Five fixture pins](../../requirements.txt) are installed separately. Their versions can differ from the backend environment. The root file does not pin artifact hashes. |
| Build and storage | The [backend](../../backend/Dockerfile), [frontend](../../frontend/Dockerfile) and [Compose file](../../compose.yaml) select Python, Node, nginx and PostgreSQL images by mutable tags. Exact base image digests and transitive OS notices are outside this source-package review. |

Run `python scripts/check_dependencies.py --list` for the locked inventory. Inspect each installed distribution’s license files and metadata when preparing a binary distribution. The browser build uses npm packages and the backend uses uv. Preserve applicable upstream notices. The package checks cover registry origins and declared integrity formats. They do not verify current advisories or grant distribution rights. Project licensing and any redistribution of bundled dependencies remain pending.
