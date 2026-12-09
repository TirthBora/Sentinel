# 0003: Technology stack

Status: proposed. Date: 2026-12-08.

| Technology | Purpose | Introduced |
|---|---|---|
| Python, FastAPI, Pydantic | API and validated contracts | Sprint 0 |
| PostgreSQL | System of record | Sprint 0 |
| SQLAlchemy, Alembic | Database access and migrations | Sprint 0 |
| Pytest, GitHub Actions | Tests and CI | Sprint 0 |
| Docker | Local dependencies; later scanner isolation | Sprint 0 |
| Next.js, React, TypeScript, Tailwind CSS, shadcn/ui | Web client | Sprint 0 |
| Playwright | Browser tests | Sprint 0 |
| Semgrep, Gitleaks, OSV-Scanner, Trivy, Bandit | Scanners; license review first | Later |
| Pandas, NumPy, scikit-learn, XGBoost, PyTorch | ML; PyTorch only if simpler models fall short | Later |
| Redis | Job queue and cache, once there are background jobs | Later |
| Object storage | Large raw results and evidence | Later |
| OpenTelemetry | Traces and metrics | Later; structured logs come first |

SQLAlchemy and Alembic are additions to the brief's list, needed for the schema and migrations.
