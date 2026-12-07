# Sentinel — Security Event API & Mini-SIEM

A FastAPI backend for security event monitoring, extended with a standalone
log-analysis engine (mini-SIEM). The engine normalises raw SSH/auth, Apache/Nginx
and firewall logs into a common event model and runs five MITRE ATT&CK-mapped
detections, producing a Markdown incident report.

[![CI](https://github.com/arnavj10321/-sentinel-backend/actions/workflows/ci.yml/badge.svg)](https://github.com/arnavj10321/-sentinel-backend/actions/workflows/ci.yml)

## Live demo

| What | URL |
|------|-----|
| API root / docs | <https://sentinel-backend-arnav.fly.dev/docs> |
| Health check | <https://sentinel-backend-arnav.fly.dev/health> |
| Public SIEM report | <https://sentinel-backend-arnav.fly.dev/v1/analyze/demo> |

`GET /v1/analyze/demo` runs the detection engine over bundled synthetic logs and
returns a full Markdown incident report — no authentication required.

## Features

- JWT authentication (bcrypt password hashing, HS256 tokens) and role-based access
- Security event CRUD with filtering by severity, type and source IP
- Database-backed brute-force alerting on repeated failed logins
- Redis-backed login rate limiting with an in-memory fallback
- Audit logging for logins and event changes
- SIEM engine: three log parsers, five detection rules, incident reporting
- Automated tests (pytest), linting (ruff), security scanning (bandit), GitHub Actions CI

## Detections

| Rule | MITRE ATT&CK | Severity | Logic |
|------|--------------|----------|-------|
| SSH brute force | T1110 | High | ≥ 5 failed logins from one IP within 60 s |
| Port scan | T1046 | Medium | ≥ 15 distinct destination ports from one IP within 30 s |
| SQL injection | T1190 | High | URL-decoded path matches SQLi patterns |
| Web scanner | T1595 | Medium | User-Agent matches a known scanning tool |
| Account compromise | T1078 | Critical | Successful login after ≥ 5 failures from the same IP |

## Architecture

```
API path:   HTTP -> FastAPI route -> auth/rate-limit -> SQLAlchemy -> PostgreSQL
SIEM path:  raw logs -> parsers.py -> Event objects -> rules.py -> report.py
```

- `main.py` — FastAPI application and routes
- `models.py` / `schemas.py` — database models and request/response models
- `auth.py` / `security.py` — authentication, RBAC, rate limiting, audit helpers
- `detection.py` — database-backed brute-force alerting
- `parsers.py` — SSH/auth, Apache and firewall log parsers
- `rules.py` — detection rules and the detection engine
- `report.py` — Markdown incident report rendering
- `siem.py` / `simulate.py` — command-line analyser and synthetic log generator

## Quickstart (local)

Requires Python 3.13. PostgreSQL and Redis are only needed for the API routes
that touch the database; the SIEM engine and the test suite run without them.

```bash
python -m venv .venv
.venv\Scripts\activate          # Windows
pip install -r requirements.txt

cp .env.example .env            # adjust if you run PostgreSQL/Redis

# Run the SIEM over synthetic logs
python simulate.py
python siem.py logs/auth.log logs/access.log logs/firewall.log -o report.md

# Start the API
uvicorn main:app --reload
```

Open <http://localhost:8000/docs> for the OpenAPI docs.

## API endpoints

| Method | Path | Auth | Purpose |
|--------|------|------|---------|
| GET | `/health` | – | Health check |
| POST | `/auth/register` | – | Create a user |
| POST | `/auth/login` | – | Obtain a JWT |
| GET | `/auth/me` | JWT | Current user |
| POST | `/v1/analyze` | JWT | Analyse raw log lines, return detections |
| GET | `/v1/analyze/demo` | – | Run the engine over bundled logs, return the report |
| POST | `/events` | Admin | Store a security event |
| GET | `/events` | JWT | List/filter events |
| GET/PATCH/DELETE | `/events/{id}` | JWT / Admin | Read, update, delete an event |
| GET | `/alerts` | Admin | List alerts |
| GET | `/audit-logs` | Admin | List audit log entries |

`POST /v1/analyze` accepts a JSON array of raw log lines and caps input at
500 lines of at most 2000 characters each.

### Example

```bash
curl -X POST https://sentinel-backend-arnav.fly.dev/v1/analyze \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '["Jan 10 12:00:00 web01 sshd[1]: Failed password for invalid user admin from 203.0.113.66 port 40001 ssh2"]'
```

## Tests

```bash
pytest -q
ruff check .
bandit -c bandit.toml
```

Tests use an in-memory SQLite database and a fake Redis client, so no external
services are required.

## Security notes

- Passwords are hashed with bcrypt over a SHA-256 digest.
- Login attempts are rate limited per client IP. Redis is used when `REDIS_URL`
  is set; otherwise the app falls back to an in-memory counter.
- JWTs are signed with `SECRET_KEY`; set a long random value in production.
- Admin-only endpoints are protected by `require_admin`.
- Set `SECRET_KEY`, database credentials and `REDIS_URL` through the platform's
  secret store, never in source control.
- Do not run `seed_admin.py` with its default password on a public deployment.
- The database-backed brute-force alerting in `detection.py` only runs on events
  submitted through the API; the SIEM engine is read-only and does not modify it.

## Deployment

The app runs on Fly.io in the Singapore region (`sin`), with a Fly Postgres
database attached and schema migrations applied automatically on each deploy:

```bash
fly deploy
```

The `release_command` in `fly.toml` runs `alembic upgrade head` before the new
version starts. `DATABASE_URL` and `SECRET_KEY` are provided as Fly secrets.
