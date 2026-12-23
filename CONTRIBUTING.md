# Contributing to OVERLORD Linux Intelligence

Thank you for your interest in contributing to OVERLORD.

## Development Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements-dev.txt
```

Start the local development server on loopback:

```bash
export OVERLORD_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
uvicorn app.main:app --host 127.0.0.1 --port 8282 --reload
```

## Verification Checklist

Run the full quality, security, and test suite before opening a pull request:

```bash
ruff check .
bandit -r app -ll
pip-audit -r requirements.txt
pytest -v
```

To verify the container build and Compose configuration locally:

```bash
cp .env.example .env
# Replace REPLACE_WITH_RANDOM_TOKEN in .env with a generated secret
docker compose config --quiet
docker compose build
```

## Coding & Security Guidelines

- Maintain Python 3.12+ type annotations and follow the formatting/lint rules in `pyproject.toml`.
- Keep the platform strictly read-only with respect to host system state; do not add arbitrary shell execution or destructive control endpoints.
- Parameterize all SQL queries and use the `app.main.con()` context manager so SQLite connections always close cleanly.
- Preserve strict CSP compliance in `app/static/`: avoid inline `<script>`, inline `style="..."` attributes, `onclick=` handlers, and `innerHTML`.
- Add or update unit, security, and integration tests under `tests/` for all functional or security changes.

## Licensing

By contributing, you agree that your contributions to existing MIT-licensed portions remain under the MIT License in [LICENSE](LICENSE).
