# Contributing to REAPay

Thank you for your interest in contributing to **REAPay** (*Reverse Engineer Anything. Reimagine Everything.*)!

## Core Principles

1. **Pure-Python First**: Keep core deterministic parsers inside `reapay/` functional with Python `>=3.11` standard library only. Any third-party Python binary or database drivers must remain optional behind `importlib.util.find_spec()` checks.
2. **Original Clean-Room Code Only**: All code submitted must be original work licensed under **Apache-2.0**. Do not copy third-party source files or strip upstream license/copyright notices.
3. **Authorized & Safe Analysis Only**:
   - Never call `pickle.loads`, `eval`, or `exec` on untrusted targets.
   - Maintain SSRF protections in `reapay.downloader` and credential redaction in `reapay.api` / `reapay.protocol` / `reapay.storage`.
   - Never execute analyzed binaries or untrusted model checkpoints.

## Development Setup

```bash
git clone https://github.com/<your-username>/reapay.git
cd reapay
npm install
```

Run the backend + frontend dev server on port `3000`:

```bash
npm run dev
```

## Testing & Quality Checks

Before opening a Pull Request, ensure every check passes:

```bash
# 1. Python unit & integration tests
python3 -m unittest discover -s tests -p "test_*.py" -v

# 2. TypeScript typecheck & production build
npm run lint
npm run build

# 3. Live HTTP E2E verification (with server running on port 3000)
python3 tests/e2e/verify_live_server.py
```

## Pull Request Process

1. Fork the repository and create a descriptive feature or bugfix branch.
2. Add or update unit tests under `tests/unit/` for Python changes.
3. Update documentation (`README.md`, `CHANGELOG.md`, or `docs/`) if adding CLI flags, MCP tools, or database dialects.
4. Submit your PR using the repository PR template.
