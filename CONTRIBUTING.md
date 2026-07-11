# Contributing

FetchSeal changes should remain small, deterministic, typed, and fail closed.
Security behavior needs a regression test and corresponding documentation when
it changes.

```console
python -m venv .venv
.venv/Scripts/python -m pip install -e ".[dev]"  # Windows
python -m pytest
python -m ruff check .
python -m ruff format --check .
python -m mypy src
python -m build
python -m twine check dist/*
```

The default test suite must not use the public internet. Use an injected
resolver/connector or a local test server. Do not add telemetry, ambient
credentials, dynamic dependency installation, unsafe deserialization, or
security-disable switches.
