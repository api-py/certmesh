# Contributing

## Set up

```console
uv sync
uv run pytest -n auto
```

The integration tests start real servers on local ports. They run when `vault`, `pebble` and `helm` are
on your `PATH`, and are skipped otherwise. CI runs all of them. No test talks to a real authority.

## Conventions

* Behaviour lives in functions and closures. Classes carry data only. A test checks this.
* Nothing is hard coded. A new setting goes into `defaults.yaml` with a comment and into the schema in
  `config.py`. A test compares both.
* Every call to another system goes through `resilience.execute`. Say honestly whether it may be
  repeated.
* Every failure is a class from `errors.py`. Its exit code follows from it.
* Tests assert what a user sees: files, exit codes and requests that were sent.

## Before you open a pull request

```console
uv run ruff format . && uv run ruff check . && uv run mypy
uv run python scripts/generate_docs.py && uv run python scripts/generate_diagrams.py
uv run pytest -n auto --cov
```
