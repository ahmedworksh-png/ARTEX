# ARTEX Python migration workspace

This directory is the native Python implementation workspace. It is introduced
alongside the original Go implementation; the Go application remains untouched
while contracts are audited and parity is established.

## Current status

The first foundation slice contains typed domain records, conservative target-scope
authorization, and a concurrency-safe execution-budget ledger. These modules are
not a replacement for ARTEX's Go planner, worker, database, proxy, sandbox, or API.
The migration ledger in docs/PYTHON_MIGRATION_LEDGER.md is authoritative for what
has and has not been ported.

## Development

    python -m pip install -e '.[test,dev]'
    PYTHONPATH=python python -m pytest

Python package source lives under python/artex; tests live under python/tests.
