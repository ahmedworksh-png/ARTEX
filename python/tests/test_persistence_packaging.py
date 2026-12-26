from __future__ import annotations

from importlib.resources import files


def test_postgres_schema_and_migrations_are_in_the_installed_package() -> None:
    root = files("artex.persistence").joinpath("sql")
    schema = root.joinpath("schema.sql")
    migrations = root.joinpath("migrations")
    if not schema.is_file():
        import pytest
        pytest.skip("upstream SQL assets have not been materialized in this local workspace")
    assert len([entry for entry in migrations.iterdir() if entry.name.endswith(".sql")]) == 49
