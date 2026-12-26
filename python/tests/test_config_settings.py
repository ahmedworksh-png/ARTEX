from __future__ import annotations

import json
from pathlib import Path

import pytest

from artex.config import (
    ConfigError, Database, config_path, default_key_dir, key_dir, load_config,
    postgres_dsn, skill_dir,
)


def test_config_path_precedence_and_missing_file(tmp_path: Path) -> None:
    cwd = tmp_path / "project"
    executable_dir = tmp_path / "bin"
    cwd.mkdir()
    executable_dir.mkdir()
    cwd_file = cwd / "config.json"
    base_file = executable_dir / "config.json"
    base_file.write_text('{"skill_dir":"base-skills"}', encoding="utf-8")
    assert config_path(env={}, cwd=cwd, base=executable_dir) == base_file
    cwd_file.write_text('{"skill_dir":"cwd-skills"}', encoding="utf-8")
    assert config_path(env={}, cwd=cwd, base=executable_dir) == cwd_file
    assert config_path(env={"ARTEX_CONFIG": "explicit.json"}, cwd=cwd, base=executable_dir) == Path("explicit.json")
    assert load_config(env={"ARTEX_CONFIG": str(tmp_path / "missing.json")}).skill_dir == ""


def test_load_config_rejects_malformed_and_legacy_config(tmp_path: Path) -> None:
    path = tmp_path / "config.json"
    path.write_text("{broken", encoding="utf-8")
    with pytest.raises(ConfigError, match="parse config file"):
        load_config(env={"ARTEX_CONFIG": str(path)})
    path.write_text('{"assessment_identification":null}', encoding="utf-8")
    with pytest.raises(ConfigError, match="replaced by task_user_agents"):
        load_config(env={"ARTEX_CONFIG": str(path)})


def test_task_user_agent_config_is_loaded_and_skill_dir_is_created(tmp_path: Path) -> None:
    path = tmp_path / "config.json"
    path.write_text(json.dumps({
        "skill_dir": str(tmp_path / "skills"),
        "task_user_agents": {
            "42": {"reference": "FS-17", "origins": ["https://SHOP.example.test:443/"]},
            "43": {"reference": "", "origins": ["https://shop.example.test"]},
        },
    }), encoding="utf-8")
    cfg = load_config(env={"ARTEX_CONFIG": str(path)})
    assert cfg.task_user_agents.get(42).user_agent == "ARTEX-Assessment/1.0 (engagement=FS-17)"
    assert cfg.task_user_agents.get("43").user_agent == "ARTEX-Assessment/1.0"
    selected = skill_dir(env={"ARTEX_CONFIG": str(path)})
    assert selected == tmp_path / "skills"
    assert selected.is_dir()


def test_skill_and_key_dir_environment_overrides_win(tmp_path: Path) -> None:
    base = tmp_path / "application"
    base.mkdir()
    assert default_key_dir(base) == base / "keys"
    (base / "secret.key").write_text("existing", encoding="utf-8")
    assert default_key_dir(base) == base
    override = tmp_path / "private-keys"
    assert key_dir(env={"ARTEX_JWT_KEY_DIR": str(override)}, base=base) == override.resolve()
    skill_override = tmp_path / "custom-skills"
    assert skill_dir(env={"ARTEX_SKILL_DIR": str(skill_override)}, base=base) == skill_override
    assert skill_override.is_dir()


def test_postgres_dsn_precedence_and_component_encoding(tmp_path: Path) -> None:
    path = tmp_path / "config.json"
    path.write_text(json.dumps({"database": {
        "host": "10.1.2.3", "port": 6000, "user": "u", "password": "p",
        "dbname": "d", "sslmode": "require",
    }}), encoding="utf-8")
    env = {"ARTEX_CONFIG": str(path)}
    dsn, source = postgres_dsn(env=env)
    assert dsn == "postgres://u:p@10.1.2.3:6000/d?sslmode=require"
    assert "database fields" in source
    env["ARTEX_PG_DSN"] = "postgres://envwins/x"
    assert postgres_dsn(env=env)[0] == "postgres://envwins/x"
    env.pop("ARTEX_PG_DSN")
    env.update({
        "ARTEX_PG_HOST": "db.local", "ARTEX_PG_PORT": "6432",
        "ARTEX_PG_USER": "user name", "ARTEX_PG_PASSWORD": "p/ss w@rd?#%",
        "ARTEX_PG_DBNAME": "artex", "ARTEX_PG_SSLMODE": "require",
    })
    dsn, _ = postgres_dsn(env=env)
    assert dsn == "postgres://user%20name:p%2Fss%20w%40rd%3F%23%25@db.local:6432/artex?sslmode=require"


def test_postgres_dsn_rejects_bad_port_and_missing_configuration(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="ARTEX_PG_PORT"):
        postgres_dsn(env={"ARTEX_PG_PORT": "70000"}, cwd=tmp_path, base=tmp_path)
    with pytest.raises(ConfigError, match="no database config found"):
        postgres_dsn(env={"ARTEX_CONFIG": str(tmp_path / "missing.json")}, cwd=tmp_path, base=tmp_path)


def test_database_build_dsn_brackets_ipv6_and_uses_defaults() -> None:
    assert Database(host="2001:db8::1", dbname="d").build_dsn() == (
        "postgres://[2001:db8::1]:5432/d?sslmode=disable"
    )
