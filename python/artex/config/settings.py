"""ARTEX runtime configuration loading and PostgreSQL DSN resolution."""

from __future__ import annotations

import json
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping
from urllib.parse import quote, urlencode

from artex.config.assessment import AssessmentConfigError, TaskUserAgents


class ConfigError(ValueError):
    """Raised when an existing configuration file or environment is invalid."""


@dataclass(frozen=True, slots=True)
class Database:
    dsn: str = ""
    host: str = ""
    port: int = 0
    user: str = ""
    password: str = ""
    dbname: str = ""
    sslmode: str = ""

    def build_dsn(self) -> str:
        host = self.host or "127.0.0.1"
        host = host.strip("[]")
        if ":" in host:
            host = f"[{host}]"
        port = self.port or 5432
        sslmode = self.sslmode or "disable"
        authority = host + f":{port}"
        if self.user:
            user = quote(self.user, safe="")
            if self.password:
                user += ":" + quote(self.password, safe="")
            authority = user + "@" + authority
        return f"postgres://{authority}/{quote(self.dbname, safe='/')}?{urlencode({'sslmode': sslmode})}"


@dataclass(frozen=True, slots=True)
class Config:
    database: Database = field(default_factory=Database)
    skill_dir: str = ""
    task_user_agents: TaskUserAgents = field(default_factory=TaskUserAgents)


def base_dir(executable: str | Path | None = None, cwd: str | Path | None = None) -> Path:
    """Return the directory anchoring runtime files.

    Python deployments resolve next to the actual entry-point script/executable;
    interactive and module-only invocations fall back to the current directory.
    """
    raw = str(executable if executable is not None else (sys.argv[0] if sys.argv else ""))
    if not raw or raw in {"-c", "-m"}:
        return Path(cwd or os.getcwd()).resolve()
    candidate = Path(raw)
    if not candidate.is_absolute():
        candidate = Path(cwd or os.getcwd()) / candidate
    try:
        return candidate.resolve().parent
    except OSError:
        return Path(cwd or os.getcwd()).resolve()


def key_dir(
    *, env: Mapping[str, str] | None = None, base: str | Path | None = None
) -> Path:
    values = os.environ if env is None else env
    root = Path(base) if base is not None else base_dir()
    configured = values.get("ARTEX_JWT_KEY_DIR", "").strip()
    selected = Path(configured) if configured else default_key_dir(root)
    return selected.expanduser().resolve()


def default_key_dir(base: str | Path) -> Path:
    root = Path(base)
    if any(os.path.lexists(root / name) for name in ("jwt.key", "secret.key")):
        return root
    return root / "keys"


def config_path(
    *, env: Mapping[str, str] | None = None,
    cwd: str | Path | None = None,
    base: str | Path | None = None,
) -> Path:
    values = os.environ if env is None else env
    override = values.get("ARTEX_CONFIG", "").strip()
    if override:
        return Path(override).expanduser()
    current = Path(cwd or os.getcwd())
    root = Path(base) if base is not None else base_dir(cwd=current)
    candidates = (current / "config.json", root / "config.json")
    for candidate in candidates:
        if candidate.exists():
            return candidate
    return candidates[0]


def load_config(
    *, env: Mapping[str, str] | None = None,
    cwd: str | Path | None = None,
    base: str | Path | None = None,
) -> Config:
    path = config_path(env=env, cwd=cwd, base=base)
    try:
        raw = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return Config()
    except OSError as exc:
        raise ConfigError(f"read config file {path}: {exc}") from exc
    try:
        document = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ConfigError(f"parse config file {path}: {exc}") from exc
    if not isinstance(document, dict):
        raise ConfigError(f"parse config file {path}: top-level JSON value must be an object")
    if "assessment_identification" in document:
        raise ConfigError(
            f"parse config file {path}: assessment_identification was replaced by task_user_agents. "
            "Move each task entry to task_user_agents with its origins list"
        )
    db_raw = document.get("database", {})
    if db_raw is None:
        db_raw = {}
    if not isinstance(db_raw, dict):
        raise ConfigError(f"parse config file {path}: database must be an object")
    try:
        database = Database(
            dsn=_string(db_raw, "dsn"),
            host=_string(db_raw, "host"),
            port=_integer(db_raw, "port"),
            user=_string(db_raw, "user"),
            password=_string(db_raw, "password"),
            dbname=_string(db_raw, "dbname"),
            sslmode=_string(db_raw, "sslmode"),
        )
        skill = _string(document, "skill_dir")
        task_agents = TaskUserAgents.from_dict(document.get("task_user_agents", {}))
    except (ValueError, TypeError, AssessmentConfigError) as exc:
        raise ConfigError(f"parse config file {path}: {exc}") from exc
    return Config(database=database, skill_dir=skill, task_user_agents=task_agents)


def skill_dir(
    *, env: Mapping[str, str] | None = None,
    cwd: str | Path | None = None,
    base: str | Path | None = None,
) -> Path:
    values = os.environ if env is None else env
    configured = values.get("ARTEX_SKILL_DIR", "").strip()
    if configured:
        selected = Path(configured).expanduser()
    else:
        config = load_config(env=values, cwd=cwd, base=base)
        selected = Path(config.skill_dir).expanduser() if config.skill_dir.strip() else (
            (Path(base) if base is not None else base_dir(cwd=cwd)) / "skills"
        )
    try:
        selected.mkdir(parents=True, exist_ok=True)
    except OSError:
        # Matches ARTEX's current contract: mkdir failure is left for consumers
        # that actually need the directory; config resolution itself still returns it.
        pass
    return selected


def postgres_dsn(
    *, env: Mapping[str, str] | None = None,
    cwd: str | Path | None = None,
    base: str | Path | None = None,
) -> tuple[str, str]:
    values = os.environ if env is None else env
    explicit = values.get("ARTEX_PG_DSN", "").strip()
    if explicit:
        return explicit, "environment variable ARTEX_PG_DSN"
    components, provided = _postgres_dsn_from_env(values)
    if provided:
        return components, "environment variables ARTEX_PG_HOST/USER/PASSWORD/DBNAME"
    config = load_config(env=values, cwd=cwd, base=base)
    db = config.database
    path = config_path(env=values, cwd=cwd, base=base)
    if db.dsn.strip():
        return db.dsn.strip(), f"config file {path} (database.dsn)"
    if db.host or db.dbname or db.user:
        return db.build_dsn(), f"config file {path} (database fields)"
    raise ConfigError(
        "no database config found: ARTEX_PG_DSN is not set, "
        "ARTEX_PG_HOST/USER/PASSWORD/DBNAME are not set, and config file "
        f"{path} provides no database (dsn or host/user/dbname). Create the config file "
        "or set the environment variable and retry"
    )


def _postgres_dsn_from_env(env: Mapping[str, str]) -> tuple[str, bool]:
    host = env.get("ARTEX_PG_HOST", "").strip()
    user = env.get("ARTEX_PG_USER", "").strip()
    password = env.get("ARTEX_PG_PASSWORD", "")
    dbname = env.get("ARTEX_PG_DBNAME", "").strip()
    port_text = env.get("ARTEX_PG_PORT", "").strip()
    sslmode = env.get("ARTEX_PG_SSLMODE", "").strip()
    if not any((host, user, password, dbname, port_text, sslmode)):
        return "", False
    port = 0
    if port_text:
        try:
            port = int(port_text)
        except ValueError as exc:
            raise ConfigError(f"ARTEX_PG_PORT {port_text!r} is not a TCP port") from exc
        if not 1 <= port <= 65535:
            raise ConfigError(f"ARTEX_PG_PORT {port_text!r} is not a TCP port")
    return Database(
        host=host, port=port, user=user, password=password, dbname=dbname, sslmode=sslmode
    ).build_dsn(), True


def _string(value: dict[str, object], key: str) -> str:
    item = value.get(key, "")
    if item is None:
        return ""
    if not isinstance(item, str):
        raise TypeError(f"{key} must be a string")
    return item


def _integer(value: dict[str, object], key: str) -> int:
    item = value.get(key, 0)
    if item is None:
        return 0
    if isinstance(item, bool) or not isinstance(item, int):
        raise TypeError(f"{key} must be an integer")
    return item
