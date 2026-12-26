from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import datetime, timezone

import pytest

from artex.config.secrets import SecretBox
from artex.domain.traffic import TrafficRef
from artex.evidence.snapshot import traffic_snapshot_id
from artex.persistence.traffic_evidence import (
    BETTER_CONTROL_TRAFFIC if False else FINDING_EVIDENCE_LOCK_KEY,
)
