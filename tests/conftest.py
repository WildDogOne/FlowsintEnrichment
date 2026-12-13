"""Test wiring: make the repo's `custom/` tree importable as `flowsint_enrichers.custom`.

In production the Dockerfile copies this directory into the installed
flowsint_enrichers package; locally we append the repo root to the package's
__path__ so `flowsint_enrichers.custom.*` resolves identically in tests.
"""

import os
from pathlib import Path

# flowsint_core.core.auth raises at import time without AUTH_SECRET
# (upstream dev flow generates one into .env via `make setup`).
os.environ.setdefault("AUTH_SECRET", "test-secret-not-used-anywhere")
os.environ.setdefault("REDIS_URL", "redis://127.0.0.1:6379/0")

import flowsint_enrichers  # noqa: E402
import pytest  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[1]


def pytest_configure(config):
    repo_root = str(REPO_ROOT)
    if repo_root not in flowsint_enrichers.__path__:
        flowsint_enrichers.__path__.append(repo_root)


@pytest.fixture(autouse=True)
def dummy_neo4j_env(monkeypatch):
    """The GraphService singleton requires credentials at construction, but the
    driver connects lazily — dummy values keep tests self-contained."""
    monkeypatch.setenv("NEO4J_URI_BOLT", "bolt://127.0.0.1:7687")
    monkeypatch.setenv("NEO4J_USERNAME", "neo4j")
    monkeypatch.setenv("NEO4J_PASSWORD", "test-password")


@pytest.fixture(autouse=True)
def no_celery_emit(monkeypatch):
    """Logger.info/error would push celery tasks; swallow them."""
    monkeypatch.setattr(
        "flowsint_core.core.logger.emit_event_task.delay", lambda *a, **k: None
    )


@pytest.fixture(autouse=True)
def mock_enricher_logger(monkeypatch):
    """The real Logger batches rows into Postgres on shutdown; mock the
    references our code and the base class imported directly (upstream does
    the same via its TestLogger)."""
    from unittest.mock import MagicMock

    from flowsint_core.core import enricher_base

    from flowsint_enrichers.custom.cve import to_devices as cve_to_devices
    from flowsint_enrichers.custom.device import to_cve as device_to_cve
    from flowsint_enrichers.custom.device import to_users as device_to_users
    from flowsint_enrichers.custom.file import to_devices as file_to_devices
    from flowsint_enrichers.custom.ip import to_devices as ip_to_devices
    from flowsint_enrichers.custom.ip import to_geo as ip_to_geo
    from flowsint_enrichers.custom.username import to_devices as username_to_devices
    from flowsint_enrichers.custom.username import to_mfa_methods as username_to_mfa_methods
    from flowsint_enrichers.custom.username import to_processes as username_to_processes
    from flowsint_enrichers.custom.username import to_reset_evidence as username_to_reset_evidence
    from flowsint_enrichers.custom.username import to_signins as username_to_signins
    from flowsint_enrichers.custom.entra import vault as entra_vault
    from flowsint_enrichers.custom.xdr import case_base, vault

    for module in (
        username_to_devices,
        username_to_processes,
        username_to_signins,
        username_to_reset_evidence,
        username_to_mfa_methods,
        cve_to_devices,
        file_to_devices,
        ip_to_devices,
        ip_to_geo,
        device_to_users,
        device_to_cve,
        case_base,
        vault,
        entra_vault,
        enricher_base,
    ):
        monkeypatch.setattr(module, "Logger", MagicMock())
