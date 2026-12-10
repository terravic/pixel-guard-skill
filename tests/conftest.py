"""Shared pytest session fixtures for pixel-guard."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parent.parent
_SCRIPTS = _ROOT / "scripts"
if str(_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS))

from tests.generate_test_images import SCENARIO_CATALOG, generate_all_test_images  # noqa: E402

_PROXY_ENV_VARS: tuple[str, ...] = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
)


@pytest.fixture(autouse=True)
def _isolate_ambient_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Clear ambient proxy and PIXEL_GUARD_* env vars so tests are hermetic across environments."""
    for key in list(os.environ):
        if key.startswith("PIXEL_GUARD_"):
            monkeypatch.delenv(key, raising=False)
    for key in _PROXY_ENV_VARS:
        monkeypatch.delenv(key, raising=False)
    # Prevent CLI/MCP tests from spawning persistent background daemons during automated runs
    monkeypatch.setenv("PIXEL_GUARD_NO_AUTO_DAEMON", "1")


@pytest.fixture(scope="session")
def project_root() -> Path:
    """Return the resolved Path to the pixel-guard repository root."""
    return _ROOT


@pytest.fixture(scope="session")
def synthetic_fixtures(
    project_root: Path,
    tmp_path_factory: pytest.TempPathFactory,
) -> dict[str, Path]:
    """Return all 37 deterministic synthetic test images without mutating tracked files in place."""
    images_dir = project_root / "tests" / "images"
    existing = {spec.key: images_dir / spec.filename for spec in SCENARIO_CATALOG}
    if all(path.is_file() for path in existing.values()):
        return existing
    temp_dir = tmp_path_factory.mktemp("pixel_guard_images")
    return generate_all_test_images(temp_dir)
