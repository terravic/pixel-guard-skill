"""Shared pytest session fixtures for pixel-guard."""

from __future__ import annotations

from html.parser import HTMLParser
import os
import sys
from pathlib import Path
from typing import Any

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


def parse_theme_selector(html: str) -> dict[str, Any]:
    """Parse the .theme-selector container, its text nodes, child <button>s, and <svg> icons."""

    class _ThemeSelectorParser(HTMLParser):
        def __init__(self) -> None:
            super().__init__()
            self.found = False
            self.depth = 0
            self.text_parts: list[str] = []
            self.buttons: list[dict[str, Any]] = []
            self._active_btn: dict[str, Any] | None = None

        def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
            attr_map = {k: (v or "") for k, v in attrs}
            if not self.found and tag == "div" and "theme-selector" in attr_map.get("class", "").split():
                self.found = True
                self.depth = 1
                return
            if self.depth == 0:
                return
            self.depth += 1
            if tag == "button":
                self._active_btn = {"attrs": attr_map, "text": "", "svgs": []}
                self.buttons.append(self._active_btn)
            elif tag == "svg" and self._active_btn is not None:
                self._active_btn["svgs"].append(attr_map)

        def handle_endtag(self, tag: str) -> None:
            if self.depth == 0:
                return
            if tag == "button":
                self._active_btn = None
            self.depth -= 1

        def handle_data(self, data: str) -> None:
            if self.depth == 0:
                return
            self.text_parts.append(data)
            if self._active_btn is not None:
                self._active_btn["text"] += data

    parser = _ThemeSelectorParser()
    parser.feed(html)
    return {
        "found": parser.found,
        "text": "".join(parser.text_parts).strip(),
        "buttons": parser.buttons,
    }
