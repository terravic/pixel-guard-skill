"""pixel-guard: Deterministic pre-flight image sanitization and hidden instruction defense."""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .config import OCREngineUnavailableError, PixelGuardError, ScanConfig, ValidationError
    from .dashboard import render_dashboard_html, write_dashboard_file
    from .formatter import format_json_report, format_markdown_report
    from .models import QuarantinedItem, ScanReport, VisibleTextItem
    from .pipeline import SKILL_NAME, SKILL_VERSION, scan_image

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "OCREngineUnavailableError": (".config", "OCREngineUnavailableError"),
    "PixelGuardError": (".config", "PixelGuardError"),
    "ScanConfig": (".config", "ScanConfig"),
    "ValidationError": (".config", "ValidationError"),
    "render_dashboard_html": (".dashboard", "render_dashboard_html"),
    "write_dashboard_file": (".dashboard", "write_dashboard_file"),
    "format_json_report": (".formatter", "format_json_report"),
    "format_markdown_report": (".formatter", "format_markdown_report"),
    "QuarantinedItem": (".models", "QuarantinedItem"),
    "ScanReport": (".models", "ScanReport"),
    "VisibleTextItem": (".models", "VisibleTextItem"),
    "SKILL_NAME": (".pipeline", "SKILL_NAME"),
    "SKILL_VERSION": (".pipeline", "SKILL_VERSION"),
    "scan_image": (".pipeline", "scan_image"),
}

__all__ = sorted(_LAZY_EXPORTS)


def __getattr__(name: str) -> Any:
    target = _LAZY_EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module_name, attr_name = target
    value = getattr(importlib.import_module(module_name, __name__), attr_name)
    globals()[name] = value
    return value
