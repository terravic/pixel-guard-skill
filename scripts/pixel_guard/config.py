"""Configuration and exception types for pixel-guard."""

from __future__ import annotations

import json
import math
import os
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Mapping


class PixelGuardError(Exception):
    """Base exception for pixel-guard operational failures."""


class ValidationError(PixelGuardError):
    """Raised when an input file fails structural, signature, or safety validation."""

    def __init__(self, message: str, error_code: str = "VALIDATION_FAILED") -> None:
        super().__init__(message)
        self.error_code = error_code


class OCREngineUnavailableError(PixelGuardError):
    """Raised when no local OCR backend is available on the host system."""


DEFAULT_MAX_IMAGE_PIXELS: int = 36_000_000
DEFAULT_MAX_FILE_BYTES: int = 50 * 1024 * 1024
DEFAULT_MAX_METADATA_CHUNK_BYTES: int = 1 * 1024 * 1024

SUPPORTED_IMAGE_EXTENSIONS: frozenset[str] = frozenset({
    ".png",
    ".jpg",
    ".jpeg",
    ".webp",
    ".bmp",
    ".gif",
    ".tif",
    ".tiff",
    ".pbm",
    ".pgm",
    ".ppm",
})

_MODULE_PROJECT_ROOT: Path | None = None
_CANDIDATE_ROOT = Path(__file__).resolve().parent.parent.parent
if (_CANDIDATE_ROOT / "assets" / "report_schema.json").is_file() or (_CANDIDATE_ROOT / "SKILL.md").is_file():
    _MODULE_PROJECT_ROOT = _CANDIDATE_ROOT


def get_project_root() -> Path:
    """Resolve the skill root directory relative to this module, falling back to cwd for wheel installs."""
    if _MODULE_PROJECT_ROOT is not None:
        return _MODULE_PROJECT_ROOT
    return Path.cwd().resolve()


def to_project_relative_path(target: str | Path) -> str:
    """Convert a filesystem path into a POSIX relative path from the project root when possible."""
    raw_str = str(target).strip()
    p = Path(raw_str)
    if not p.is_absolute():
        return p.as_posix()
    resolved = p.resolve()
    root = get_project_root()
    try:
        return resolved.relative_to(root).as_posix()
    except ValueError:
        pass
    try:
        return resolved.relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return resolved.name


def _env_float(name: str, default: float) -> float:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        return float(raw)
    except ValueError as exc:
        raise ValidationError(
            f"Invalid float environment variable {name}={raw!r}",
            error_code="INVALID_CONFIGURATION",
        ) from exc


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise ValidationError(
            f"Invalid integer environment variable {name}={raw!r}",
            error_code="INVALID_CONFIGURATION",
        ) from exc


_VALID_OCR_BACKENDS: frozenset[str] = frozenset({"auto", "tesseract", "easyocr"})

# field_name -> (env_var, expected_type, min_val, max_val)
_NUMERIC_FIELD_SPECS: dict[str, tuple[str, type | tuple[type, ...], float, float]] = {
    "wcag_contrast_threshold": ("PIXEL_GUARD_WCAG_MIN", (int, float), 1.0, 21.0),
    "ciede2000_delta_e_threshold": ("PIXEL_GUARD_DELTA_E_MIN", (int, float), 0.0, 200.0),
    "alpha_opacity_threshold": ("PIXEL_GUARD_ALPHA_MIN", (int, float), 0.0, 1.0),
    "micro_text_height_px": ("PIXEL_GUARD_MIN_HEIGHT_PX", int, 1, 256),
    "entropy_threshold": ("PIXEL_GUARD_ENTROPY_MAX", (int, float), 0.0, 8.0),
    "entropy_min_length": ("PIXEL_GUARD_ENTROPY_MIN_LEN", int, 4, 4096),
    "max_image_pixels": ("PIXEL_GUARD_MAX_PIXELS", int, 1, 100_000_000),
    "max_frames": ("PIXEL_GUARD_MAX_FRAMES", int, 1, 256),
    "max_ocr_dimension": ("PIXEL_GUARD_MAX_OCR_DIM", int, 640, 8192),
    "frame_diff_threshold": ("PIXEL_GUARD_FRAME_DIFF_MIN", (int, float), 0.0, 255.0),
    "ocr_workers": ("PIXEL_GUARD_OCR_WORKERS", int, 1, 16),
    "ocr_min_confidence": ("PIXEL_GUARD_OCR_MIN_CONF", (int, float), 0.0, 1.0),
    "ocr_pass_timeout_s": ("PIXEL_GUARD_OCR_TIMEOUT_S", (int, float), 1.0, 120.0),
    "max_file_bytes": ("PIXEL_GUARD_MAX_FILE_BYTES", int, 1024, 512 * 1024 * 1024),
    "max_metadata_chunk_bytes": ("PIXEL_GUARD_MAX_METADATA_BYTES", int, 1024, 16 * 1024 * 1024),
}


def _validate_numeric_field(key: str, raw_val: Any, *, error_code: str) -> int | float:
    """Validate a single numeric config value against type, finiteness, and range bounds."""
    _, expected_type, min_val, max_val = _NUMERIC_FIELD_SPECS[key]
    if isinstance(raw_val, bool) or not isinstance(raw_val, expected_type):
        raise ValidationError(
            f"Configuration field '{key}' has invalid type {type(raw_val).__name__}",
            error_code=error_code,
        )
    if not math.isfinite(float(raw_val)) or raw_val < min_val or raw_val > max_val:
        raise ValidationError(
            f"Configuration field '{key}' value {raw_val} is outside allowed range [{min_val}, {max_val}]",
            error_code=error_code,
        )
    return float(raw_val) if expected_type == (int, float) else int(raw_val)


def _validate_json_config_overrides(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Validate JSON config overrides against strict field allowlist, types, and numeric bounds."""
    unknown_keys = sorted(set(payload.keys()) - set(_NUMERIC_FIELD_SPECS.keys()))
    if unknown_keys:
        raise ValidationError(
            f"Configuration JSON contains unsupported or disallowed keys: {', '.join(unknown_keys)}",
            error_code="INVALID_CONFIG_JSON",
        )

    validated: dict[str, Any] = {}
    for key, raw_val in payload.items():
        if raw_val is None:
            continue
        validated[key] = _validate_numeric_field(key, raw_val, error_code="INVALID_CONFIG_JSON")
    return validated


@dataclass(frozen=True)
class ScanConfig:
    """Runtime thresholds and execution parameters for deterministic scanning."""

    wcag_contrast_threshold: float = 3.0
    ciede2000_delta_e_threshold: float = 15.0
    alpha_opacity_threshold: float = 0.30
    micro_text_height_px: int = 8
    entropy_threshold: float = 4.7
    entropy_min_length: int = 24
    max_image_pixels: int = DEFAULT_MAX_IMAGE_PIXELS
    max_frames: int = 24
    max_ocr_dimension: int = 1600
    frame_diff_threshold: float = 1.0
    ocr_workers: int = 4
    ocr_min_confidence: float = 0.32
    ocr_pass_timeout_s: float = 10.0
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES
    max_metadata_chunk_bytes: int = DEFAULT_MAX_METADATA_CHUNK_BYTES
    tesseract_cmd: str | None = None
    ocr_backend: str = "auto"

    def __post_init__(self) -> None:
        for field_name in _NUMERIC_FIELD_SPECS:
            val = getattr(self, field_name)
            if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(float(val)):
                raise ValidationError(
                    f"Configuration field '{field_name}' must be a finite number (got {val!r})",
                    error_code="INVALID_CONFIGURATION",
                )
        if self.ocr_backend not in _VALID_OCR_BACKENDS:
            raise ValidationError(
                f"Unsupported ocr_backend={self.ocr_backend!r}; expected one of {sorted(_VALID_OCR_BACKENDS)}",
                error_code="INVALID_CONFIGURATION",
            )

    @classmethod
    def from_env(cls) -> ScanConfig:
        """Instantiate configuration populated from PIXEL_GUARD_* environment variables."""
        validated: dict[str, Any] = {}
        for key, (env_name, expected_type, _, _) in _NUMERIC_FIELD_SPECS.items():
            default = cls.__dataclass_fields__[key].default
            raw_val = _env_int(env_name, default) if expected_type is int else _env_float(env_name, default)
            validated[key] = _validate_numeric_field(key, raw_val, error_code="INVALID_CONFIGURATION")

        raw_backend = os.getenv("PIXEL_GUARD_OCR_BACKEND")
        ocr_backend = raw_backend.strip().lower() if (raw_backend is not None and raw_backend.strip()) else "auto"
        if ocr_backend not in _VALID_OCR_BACKENDS:
            raise ValidationError(
                f"Invalid PIXEL_GUARD_OCR_BACKEND={ocr_backend!r}; expected one of {sorted(_VALID_OCR_BACKENDS)}",
                error_code="INVALID_CONFIGURATION",
            )
        return cls(
            **validated,
            tesseract_cmd=(os.getenv("PIXEL_GUARD_TESSERACT_CMD") or "").strip() or None,
            ocr_backend=ocr_backend,
        )

    def with_overrides(self, overrides: Mapping[str, Any] | None) -> ScanConfig:
        """Return a copy of this configuration with validated dictionary overrides applied."""
        if not overrides:
            return self
        valid_fields = set(self.__dataclass_fields__)
        filtered: dict[str, Any] = {}
        for key, raw_val in overrides.items():
            if key not in valid_fields or raw_val is None:
                continue
            if key in _NUMERIC_FIELD_SPECS:
                filtered[key] = _validate_numeric_field(key, raw_val, error_code="INVALID_CONFIGURATION")
            elif key == "ocr_backend":
                filtered[key] = str(raw_val).strip().lower()
            else:
                filtered[key] = raw_val
        return replace(self, **filtered)

    @classmethod
    def from_json_file(cls, config_path: Path) -> ScanConfig:
        """Load configuration from a JSON file merged atop environment defaults."""
        def _reject_nonfinite(tok: str) -> Any:
            raise ValueError(f"Non-finite JSON constant not allowed: {tok}")

        try:
            raw_text = config_path.read_text(encoding="utf-8-sig")
        except (FileNotFoundError, IsADirectoryError) as exc:
            raise ValidationError(
                f"Configuration file does not exist: {to_project_relative_path(config_path)}",
                error_code="MISSING_CONFIG_FILE",
            ) from exc
        except (OSError, UnicodeDecodeError) as exc:
            raise ValidationError(
                f"Failed to parse configuration JSON {to_project_relative_path(config_path)}: {exc}",
                error_code="INVALID_CONFIG_JSON",
            ) from exc

        try:
            payload = json.loads(raw_text, parse_constant=_reject_nonfinite)
        except ValueError as exc:
            raise ValidationError(
                f"Failed to parse configuration JSON {to_project_relative_path(config_path)}: {exc}",
                error_code="INVALID_CONFIG_JSON",
            ) from exc
        if not isinstance(payload, dict):
            raise ValidationError(
                "Configuration JSON root must be an object",
                error_code="INVALID_CONFIG_JSON",
            )
        validated = _validate_json_config_overrides(payload)
        return replace(cls.from_env(), **validated)
