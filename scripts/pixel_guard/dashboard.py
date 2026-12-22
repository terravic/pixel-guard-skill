"""Standalone interactive HTML5 dashboard generator and local loopback Studio/SSE server."""

from __future__ import annotations

import base64
from collections.abc import Callable
from dataclasses import replace
import functools
import hashlib
import hmac
import http.server
import json
import logging
import os
import platform
import re
import secrets
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

import cv2
import jsonschema
import numpy as np
from PIL import Image, ImageSequence

from .config import (
    DEFAULT_MAX_IMAGE_PIXELS,
    OCREngineUnavailableError,
    PixelGuardError,
    SUPPORTED_IMAGE_EXTENSIONS,
    ScanConfig,
    ValidationError,
    get_project_root,
    to_project_relative_path,
)
from .dashboard_ui import DASHBOARD_HTML_TEMPLATE
from .models import ScanReport
from .preprocessor import (
    build_reveal_surface,
    pil_frame_has_alpha,
    pil_frame_to_raw_rgba,
)
from .validator import pil_image_limit

logger = logging.getLogger("pixel_guard.dashboard")

DEFAULT_STUDIO_PORT = 18765
_MAX_PREVIEW_DIM = 1280
_MAX_PREVIEW_PAGES = 24
_MAX_SSE_CLIENTS = 16
_SSE_HEARTBEAT_SECONDS = 5.0
_LOOPBACK_HOSTNAMES = frozenset({"127.0.0.1", "localhost", "::1"})
_DATA_URI_PNG_RE = re.compile(r"^data:image/png;base64,[A-Za-z0-9+/=]+$")
_SCRIPT_TAG_RE = re.compile(
    r"(<script id=\"pixel-guard-app-script\">)(.*?)(</script>)",
    re.DOTALL,
)
_SCRIPT_MATCH = _SCRIPT_TAG_RE.search(DASHBOARD_HTML_TEMPLATE)
_APP_SCRIPT_TEMPLATE: str | None = _SCRIPT_MATCH.group(2) if _SCRIPT_MATCH else None
_TEMPLATE_PLACEHOLDER_RE = re.compile(
    r"__PIXEL_GUARD_(?:CSP_META|JSON_PAYLOAD|STUDIO_URL|STUDIO_TOKEN)__"
)
_LOCAL_PATH_SANITIZE_RE = re.compile(r"(/Users/|/home/|/usr/local/|/tmp/|/var/|[A-Za-z]:\\)[^\s'\",;:]+")
_GSETTINGS_THEME_TTL_SECONDS = 60.0
_gsettings_theme_cache: tuple[float, str] | None = None


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Block HTTP redirects on internal loopback Studio probes and publishes."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


_LOOPBACK_OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    _NoRedirectHandler(),
)


def _safe_script_json(obj: Any) -> str:
    """Serialize JSON safely for embedding inside HTML <script> elements."""
    return (
        json.dumps(obj, ensure_ascii=False)
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


_SCAN_PATH_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["image_path"],
    "additionalProperties": False,
    "properties": {
        "image_path": {"type": "string", "minLength": 1, "maxLength": 4096},
    },
}

_PUBLISH_WRAPPER_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["report"],
    "additionalProperties": False,
    "properties": {
        "report": {"type": "object"},
        "dashboard_path": {"type": ["string", "null"], "maxLength": 4096},
    },
}

_PREVIEW_IMAGES_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "original_data_uri": {"type": "string"},
        "reveal_data_uri": {"type": "string"},
        "reveal_frame_index": {"type": "integer", "minimum": 0},
        "frame_count": {"type": "integer", "minimum": 1, "maximum": _MAX_PREVIEW_PAGES},
        "frames": {
            "type": "array",
            "maxItems": _MAX_PREVIEW_PAGES,
            "items": {
                "type": "object",
                "required": ["frame_index", "width", "height", "original_data_uri", "reveal_data_uri"],
                "additionalProperties": False,
                "properties": {
                    "frame_index": {"type": "integer", "minimum": 0},
                    "width": {"type": "integer", "minimum": 1},
                    "height": {"type": "integer", "minimum": 1},
                    "original_data_uri": {"type": "string"},
                    "reveal_data_uri": {"type": "string"},
                },
            },
        },
    },
}


def _compile_json_validator(schema: dict[str, Any]) -> Any:
    validator_cls = jsonschema.validators.validator_for(schema)
    validator_cls.check_schema(schema)
    return validator_cls(schema)


_SCAN_PATH_VALIDATOR = _compile_json_validator(_SCAN_PATH_SCHEMA)
_PUBLISH_WRAPPER_VALIDATOR = _compile_json_validator(_PUBLISH_WRAPPER_SCHEMA)
_PREVIEW_IMAGES_VALIDATOR = _compile_json_validator(_PREVIEW_IMAGES_SCHEMA)


@functools.lru_cache(maxsize=1)
def _get_report_validator() -> Any:
    """Load and compile assets/report_schema.json validator once."""
    schema_path = get_project_root() / "assets" / "report_schema.json"
    return _compile_json_validator(json.loads(schema_path.read_text(encoding="utf-8")))


def _parse_loopback_http_url(url: str, *, allowed_hosts: frozenset[str]) -> tuple[str, int | None]:
    """Parse an http:// loopback URL and validate host allowlist and port bounds."""
    try:
        parsed = urllib.parse.urlparse(url.strip())
        port = parsed.port
    except ValueError as exc:
        raise ValidationError("Studio API URL has an invalid port.", error_code="INVALID_LOOPBACK_URL") from exc
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "http" or host not in allowed_hosts or (port is not None and not (1 <= port <= 65535)):
        raise ValidationError("Studio API URL must target a valid loopback HTTP address.", error_code="INVALID_LOOPBACK_URL")
    return host, port


def _validate_loopback_url(url: str) -> str:
    """Validate that a Studio URL targets strictly loopback HTTP; fallback to default if invalid."""
    fallback = f"http://127.0.0.1:{DEFAULT_STUDIO_PORT}"
    try:
        host, raw_port = _parse_loopback_http_url(url, allowed_hosts=_LOOPBACK_HOSTNAMES)
    except ValidationError:
        return fallback
    port = raw_port if raw_port is not None else DEFAULT_STUDIO_PORT
    if ":" in host:
        host = f"[{host}]"
    return f"http://{host}:{port}"


def _studio_runtime_dir() -> Path:
    """Return a per-user 0700 temporary directory for loopback studio session tokens."""
    uid_tag = str(os.getuid()) if hasattr(os, "getuid") else "user"
    runtime_dir = Path(tempfile.gettempdir()) / f"pixel-guard-studio-{uid_tag}"
    runtime_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        os.chmod(runtime_dir, 0o700)
    except OSError:
        pass
    return runtime_dir


def _token_file_for_port(port: int) -> Path:
    return _studio_runtime_dir() / f"port_{port}.token"


def _atomic_write_text(target: Path, content: str, *, mode: int, strict_chmod: bool = True) -> None:
    """Atomically write UTF-8 text to target with explicit permissions and temp-file cleanup."""
    tmp_name: str | None = None
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", dir=str(target.parent))
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        try:
            os.chmod(tmp_name, mode)
        except OSError:
            if strict_chmod:
                raise
        os.replace(tmp_name, target)
    except BaseException:
        if tmp_name:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
        raise


def _write_studio_token(port: int, token: str) -> None:
    """Atomically persist the loopback studio token with owner-only 0600 permissions."""
    if not token:
        return
    try:
        _atomic_write_text(_token_file_for_port(port), token, mode=0o600, strict_chmod=True)
    except OSError as exc:
        logger.debug("Could not persist studio token file: %s", exc)


def read_studio_token(port: int) -> str:
    """Read the owner-only loopback studio token for a running Studio port if present."""
    token_path = _token_file_for_port(port)
    try:
        if token_path.is_file() and not token_path.is_symlink():
            return token_path.read_text(encoding="utf-8").strip()
    except OSError:
        pass
    return ""


def _clear_studio_token(port: int, expected_token: str) -> None:
    """Remove the runtime token file if it belongs to this server instance."""
    token_path = _token_file_for_port(port)
    try:
        if token_path.is_file() and not token_path.is_symlink():
            current = token_path.read_text(encoding="utf-8").strip()
            if hmac.compare_digest(current, expected_token):
                token_path.unlink(missing_ok=True)
    except OSError:
        pass


def _resolve_path_under_root(raw_path: str, base: Path) -> Path:
    """Strip, reject null bytes, and resolve a path relative to base."""
    cleaned = raw_path.strip()
    if "\x00" in cleaned:
        raise ValidationError(
            "Requested path contains illegal null byte.",
            error_code="PATH_OUTSIDE_WORKSPACE",
        )
    candidate = Path(cleaned)
    return (base / candidate).resolve() if not candidate.is_absolute() else candidate.resolve()


def _resolve_contained_path(raw_path: str, root: Path | None = None) -> Path:
    """Resolve a path and enforce strict containment within the repository workspace root."""
    base = (root or get_project_root()).resolve()
    resolved = _resolve_path_under_root(raw_path, base)
    if not resolved.is_relative_to(base):
        raise ValidationError(
            "Requested path must reside within the repository workspace.",
            error_code="PATH_OUTSIDE_WORKSPACE",
        )
    return resolved


def _sanitize_upload_filename(raw_header_name: str) -> str:
    """Sanitize uploaded X-Filename header against traversal, null bytes, and control characters."""
    cleaned = raw_header_name.replace("\x00", "").replace("\\", "/")
    base = Path(cleaned).name
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", base).lstrip(".")
    if not safe or safe in {".", ".."}:
        safe = "uploaded_image.png"
    if len(safe) > 128:
        stem = Path(safe).stem[:110] or "uploaded_image"
        suffix = Path(safe).suffix.lower()
        safe = f"{stem}{suffix}"
    if Path(safe).suffix.lower() not in SUPPORTED_IMAGE_EXTENSIONS:
        safe = f"{safe}.png"
    return safe


def _validate_preview_uri_mapping(mapping: dict[str, Any], prefix: str) -> None:
    for uri_key in ("original_data_uri", "reveal_data_uri"):
        uri_val = mapping.get(uri_key)
        if uri_val and not _DATA_URI_PNG_RE.match(uri_val):
            raise ValidationError(
                f"{prefix}.{uri_key} must be a valid base64 PNG data URI.",
                error_code="INVALID_REPORT_SCHEMA",
            )


def _validate_report_payload(report_data: Any) -> dict[str, Any]:
    """Validate an incoming ScanReport dictionary against report_schema.json and preview rules."""
    if not isinstance(report_data, dict):
        raise ValidationError("Report payload must be a JSON object.", error_code="INVALID_REPORT_SCHEMA")

    preview_images = report_data.get("preview_images")
    core_report = {k: v for k, v in report_data.items() if k != "preview_images"}

    try:
        _get_report_validator().validate(core_report)
    except jsonschema.ValidationError as exc:
        raise ValidationError(
            f"Report payload failed schema validation: {exc.message}",
            error_code="INVALID_REPORT_SCHEMA",
        ) from exc

    if preview_images is None:
        return dict(report_data)

    try:
        _PREVIEW_IMAGES_VALIDATOR.validate(preview_images)
    except jsonschema.ValidationError as exc:
        raise ValidationError(
            f"preview_images failed schema validation: {exc.message}",
            error_code="INVALID_REPORT_SCHEMA",
        ) from exc

    _validate_preview_uri_mapping(preview_images, "preview_images")
    for frame in preview_images.get("frames") or ():
        _validate_preview_uri_mapping(frame, "preview_images.frames[]")

    return dict(report_data)


def _sanitize_error_message(message: str) -> str:
    """Ensure error messages returned over HTTP never disclose absolute local host paths."""
    root_str = str(get_project_root().resolve())
    sanitized = message.replace(root_str + os.sep, "").replace(root_str, ".")
    return _LOCAL_PATH_SANITIZE_RE.sub("<local-path>", sanitized)


def default_dashboard_path() -> Path:
    """Return the canonical dashboard.html path at the skill root directory."""
    return get_project_root() / "dashboard.html"


def _query_gnome_color_scheme() -> str:
    gsettings_bin = shutil.which("gsettings")
    if not gsettings_bin:
        return "light"
    try:
        proc = subprocess.run(
            [gsettings_bin, "get", "org.gnome.desktop.interface", "color-scheme"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=1.0,
        )
    except (FileNotFoundError, subprocess.SubprocessError, OSError):
        return "light"
    return "dark" if (proc.returncode == 0 and "dark" in proc.stdout.lower()) else "light"


def detect_host_system_theme() -> str:
    """Query host environment appearance preference ('light' or 'dark') as fallback."""
    global _gsettings_theme_cache
    explicit = os.getenv("PIXEL_GUARD_SYSTEM_THEME", "").strip().lower()
    if explicit in {"light", "dark"}:
        return explicit

    gtk_theme = os.getenv("GTK_THEME", "").lower()
    if "dark" in gtk_theme:
        return "dark"
    if gtk_theme:
        return "light"

    if platform.system().lower() != "linux":
        return "light"
    if not (os.getenv("DISPLAY") or os.getenv("WAYLAND_DISPLAY") or os.getenv("DBUS_SESSION_BUS_ADDRESS")):
        return "light"

    now = time.monotonic()
    if _gsettings_theme_cache is not None and (now - _gsettings_theme_cache[0]) < _GSETTINGS_THEME_TTL_SECONDS:
        return _gsettings_theme_cache[1]
    theme = _query_gnome_color_scheme()
    _gsettings_theme_cache = (now, theme)
    return theme


def _array_to_png_data_uri(pixels: np.ndarray, *, mode: str) -> str:
    """Encode an already-bounded grayscale/RGB/RGBA uint8 array as a base64 PNG data URI."""
    if mode == "RGB":
        cv_img = cv2.cvtColor(pixels, cv2.COLOR_RGB2BGR)
    elif mode == "RGBA":
        cv_img = cv2.cvtColor(pixels, cv2.COLOR_RGBA2BGRA)
    else:
        cv_img = pixels
    ok, encoded = cv2.imencode(".png", cv_img, [cv2.IMWRITE_PNG_COMPRESSION, 1])
    if not ok:
        raise PixelGuardError("Failed to encode PNG preview image")
    b64 = base64.b64encode(memoryview(encoded)).decode("ascii")
    return f"data:image/png;base64,{b64}"


def _resolve_candidate_image(image_path: str | Path | None) -> Path | None:
    """Resolve relative or absolute image path against cwd and project root."""
    if not image_path:
        return None
    raw = str(image_path).strip()
    if not raw:
        return None
    p = Path(raw)
    if p.is_file():
        return p
    if not p.is_absolute():
        from_root = get_project_root() / p
        if from_root.is_file():
            return from_root
        from_cwd = Path.cwd() / p
        if from_cwd.is_file():
            return from_cwd
    return None


def _downscale_frame_to_preview(pil_frame: Image.Image) -> tuple[np.ndarray, int, int, bool]:
    """Convert one PIL frame to a preview-sized RGB or RGBA array so full-res buffers release immediately."""
    native_fw, native_fh = pil_frame.size
    if pil_frame_has_alpha(pil_frame):
        pixels_full, has_alpha = pil_frame_to_raw_rgba(pil_frame)
    else:
        has_alpha = False
        rgb_img = pil_frame if pil_frame.mode == "RGB" else pil_frame.convert("RGB")
        pixels_full = np.array(rgb_img, dtype=np.uint8)

    if max(native_fw, native_fh) > _MAX_PREVIEW_DIM:
        scale = _MAX_PREVIEW_DIM / float(max(native_fw, native_fh))
        pw = max(1, int(round(native_fw * scale)))
        ph = max(1, int(round(native_fh * scale)))
        pixels = cv2.resize(pixels_full, (pw, ph), interpolation=cv2.INTER_AREA)
    else:
        pixels = pixels_full
    return pixels, int(native_fw), int(native_fh), has_alpha


def _load_preview_frames(path: Path, max_image_pixels: int) -> list[tuple[np.ndarray, int, int, bool]]:
    compact_frames: list[tuple[np.ndarray, int, int, bool]] = []
    with pil_image_limit(max_image_pixels):
        with Image.open(path) as img:
            for _, frame in zip(range(_MAX_PREVIEW_PAGES), ImageSequence.Iterator(img)):
                fw, fh = frame.size
                if fw <= 0 or fh <= 0 or (fw * fh) > max_image_pixels:
                    logger.warning("Skipping oversized preview frame (%dx%d) in %s", fw, fh, path.name)
                    break
                compact_frames.append(_downscale_frame_to_preview(frame))
    return compact_frames


def _render_compact_frame_preview_pair(
    pixels: np.ndarray,
    native_fw: int,
    native_fh: int,
    has_alpha: bool,
    frame_index: int,
) -> dict[str, Any]:
    """Render Original and Enhanced Reveal base64 PNG data URIs from a preview-sized RGB/RGBA array."""
    orig_uri = _array_to_png_data_uri(pixels, mode="RGBA" if has_alpha else "RGB")
    reveal_gray = build_reveal_surface(pixels, has_alpha)
    reveal_uri = _array_to_png_data_uri(reveal_gray, mode="L")
    return {
        "frame_index": frame_index,
        "width": native_fw,
        "height": native_fh,
        "original_data_uri": orig_uri,
        "reveal_data_uri": reveal_uri,
    }


def build_image_previews(
    image_path: str | Path | None,
    report_dict: dict[str, Any] | None = None,
    max_image_pixels: int = DEFAULT_MAX_IMAGE_PIXELS,
) -> dict[str, Any]:
    """Generate per-page Original and Enhanced Reveal PNG data URIs for the dashboard."""
    del report_dict  # Retained in signature for backwards compatibility with existing callers
    path = _resolve_candidate_image(image_path)
    if path is None:
        return {}

    try:
        compact_frames = _load_preview_frames(path, max_image_pixels)
        if not compact_frames:
            return {}
        frame_previews = [
            _render_compact_frame_preview_pair(pixels, fw, fh, has_alpha, idx)
            for idx, (pixels, fw, fh, has_alpha) in enumerate(compact_frames)
        ]
        return {
            "frame_count": len(frame_previews),
            "frames": frame_previews,
        }
    except Exception as exc:  # noqa: BLE001
        logger.debug("Could not generate image preview bundle for %s: %s", path.name, exc)
        return {}


def attach_dashboard_previews(
    report: ScanReport | dict[str, Any],
    source_image_path: str | Path | None = None,
    max_image_pixels: int = DEFAULT_MAX_IMAGE_PIXELS,
) -> dict[str, Any]:
    """Return a copy of the report dictionary enriched with preview_images if missing."""
    data = report.to_dict() if isinstance(report, ScanReport) else dict(report)
    if data.get("image_path"):
        data["image_path"] = to_project_relative_path(str(data["image_path"]))
    if not data.get("preview_images"):
        candidate = source_image_path or data.get("image_path")
        previews = build_image_previews(candidate, data, max_image_pixels=max_image_pixels)
        if previews:
            data["preview_images"] = previews
    return data


def _build_image_entry(path: Path, rel_path: str) -> dict[str, Any]:
    try:
        size_bytes = path.stat().st_size
    except OSError:
        size_bytes = 0
    return {
        "name": path.name,
        "display": rel_path,
        "path": rel_path,
        "size_bytes": size_bytes,
    }


def _discover_available_images() -> list[dict[str, Any]]:
    """Return sorted list of test images in tests/images/ and workspace raster files using relative paths."""
    root = get_project_root().resolve()
    candidates: list[Path] = []
    images_dir = root / "tests" / "images"
    if images_dir.is_dir():
        candidates.extend(sorted(images_dir.iterdir()))
    if root.is_dir():
        candidates.extend(sorted(root.iterdir()))

    seen: set[str] = set()
    items: list[dict[str, Any]] = []
    for path in candidates:
        if not path.is_file() or path.suffix.lower() not in SUPPORTED_IMAGE_EXTENSIONS:
            continue
        resolved = path.resolve()
        if not resolved.is_relative_to(root):
            continue
        resolved_key = str(resolved)
        if resolved_key in seen:
            continue
        seen.add(resolved_key)
        items.append(_build_image_entry(path, to_project_relative_path(resolved)))
    return items


def _browse_directory(raw_dir: str | None) -> dict[str, Any]:
    """List subdirectories and raster images inside raw_dir strictly within project root."""
    root = get_project_root().resolve()
    default_dir = (root / "tests" / "images").resolve()
    if not default_dir.is_dir():
        default_dir = root

    if raw_dir and raw_dir.strip():
        target = _resolve_contained_path(raw_dir, root=root)
        if not target.is_dir():
            target = default_dir
    else:
        target = default_dir

    try:
        entries = sorted(target.iterdir(), key=lambda p: p.name.lower())
    except OSError:
        entries = []

    dirs: list[dict[str, str]] = []
    images: list[dict[str, Any]] = []
    for entry in entries:
        if entry.name.startswith("."):
            continue
        resolved_entry = entry.resolve()
        if not resolved_entry.is_relative_to(root):
            continue
        rel_entry = to_project_relative_path(resolved_entry)
        if entry.is_dir():
            dirs.append({"name": entry.name, "path": rel_entry})
        elif entry.is_file() and entry.suffix.lower() in SUPPORTED_IMAGE_EXTENSIONS:
            images.append(_build_image_entry(entry, rel_entry))

    parent_rel: str | None = None
    if target != root and target.parent != target:
        parent_resolved = target.parent.resolve()
        if parent_resolved.is_relative_to(root):
            parent_rel = parent_resolved.relative_to(root).as_posix() or "."

    cur_rel = to_project_relative_path(target)
    return {
        "current_dir": cur_rel or ".",
        "parent_dir": parent_rel,
        "directories": dirs,
        "images": images,
    }


def render_dashboard_html_with_csp(
    report: ScanReport | dict[str, Any],
    studio_api_url: str = f"http://127.0.0.1:{DEFAULT_STUDIO_PORT}",
    source_image_path: str | Path | None = None,
    studio_token: str | None = None,
    max_image_pixels: int = DEFAULT_MAX_IMAGE_PIXELS,
) -> tuple[str, str]:
    """Render self-contained dashboard.html alongside its exact SHA-256 Content-Security-Policy header."""
    safe_url = _validate_loopback_url(studio_api_url)
    effective_token = studio_token
    if effective_token is None:
        parsed = urllib.parse.urlparse(safe_url)
        effective_token = read_studio_token(parsed.port or DEFAULT_STUDIO_PORT)

    enriched = attach_dashboard_previews(
        report,
        source_image_path=source_image_path,
        max_image_pixels=max_image_pixels,
    )
    payload_json = _safe_script_json(enriched)
    url_json = _safe_script_json(safe_url)
    token_json = _safe_script_json(effective_token or "")

    if _APP_SCRIPT_TEMPLATE is not None:
        script_subs = {
            "__PIXEL_GUARD_STUDIO_URL__": url_json,
            "__PIXEL_GUARD_STUDIO_TOKEN__": token_json,
        }
        rendered_script = _TEMPLATE_PLACEHOLDER_RE.sub(
            lambda m: script_subs.get(m.group(0), m.group(0)),
            _APP_SCRIPT_TEMPLATE,
        )
        script_hash = base64.b64encode(
            hashlib.sha256(rendered_script.encode("utf-8")).digest()
        ).decode("ascii")
        script_src = f"'sha256-{script_hash}'"
    else:
        script_src = "'none'"

    csp_meta = (
        f"default-src 'none'; script-src {script_src}; style-src 'unsafe-inline'; "
        "img-src data:; font-src 'self' data:; "
        "connect-src 'self' http://127.0.0.1:* http://localhost:* http://[::1]:*; "
        "object-src 'none'; base-uri 'none'; form-action 'none'"
    )
    replacements = {
        "__PIXEL_GUARD_CSP_META__": csp_meta,
        "__PIXEL_GUARD_JSON_PAYLOAD__": payload_json,
        "__PIXEL_GUARD_STUDIO_URL__": url_json,
        "__PIXEL_GUARD_STUDIO_TOKEN__": token_json,
    }
    rendered = _TEMPLATE_PLACEHOLDER_RE.sub(
        lambda m: replacements[m.group(0)],
        DASHBOARD_HTML_TEMPLATE,
    )
    csp_header = f"{csp_meta}; frame-ancestors 'none'"
    return rendered, csp_header


def render_dashboard_html(
    report: ScanReport | dict[str, Any],
    studio_api_url: str = f"http://127.0.0.1:{DEFAULT_STUDIO_PORT}",
    source_image_path: str | Path | None = None,
    studio_token: str | None = None,
    max_image_pixels: int = DEFAULT_MAX_IMAGE_PIXELS,
) -> str:
    """Render self-contained dashboard.html populated with empirical ScanReport data and previews."""
    html, _ = render_dashboard_html_with_csp(
        report,
        studio_api_url=studio_api_url,
        source_image_path=source_image_path,
        studio_token=studio_token,
        max_image_pixels=max_image_pixels,
    )
    return html


def _write_rendered_dashboard(out: Path, html: str) -> Path:
    try:
        _atomic_write_text(out, html, mode=0o644, strict_chmod=False)
    except OSError as exc:
        raise PixelGuardError(f"Unable to write dashboard file {to_project_relative_path(out)}: {exc}") from exc
    return out.resolve()


def write_dashboard_file(
    report: ScanReport | dict[str, Any],
    output_path: str | Path | None = None,
    studio_api_url: str = f"http://127.0.0.1:{DEFAULT_STUDIO_PORT}",
    source_image_path: str | Path | None = None,
    studio_token: str | None = None,
    max_image_pixels: int = DEFAULT_MAX_IMAGE_PIXELS,
) -> Path:
    """Atomically write standalone dashboard.html (defaulting to root dashboard.html) and return its Path."""
    out = Path(output_path) if output_path is not None else default_dashboard_path()
    html = render_dashboard_html(
        report,
        studio_api_url=studio_api_url,
        source_image_path=source_image_path,
        studio_token=studio_token,
        max_image_pixels=max_image_pixels,
    )
    return _write_rendered_dashboard(out, html)


def _is_peer_disconnected(conn: Any, timeout: float = 0.1) -> bool:
    """Return True if the TCP peer closed the connection (FIN/EOF) or the socket errored."""
    try:
        readable, _, _ = select.select([conn], [], [], timeout)
        return bool(readable) and conn.recv(1, socket.MSG_PEEK) == b""
    except BlockingIOError:
        return False
    except (OSError, ValueError):
        return True


class _StudioHTTPServer(http.server.ThreadingHTTPServer):
    """ThreadingHTTPServer carrying a direct reference to its owning DashboardSSEServer."""

    # On Windows, SO_REUSEADDR permits binding an actively listening port; disable it there.
    allow_reuse_address = os.name != "nt"

    def __init__(self, server_address: tuple[str, int], studio: DashboardSSEServer) -> None:
        self.studio = studio
        super().__init__(server_address, _StudioRequestHandler)


class _HTTPRequestError(Exception):
    """Internal HTTP error translated once at the authorized Studio request boundary."""

    def __init__(self, status: int, error_code: str | None, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.error_code = error_code
        self.message = message


class _StudioRequestHandler(http.server.BaseHTTPRequestHandler):
    """HTTP + SSE request handler for the loopback Dashboard Studio server."""

    server: _StudioHTTPServer  # type: ignore[assignment]
    timeout = 30.0

    @property
    def _studio(self) -> DashboardSSEServer:
        return self.server.studio

    def _is_valid_loopback_host(self) -> bool:
        host_hdr = (self.headers.get("Host") or "").strip()
        if not host_hdr:
            return True
        try:
            parsed = urllib.parse.urlsplit(f"//{host_hdr}")
            _ = parsed.port
        except ValueError:
            return False
        if (
            parsed.username is not None
            or parsed.password is not None
            or parsed.path
            or parsed.query
            or parsed.fragment
        ):
            return False
        return (parsed.hostname or "").lower() in _LOOPBACK_HOSTNAMES

    def _authorize_request(
        self,
        *,
        query_params: dict[str, list[str]] | None = None,
        require_token_on_null: bool = True,
    ) -> tuple[bool, str | None]:
        """Validate Host header, loopback Origin allowlist, and per-daemon token for file:// origins."""
        if not self._is_valid_loopback_host():
            return False, None

        origin = self.headers.get("Origin")
        if origin is None:
            return True, None

        origin_clean = origin.strip()
        if origin_clean.lower() in self._studio._allowed_origins():
            return True, origin_clean

        if origin_clean == "null":
            if not require_token_on_null:
                return True, "null"
            provided = (self.headers.get("X-Pixel-Guard-Token") or "").strip()
            if not provided and query_params:
                provided = (query_params.get("token", [""])[0] or "").strip()
            if provided and hmac.compare_digest(provided, self._studio.studio_token):
                return True, "null"
            return False, None

        return False, None

    def _send_security_headers(
        self,
        allowed_origin: str | None,
        *,
        csp: str | None = None,
        include_cors: bool = True,
    ) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        self.send_header(
            "Content-Security-Policy",
            csp or "default-src 'none'; frame-ancestors 'none'",
        )
        if include_cors:
            if allowed_origin is not None:
                self.send_header("Access-Control-Allow-Origin", allowed_origin)
                self.send_header("Vary", "Origin")
            self.send_header("Access-Control-Allow-Private-Network", "true")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header(
                "Access-Control-Allow-Headers",
                "Content-Type, X-Filename, X-Pixel-Guard-Token",
            )

    def _send_json(
        self,
        status: int,
        payload: dict[str, Any],
        *,
        allowed_origin: str | None = None,
        include_cors: bool = True,
    ) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self._send_security_headers(allowed_origin, include_cors=include_cors)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_error(
        self,
        status: int,
        error_code: str | None,
        message: str,
        *,
        allowed_origin: str | None = None,
        include_cors: bool = True,
    ) -> None:
        payload: dict[str, Any] = {"error": True, "message": message}
        if error_code is not None:
            payload["error_code"] = error_code
        self._send_json(status, payload, allowed_origin=allowed_origin, include_cors=include_cors)

    def _send_forbidden(
        self,
        code: str = "FORBIDDEN_ORIGIN",
        message: str = "Request origin or host is not permitted.",
    ) -> None:
        self._send_error(403, code, message, allowed_origin=None, include_cors=False)

    def _authorize_and_parse(
        self,
        *,
        require_token_on_null: bool | Callable[[str], bool],
    ) -> tuple[str, dict[str, list[str]], str | None] | None:
        """Record activity, parse URL/query, and enforce Host/Origin/token policy (sending 403 on denial)."""
        self._studio._touch()
        parsed_url = urllib.parse.urlparse(self.path)
        clean_path = parsed_url.path
        query_params = urllib.parse.parse_qs(parsed_url.query)
        require_token = (
            require_token_on_null(clean_path)
            if callable(require_token_on_null)
            else require_token_on_null
        )
        ok, allowed_origin = self._authorize_request(
            query_params=query_params,
            require_token_on_null=require_token,
        )
        if not ok:
            self._send_forbidden()
            return None
        return clean_path, query_params, allowed_origin

    def _decode_json_body(self, raw_body: bytes) -> Any:
        try:
            return json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise _HTTPRequestError(400, "INVALID_JSON", "Malformed JSON body.") from exc

    def _read_bounded_body(self) -> bytes:
        try:
            content_len = int(self.headers.get("Content-Length", "0"))
        except ValueError as exc:
            raise _HTTPRequestError(400, "INVALID_LENGTH", "Invalid Content-Length") from exc

        max_upload_bytes = self._studio._config.max_file_bytes
        if content_len <= 0:
            raise _HTTPRequestError(
                400,
                "PAYLOAD_SIZE_ERROR",
                f"Request payload must be between 1 byte and {max_upload_bytes} bytes.",
            )
        if content_len > max_upload_bytes:
            raise _HTTPRequestError(
                413,
                "PAYLOAD_SIZE_ERROR",
                f"Request payload exceeds configured limit ({max_upload_bytes} bytes).",
            )
        return self.rfile.read(content_len)

    def _serve_dashboard_html(self) -> None:
        body, csp_header = self._studio._get_rendered_dashboard()
        self.send_response(200)
        # Never expose token-bearing HTML across CORS (especially Origin: null)
        self._send_security_headers(None, csp=csp_header, include_cors=False)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _serve_browse(self, query_params: dict[str, list[str]], allowed_origin: str | None) -> None:
        dir_arg = query_params.get("dir", [""])[0]
        try:
            payload = _browse_directory(dir_arg)
        except ValidationError as exc:
            raise _HTTPRequestError(403, exc.error_code, _sanitize_error_message(str(exc))) from exc
        self._send_json(200, payload, allowed_origin=allowed_origin)

    def _stream_sse_events(self) -> None:
        studio = self._studio
        last_ver = -1
        last_ping = time.monotonic()
        while not studio._stop_event.is_set():
            ver = studio._get_version()
            if ver != last_ver:
                msg, ver = studio._get_sse_snapshot()
                last_ver = ver
                self.wfile.write(msg)
                self.wfile.flush()
                last_ping = time.monotonic()
            elif (time.monotonic() - last_ping) >= _SSE_HEARTBEAT_SECONDS:
                self.wfile.write(b": keepalive\n\n")
                self.wfile.flush()
                last_ping = time.monotonic()
            # Wake immediately on peer FIN/EOF while polling stop_event every 100ms
            if _is_peer_disconnected(self.connection, timeout=0.1):
                return

    def _serve_sse_stream(self, allowed_origin: str | None) -> None:
        studio = self._studio
        with studio._sse_lock:
            if studio._active_sse_clients >= _MAX_SSE_CLIENTS:
                raise _HTTPRequestError(
                    503,
                    "SSE_CAPACITY_EXCEEDED",
                    "Maximum concurrent SSE clients reached.",
                )
            studio._active_sse_clients += 1

        self.close_connection = True
        try:
            self.send_response(200)
            self._send_security_headers(allowed_origin, include_cors=True)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "close")
            self.end_headers()
            self._stream_sse_events()
        except (BrokenPipeError, ConnectionResetError, OSError):
            return
        finally:
            with studio._sse_lock:
                studio._active_sse_clients = max(0, studio._active_sse_clients - 1)

    def _handle_scan_path(self, raw_body: bytes, allowed_origin: str | None) -> None:
        req_json = self._decode_json_body(raw_body)
        try:
            _SCAN_PATH_VALIDATOR.validate(req_json)
        except jsonschema.ValidationError as exc:
            raise _HTTPRequestError(400, "INVALID_PAYLOAD", exc.message) from exc

        raw_img_path = req_json["image_path"].strip()
        if not raw_img_path:
            raise _HTTPRequestError(400, "MISSING_PATH", "image_path is required.")

        try:
            candidate_path = _resolve_contained_path(raw_img_path)
        except ValidationError as exc:
            raise _HTTPRequestError(403, exc.error_code, _sanitize_error_message(str(exc))) from exc

        try:
            report = self._studio._run_pipeline_on_path(candidate_path)
            updated_dict = self._studio.update_report(report, source_image_path=candidate_path)
        except (ValidationError, OCREngineUnavailableError, PixelGuardError) as exc:
            raise _HTTPRequestError(
                400,
                getattr(exc, "error_code", "SCAN_ERROR"),
                _sanitize_error_message(str(exc)),
            ) from exc
        self._send_json(200, updated_dict, allowed_origin=allowed_origin)

    def _handle_scan_upload(self, raw_body: bytes, allowed_origin: str | None) -> None:
        raw_header_name = urllib.parse.unquote(self.headers.get("X-Filename", "uploaded_image.png"))
        safe_name = _sanitize_upload_filename(raw_header_name)

        with tempfile.TemporaryDirectory(prefix="pixel_guard_upload_") as tmp_dir:
            staged_path = Path(tmp_dir) / safe_name
            try:
                staged_path.write_bytes(raw_body)
                report = self._studio._run_pipeline_on_path(staged_path)
                clean_report = replace(
                    report,
                    image_filename=safe_name,
                    image_path=safe_name,
                )
                updated_dict = self._studio.update_report(clean_report, source_image_path=staged_path)
            except (ValidationError, OCREngineUnavailableError, PixelGuardError) as exc:
                raise _HTTPRequestError(
                    400,
                    getattr(exc, "error_code", "SCAN_ERROR"),
                    _sanitize_error_message(str(exc)),
                ) from exc
            except OSError as exc:
                raise _HTTPRequestError(500, "IO_ERROR", _sanitize_error_message(str(exc))) from exc
        self._send_json(200, updated_dict, allowed_origin=allowed_origin)

    def _resolve_publish_dashboard_target(self, dash_target_str: str | None) -> Path | None:
        if not dash_target_str:
            return None
        root = get_project_root().resolve()
        try:
            resolved_dash = _resolve_path_under_root(dash_target_str, root)
        except ValidationError as exc:
            raise _HTTPRequestError(
                403,
                exc.error_code,
                "dashboard_path contains illegal null byte.",
            ) from exc
        except (OSError, ValueError) as exc:
            raise _HTTPRequestError(400, "INVALID_PATH", "Invalid dashboard_path.") from exc

        is_current_target = resolved_dash == self._studio._dashboard_file_path
        is_workspace_html = resolved_dash.is_relative_to(root) and resolved_dash.suffix.lower() == ".html"
        if not (is_current_target or is_workspace_html):
            raise _HTTPRequestError(
                403,
                "PATH_OUTSIDE_WORKSPACE",
                "dashboard_path must be an .html file within the repository workspace.",
            )
        if resolved_dash.is_dir():
            raise _HTTPRequestError(
                400,
                "INVALID_DASHBOARD_TARGET",
                "dashboard_path must refer to a file, not a directory.",
            )
        return resolved_dash

    def _handle_publish_report(self, raw_body: bytes, allowed_origin: str | None) -> None:
        payload = self._decode_json_body(raw_body)
        if not isinstance(payload, dict):
            raise _HTTPRequestError(400, "INVALID_PAYLOAD", "JSON root must be an object.")

        if "report" in payload:
            try:
                _PUBLISH_WRAPPER_VALIDATOR.validate(payload)
            except jsonschema.ValidationError as exc:
                raise _HTTPRequestError(400, "INVALID_PAYLOAD", exc.message) from exc
            raw_report = payload["report"]
            dash_target_str = payload.get("dashboard_path")
        else:
            raw_report = payload
            dash_target_str = None

        try:
            validated_report = _validate_report_payload(raw_report)
        except ValidationError as exc:
            raise _HTTPRequestError(400, exc.error_code, _sanitize_error_message(str(exc))) from exc

        dash_target = self._resolve_publish_dashboard_target(dash_target_str)

        try:
            updated_dict = self._studio.update_report(validated_report, dashboard_target=dash_target)
        except PixelGuardError as exc:
            raise _HTTPRequestError(500, "DASHBOARD_WRITE_ERROR", _sanitize_error_message(str(exc))) from exc
        self._send_json(
            200,
            {"status": "published", "image_filename": updated_dict.get("image_filename")},
            allowed_origin=allowed_origin,
        )

    def do_OPTIONS(self) -> None:  # noqa: N802
        auth = self._authorize_and_parse(require_token_on_null=False)
        if auth is None:
            return
        _, _, allowed_origin = auth
        self.send_response(204)
        self._send_security_headers(allowed_origin, include_cors=True)
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802
        auth = self._authorize_and_parse(require_token_on_null=lambda p: p != "/api/health")
        if auth is None:
            return
        clean_path, query_params, allowed_origin = auth

        try:
            if clean_path in {"/", "/dashboard.html", "/index.html"}:
                self._serve_dashboard_html()
            elif clean_path == "/api/health":
                self._send_json(
                    200,
                    {
                        "status": "ok",
                        "skill": "pixel-guard",
                        "port": self._studio.port,
                        "capabilities": ["browse"],
                    },
                    allowed_origin=allowed_origin,
                )
            elif clean_path == "/api/fixtures":
                self._send_json(
                    200,
                    {"fixtures": _discover_available_images()},
                    allowed_origin=allowed_origin,
                )
            elif clean_path == "/api/browse":
                self._serve_browse(query_params, allowed_origin)
            elif clean_path == "/events":
                self._serve_sse_stream(allowed_origin)
            else:
                raise _HTTPRequestError(404, None, f"Unknown route: {clean_path}")
        except _HTTPRequestError as exc:
            self._send_error(exc.status, exc.error_code, exc.message, allowed_origin=allowed_origin)

    def do_POST(self) -> None:  # noqa: N802
        auth = self._authorize_and_parse(require_token_on_null=True)
        if auth is None:
            return
        clean_path, _, allowed_origin = auth

        try:
            raw_body = self._read_bounded_body()
            if clean_path == "/api/scan-path":
                self._handle_scan_path(raw_body, allowed_origin)
            elif clean_path == "/api/scan-upload":
                self._handle_scan_upload(raw_body, allowed_origin)
            elif clean_path == "/api/publish-report":
                self._handle_publish_report(raw_body, allowed_origin)
            else:
                raise _HTTPRequestError(404, None, f"Unknown POST route: {clean_path}")
        except _HTTPRequestError as exc:
            self._send_error(exc.status, exc.error_code, exc.message, allowed_origin=allowed_origin)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        logger.debug("Dashboard HTTP: " + format, *args)


class DashboardSSEServer:
    """Loopback HTTP + SSE Studio Server supporting Load Image dialog, directory browsing, and uploads."""

    def __init__(
        self,
        initial_report: ScanReport | dict[str, Any],
        host: str = "127.0.0.1",
        port: int = DEFAULT_STUDIO_PORT,
        dashboard_file_path: Path | None = None,
        config: ScanConfig | None = None,
        idle_timeout_seconds: float | None = None,
        studio_token: str | None = None,
        source_image_path: str | Path | None = None,
    ) -> None:
        self._config = config or ScanConfig.from_env()
        self._report_dict: dict[str, Any] = attach_dashboard_previews(
            initial_report,
            source_image_path=source_image_path,
            max_image_pixels=self._config.max_image_pixels,
        )
        self._lock = threading.Lock()
        self._update_lock = threading.Lock()
        self._sse_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._serving = threading.Event()
        self._serve_thread: threading.Thread | None = None
        self._active_sse_clients = 0
        self._version = 1
        self._cached_html_ver = -1
        self._cached_html: tuple[bytes, str] | None = None
        self._cached_sse_ver = -1
        self._cached_sse_bytes = b""
        self._last_activity = time.monotonic()
        self._dashboard_file_path = (
            dashboard_file_path.resolve() if dashboard_file_path else default_dashboard_path()
        )
        self._idle_timeout = idle_timeout_seconds
        self.host = host
        self.studio_token = (
            studio_token
            or os.getenv("PIXEL_GUARD_STUDIO_TOKEN", "").strip()
            or secrets.token_urlsafe(32)
        )
        self._httpd = _StudioHTTPServer((host, port), self)
        self.port = int(self._httpd.server_address[1])
        formatted_host = f"[{self.host}]" if ":" in self.host else self.host
        self.api_url = f"http://{formatted_host}:{self.port}"
        _write_studio_token(self.port, self.studio_token)

        if self._idle_timeout is not None and self._idle_timeout > 0:
            watchdog = threading.Thread(target=self._idle_watchdog, daemon=True)
            watchdog.start()

    def _touch(self) -> None:
        self._last_activity = time.monotonic()

    def _idle_watchdog(self) -> None:
        assert self._idle_timeout is not None
        while not self._stop_event.wait(5.0):
            if (time.monotonic() - self._last_activity) > self._idle_timeout:
                logger.info("Dashboard Studio server idle timeout reached; shutting down.")
                self.shutdown()
                return

    def update_report(
        self,
        new_report: ScanReport | dict[str, Any],
        dashboard_target: Path | None = None,
        source_image_path: str | Path | None = None,
    ) -> dict[str, Any]:
        """Atomically update active report, sync dashboard.html on disk, and cache rendered HTML."""
        enriched = attach_dashboard_previews(
            new_report,
            source_image_path=source_image_path,
            max_image_pixels=self._config.max_image_pixels,
        )
        with self._update_lock:
            with self._lock:
                target_file = (
                    dashboard_target.resolve()
                    if dashboard_target is not None
                    else self._dashboard_file_path
                )

            html_str, csp_header = render_dashboard_html_with_csp(
                enriched,
                studio_api_url=self.api_url,
                studio_token=self.studio_token,
                max_image_pixels=self._config.max_image_pixels,
            )
            _write_rendered_dashboard(target_file, html_str)
            rendered_cache = (html_str.encode("utf-8"), csp_header)

            with self._lock:
                self._report_dict = enriched
                self._version += 1
                self._cached_html = rendered_cache
                self._cached_html_ver = self._version
                if dashboard_target is not None:
                    self._dashboard_file_path = target_file

        return enriched

    def write_current_dashboard(
        self,
        output_path: Path | None = None,
        *,
        source_image_path: str | Path | None = None,
    ) -> Path:
        """Write the active report to disk bound to this server's URL and session token."""
        with self._update_lock:
            with self._lock:
                report_dict = self._report_dict
                target = output_path if output_path is not None else self._dashboard_file_path
            return write_dashboard_file(
                report_dict,
                output_path=target,
                studio_api_url=self.api_url,
                source_image_path=source_image_path,
                studio_token=self.studio_token,
                max_image_pixels=self._config.max_image_pixels,
            )

    def _get_version(self) -> int:
        with self._lock:
            return self._version

    def _get_rendered_dashboard(self) -> tuple[bytes, str]:
        with self._lock:
            ver = self._version
            if self._cached_html is not None and self._cached_html_ver == ver:
                return self._cached_html
            report_dict = self._report_dict

        html_str, csp_header = render_dashboard_html_with_csp(
            report_dict,
            studio_api_url=self.api_url,
            studio_token=self.studio_token,
            max_image_pixels=self._config.max_image_pixels,
        )
        rendered = (html_str.encode("utf-8"), csp_header)
        with self._lock:
            if self._version == ver:
                self._cached_html = rendered
                self._cached_html_ver = ver
        return rendered

    def _get_sse_snapshot(self) -> tuple[bytes, int]:
        with self._lock:
            ver = self._version
            if self._cached_sse_ver == ver:
                return self._cached_sse_bytes, ver
            report_dict = self._report_dict

        data = json.dumps(report_dict, ensure_ascii=False)
        msg = f"event: scan_update\ndata: {data}\n\n".encode("utf-8")
        with self._lock:
            if self._version == ver:
                self._cached_sse_bytes = msg
                self._cached_sse_ver = ver
        return msg, ver

    def _run_pipeline_on_path(self, image_path: str | Path) -> ScanReport:
        from .pipeline import scan_image

        return scan_image(image_path, config=self._config)

    def _allowed_origins(self) -> set[str]:
        return {
            f"http://127.0.0.1:{self.port}",
            f"http://localhost:{self.port}",
            f"http://[::1]:{self.port}",
        }

    def serve_forever(self) -> None:
        self._serve_thread = threading.current_thread()
        self._serving.set()
        try:
            self._httpd.serve_forever()
        finally:
            self._serving.clear()

    def shutdown(self) -> None:
        self._stop_event.set()
        _clear_studio_token(self.port, self.studio_token)

        def _stop() -> None:
            try:
                if self._serving.is_set():
                    self._httpd.shutdown()
            finally:
                self._httpd.server_close()

        if self._serving.is_set() and threading.current_thread() is self._serve_thread:
            threading.Thread(target=_stop, daemon=True).start()
        else:
            _stop()


def _assert_loopback_api_url(api_url: str) -> str:
    """Ensure internal loopback probes/publishes strictly target 127.0.0.1."""
    _parse_loopback_http_url(api_url, allowed_hosts=frozenset({"127.0.0.1"}))
    return api_url.rstrip("/")


def _probe_studio_health(api_url: str, timeout: float = 0.35) -> bool:
    """Return True if a pixel-guard Studio server with /api/browse responds at api_url."""
    try:
        base = _assert_loopback_api_url(api_url)
        with _LOOPBACK_OPENER.open(f"{base}/api/health", timeout=timeout) as resp:
            if resp.status != 200:
                return False
            data = json.loads(resp.read().decode("utf-8"))
            if not isinstance(data, dict) or data.get("skill") != "pixel-guard":
                return False
            caps = data.get("capabilities")
            if isinstance(caps, list) and "browse" in caps:
                return True
        with _LOOPBACK_OPENER.open(f"{base}/api/browse", timeout=timeout) as b_resp:
            return b_resp.status == 200
    except (urllib.error.URLError, OSError, ValueError, ValidationError):
        return False


def _is_tcp_port_free(port: int) -> bool:
    """Return True if 127.0.0.1:<port> can be bound cleanly."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        if os.name != "nt":
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("127.0.0.1", port))
            return True
        except OSError:
            return False


def _publish_to_running_studio(
    api_url: str,
    report: ScanReport | dict[str, Any],
    dashboard_path: Path,
    source_image_path: str | Path | None = None,
    max_image_pixels: int = DEFAULT_MAX_IMAGE_PIXELS,
) -> bool:
    """Push a newly generated ScanReport (with image previews) into an already-running Studio daemon."""
    try:
        base = _assert_loopback_api_url(api_url)
    except ValidationError:
        return False

    enriched = attach_dashboard_previews(
        report,
        source_image_path=source_image_path,
        max_image_pixels=max_image_pixels,
    )
    root = get_project_root().resolve()
    resolved_dash = dashboard_path.resolve()
    dash_arg: str | None = (
        to_project_relative_path(resolved_dash)
        if resolved_dash.is_relative_to(root) and resolved_dash.suffix.lower() == ".html"
        else None
    )
    body = json.dumps(
        {"report": enriched, "dashboard_path": dash_arg},
        ensure_ascii=False,
    ).encode("utf-8")

    parsed = urllib.parse.urlparse(base)
    token = read_studio_token(parsed.port or DEFAULT_STUDIO_PORT)
    headers = {"Content-Type": "application/json"}
    if token:
        headers["X-Pixel-Guard-Token"] = token

    req = urllib.request.Request(
        f"{base}/api/publish-report",
        data=body,
        headers=headers,
        method="POST",
    )
    try:
        with _LOOPBACK_OPENER.open(req, timeout=2.5) as resp:
            return resp.status == 200
    except (urllib.error.URLError, OSError):
        return False


def _reuse_or_find_studio_port(
    report: ScanReport | dict[str, Any],
    resolved_dash: Path,
    start_port: int,
    *,
    source_image_path: str | Path | None,
    max_image_pixels: int,
) -> tuple[str | None, int | None]:
    """Publish to an existing healthy Studio daemon or return the first free loopback port."""
    free_port: int | None = None
    for candidate_port in range(start_port, min(start_port + 20, 65536)):
        if _is_tcp_port_free(candidate_port):
            if free_port is None:
                free_port = candidate_port
            continue
        candidate_url = f"http://127.0.0.1:{candidate_port}"
        if not _probe_studio_health(candidate_url):
            continue
        if _publish_to_running_studio(
            candidate_url,
            report,
            resolved_dash,
            source_image_path=source_image_path,
            max_image_pixels=max_image_pixels,
        ):
            return candidate_url, None
        logger.debug("Running Studio at %s rejected publish; searching for another port.", candidate_url)
    return None, free_port


def _write_bootstrap_report(enriched_report: dict[str, Any], port: int) -> Path | None:
    """Persist an owner-only bootstrap report JSON so the spawned daemon skips re-running OCR."""
    bootstrap_path = _studio_runtime_dir() / f"bootstrap_{port}_{secrets.token_hex(8)}.json"
    try:
        _atomic_write_text(
            bootstrap_path,
            json.dumps(enriched_report, ensure_ascii=False),
            mode=0o600,
            strict_chmod=True,
        )
        return bootstrap_path
    except OSError as exc:
        logger.debug("Could not write daemon bootstrap report: %s", exc)
        return None


def _build_daemon_popen_kwargs(child_env: dict[str, str]) -> dict[str, Any]:
    """Assemble cross-platform detached process flags for the background Studio daemon."""
    popen_kwargs: dict[str, Any] = {
        "cwd": str(get_project_root()),
        "env": child_env,
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
    }
    if os.name == "nt":
        popen_kwargs["creationflags"] = (
            getattr(subprocess, "DETACHED_PROCESS", 0)
            | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        )
    else:
        popen_kwargs["start_new_session"] = True
    return popen_kwargs


def _spawn_studio_daemon(
    enriched_report: dict[str, Any],
    resolved_dash: Path,
    free_port: int,
    *,
    idle_timeout_seconds: float,
    source_image_path: str | Path | None,
) -> str | None:
    """Spawn a detached loopback Studio daemon and wait until /api/health reports ready."""
    cli_script = get_project_root() / "scripts" / "pixel_guard_cli.py"
    if not cli_script.is_file():
        return None

    daemon_image_arg = (
        str(Path(source_image_path).resolve())
        if source_image_path is not None
        else str(enriched_report.get("image_path") or "")
    )
    api_url = f"http://127.0.0.1:{free_port}"
    daemon_token = secrets.token_urlsafe(32)
    _write_studio_token(free_port, daemon_token)
    bootstrap_path = _write_bootstrap_report(enriched_report, free_port)

    def _cleanup_spawn_artifacts() -> None:
        _clear_studio_token(free_port, daemon_token)
        if bootstrap_path is not None:
            try:
                bootstrap_path.unlink(missing_ok=True)
            except OSError:
                pass

    child_env = os.environ.copy()
    child_env["PIXEL_GUARD_STUDIO_TOKEN"] = daemon_token
    cmd = [
        sys.executable,
        str(cli_script),
        "--studio-daemon",
        "--studio-port",
        str(free_port),
        "--dashboard-target",
        str(resolved_dash),
        "--studio-idle-timeout",
        str(int(idle_timeout_seconds)),
    ]
    if bootstrap_path is not None:
        cmd.extend(["--initial-report-file", str(bootstrap_path)])
    cmd.extend(["--", daemon_image_arg])

    try:
        proc = subprocess.Popen(cmd, **_build_daemon_popen_kwargs(child_env))
    except OSError as exc:
        logger.debug("Could not spawn background Studio daemon: %s", exc)
        _cleanup_spawn_artifacts()
        return None

    deadline = time.monotonic() + 8.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            logger.debug("Background Studio daemon exited early with code %s", proc.returncode)
            break
        if _probe_studio_health(api_url, timeout=0.25):
            return api_url
        time.sleep(0.08)

    if proc.poll() is None:
        try:
            proc.terminate()
        except OSError:
            pass
    _cleanup_spawn_artifacts()
    return None


def ensure_studio_daemon(
    report: ScanReport | dict[str, Any],
    dashboard_path: str | Path | None = None,
    port: int = DEFAULT_STUDIO_PORT,
    idle_timeout_seconds: float = 3600.0,
    source_image_path: str | Path | None = None,
    max_image_pixels: int = DEFAULT_MAX_IMAGE_PIXELS,
) -> str | None:
    """Ensure a local background Studio server is running, automatically skipping busy ports."""
    resolved_dash = (Path(dashboard_path) if dashboard_path is not None else default_dashboard_path()).resolve()
    enriched = attach_dashboard_previews(
        report,
        source_image_path=source_image_path,
        max_image_pixels=max_image_pixels,
    )
    existing_url, free_port = _reuse_or_find_studio_port(
        enriched,
        resolved_dash,
        port,
        source_image_path=source_image_path,
        max_image_pixels=max_image_pixels,
    )
    if existing_url is not None:
        return existing_url
    if free_port is None:
        return None
    return _spawn_studio_daemon(
        enriched,
        resolved_dash,
        free_port,
        idle_timeout_seconds=idle_timeout_seconds,
        source_image_path=source_image_path,
    )


def is_auto_daemon_disabled() -> bool:
    """Return True when PIXEL_GUARD_NO_AUTO_DAEMON opts out of background Studio spawning."""
    return os.getenv("PIXEL_GUARD_NO_AUTO_DAEMON", "").strip().lower() in {"1", "true", "yes"}


def sync_dashboard_and_studio(
    report: ScanReport | dict[str, Any],
    *,
    dashboard_path: Path,
    port: int = DEFAULT_STUDIO_PORT,
    source_image_path: str | Path | None = None,
    max_image_pixels: int = DEFAULT_MAX_IMAGE_PIXELS,
    start_daemon: bool = True,
    ensure_daemon_fn: Callable[..., str | None] | None = None,
) -> dict[str, Any]:
    """Attach previews, optionally sync/spawn the Studio daemon, and write dashboard.html."""
    studio_url = f"http://127.0.0.1:{port}"
    enriched = attach_dashboard_previews(
        report,
        source_image_path=source_image_path,
        max_image_pixels=max_image_pixels,
    )
    if start_daemon:
        launcher = ensure_daemon_fn or ensure_studio_daemon
        live_url = launcher(
            enriched,
            dashboard_path=dashboard_path,
            port=port,
            source_image_path=source_image_path,
            max_image_pixels=max_image_pixels,
        )
        if live_url:
            studio_url = live_url
    write_dashboard_file(
        enriched,
        output_path=dashboard_path,
        studio_api_url=studio_url,
        source_image_path=source_image_path,
        max_image_pixels=max_image_pixels,
    )
    return enriched
