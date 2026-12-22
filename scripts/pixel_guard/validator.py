"""Magic-byte signature verification, polyglot detection, and decompression guards."""

from __future__ import annotations

import contextlib
import hashlib
import logging
import stat
import threading
from collections.abc import Iterator
from pathlib import Path

from PIL import Image, ImageSequence, UnidentifiedImageError

from .config import ScanConfig, ValidationError, to_project_relative_path
from .models import ValidatedAsset

logger = logging.getLogger("pixel_guard.validator")
PIL_LIMIT_LOCK = threading.Lock()


@contextlib.contextmanager
def pil_image_limit(max_image_pixels: int) -> Iterator[None]:
    """Serialize temporary Pillow MAX_IMAGE_PIXELS overrides across concurrent threads."""
    with PIL_LIMIT_LOCK:
        previous_limit = Image.MAX_IMAGE_PIXELS
        Image.MAX_IMAGE_PIXELS = max_image_pixels
        try:
            yield
        finally:
            Image.MAX_IMAGE_PIXELS = previous_limit


# Binary header/tail markers indicative of script/executable polyglots masquerading as images
_SCRIPT_POLYGLOT_MARKERS: tuple[bytes, ...] = (
    b"<!doctype html",
    b"<html",
    b"<script",
    b"<?php",
)
_HEADER_POLYGLOT_MARKERS: tuple[bytes, ...] = (*_SCRIPT_POLYGLOT_MARKERS, b"\x7felf")
_PALETTE_MODES: frozenset[str] = frozenset({"P", "PA"})


def detect_magic_format(header: bytes) -> str | None:
    """Identify true container format from raw leading magic bytes."""
    if len(header) < 4:
        return None
    if header.startswith(b"\xff\xd8\xff"):
        return "JPEG"
    if header.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG"
    if header.startswith((b"GIF87a", b"GIF89a")):
        return "GIF"
    if header.startswith(b"BM") and len(header) >= 14:
        return "BMP"
    if len(header) >= 12 and header[:4] == b"RIFF" and header[8:12] == b"WEBP":
        return "WEBP"
    if header.startswith((b"II*\x00", b"MM\x00*")):
        return "TIFF"
    if header[0] == ord("P") and header[1] in b"123456" and header[2] in b" \t\r\n":
        return "PPM"
    return None


def _check_polyglot_bytes(head: bytes, tail: bytes) -> None:
    """Reject files embedding executable headers or active HTML/script payloads."""
    if head.startswith(b"MZ"):
        raise ValidationError(
            "Rejected PE executable header masquerading as an image file.",
            error_code="POLYGLOT_OR_INVALID_SIGNATURE",
        )
    if head.lstrip().startswith(b"#!"):
        raise ValidationError(
            "Rejected script shebang header masquerading as an image file.",
            error_code="POLYGLOT_OR_INVALID_SIGNATURE",
        )
    head_lower = head[:1024].lower()
    for marker in _HEADER_POLYGLOT_MARKERS:
        if marker in head_lower:
            raise ValidationError(
                f"Rejected polyglot payload containing signature {marker.decode('latin-1', errors='replace')!r} in file header.",
                error_code="POLYGLOT_OR_INVALID_SIGNATURE",
            )
    tail_lower = tail.lower()
    for script_marker in _SCRIPT_POLYGLOT_MARKERS:
        if script_marker in tail_lower:
            raise ValidationError(
                f"Rejected polyglot payload containing trailing script signature {script_marker.decode('latin-1')!r}.",
                error_code="POLYGLOT_OR_INVALID_SIGNATURE",
            )


def _validate_frame_dimensions(
    width: int,
    height: int,
    max_image_pixels: int,
    filename: str,
    frame_idx: int | None = None,
) -> None:
    label = f"Frame {frame_idx}" if frame_idx is not None else "Image"
    if width <= 0 or height <= 0:
        raise ValidationError(
            f"Invalid {label.lower()} dimensions ({width}x{height}) in {filename}.",
            error_code="CORRUPTED_IMAGE_STREAM",
        )
    if width * height > max_image_pixels:
        raise ValidationError(
            f"{label} pixel count ({width * height}) exceeds configured safety limit ({max_image_pixels}).",
            error_code="IMAGE_DIMENSIONS_EXCEEDED",
        )


def _hash_and_sample_edges(path: Path, display_path: str) -> tuple[str, bytes, bytes]:
    """Stream file once to compute SHA-256 while capturing leading and trailing 4 KiB windows."""
    hasher = hashlib.sha256()
    try:
        with path.open("rb") as fh:
            first_chunk = fh.read(65536)
            head = first_chunk[:4096]
            hasher.update(first_chunk)
            tail_buf = first_chunk[-4096:]
            while True:
                chunk = fh.read(65536)
                if not chunk:
                    break
                hasher.update(chunk)
                tail_buf = chunk[-4096:] if len(chunk) >= 4096 else (tail_buf + chunk)[-4096:]
    except OSError as exc:
        raise ValidationError(
            f"Unable to read file {display_path}: {exc}",
            error_code="IO_ERROR",
        ) from exc
    return hasher.hexdigest(), head, tail_buf


def _inspect_and_verify_frames(path: Path, config: ScanConfig) -> tuple[int, int, int, int]:
    """Open, verify header/first-frame decode, and validate per-frame bounds within PIL pixel cap."""
    with Image.open(path) as img:
        width, height = img.size
        _validate_frame_dimensions(width, height, config.max_image_pixels, path.name)
        frames_total = int(getattr(img, "n_frames", 1) or 1)
        channels = 4 if img.mode in _PALETTE_MODES else len(img.getbands())
        img.verify()

    # Re-open and decode first frame raster to detect mid-stream truncation,
    # and verify dimensions of all subsequent frames up to config.max_frames.
    with Image.open(path) as img_check:
        img_check.load()
        if frames_total > 1:
            for frame_idx, frame in zip(range(config.max_frames), ImageSequence.Iterator(img_check)):
                fw, fh = frame.size
                _validate_frame_dimensions(fw, fh, config.max_image_pixels, path.name, frame_idx=frame_idx)

    return width, height, channels, frames_total


def _verify_image_stream(path: Path, config: ScanConfig) -> tuple[int, int, int, int]:
    """Verify container integrity, first-frame raster decode, and per-frame dimensions under PIL pixel cap."""
    try:
        with pil_image_limit(config.max_image_pixels):
            return _inspect_and_verify_frames(path, config)
    except Image.DecompressionBombError as exc:
        raise ValidationError(
            f"Rejected potential decompression bomb in {path.name}: {exc}",
            error_code="IMAGE_DIMENSIONS_EXCEEDED",
        ) from exc
    except ValidationError:
        raise
    except (UnidentifiedImageError, OSError, SyntaxError, ValueError, EOFError) as exc:
        raise ValidationError(
            f"Corrupted or truncated image stream in {path.name}: {exc}",
            error_code="CORRUPTED_IMAGE_STREAM",
        ) from exc


def validate_image_file(image_path: str | Path, config: ScanConfig) -> ValidatedAsset:
    """Validate existence, size bounds, magic bytes, polyglot safety, dimensions, and stream integrity."""
    path = Path(image_path)
    display_path = to_project_relative_path(path)
    try:
        st = path.stat()
    except FileNotFoundError as exc:
        raise ValidationError(
            f"Image file not found: {display_path}",
            error_code="FILE_NOT_FOUND",
        ) from exc
    except OSError as exc:
        raise ValidationError(
            f"Unable to stat file {display_path}: {exc}",
            error_code="IO_ERROR",
        ) from exc

    if not stat.S_ISREG(st.st_mode):
        raise ValidationError(
            f"Target path is not a regular file: {display_path}",
            error_code="NOT_A_FILE",
        )

    file_size = st.st_size
    if file_size == 0:
        raise ValidationError(
            f"Image file is empty (0 bytes): {display_path}",
            error_code="CORRUPTED_IMAGE_STREAM",
        )
    if file_size > config.max_file_bytes:
        raise ValidationError(
            f"Image file size ({file_size} bytes) exceeds configured safety limit ({config.max_file_bytes} bytes).",
            error_code="FILE_SIZE_EXCEEDED",
        )

    sha256_hex, head, tail = _hash_and_sample_edges(path, display_path)
    detected_format = detect_magic_format(head)
    _check_polyglot_bytes(head, tail)

    if detected_format is None:
        raise ValidationError(
            f"Unsupported or unrecognized binary image signature in {path.name}. "
            "Supported raster formats: JPEG, PNG, WEBP, BMP, GIF, TIFF, PBM/PGM/PPM.",
            error_code="UNSUPPORTED_IMAGE_FORMAT",
        )

    width, height, channels, frames_total = _verify_image_stream(path, config)

    logger.debug(
        "Validated %s (%s, %dx%d, %d ch, %d frames)",
        path.name,
        detected_format,
        width,
        height,
        channels,
        frames_total,
    )
    return ValidatedAsset(
        path=str(path),
        filename=path.name,
        sha256=sha256_hex,
        detected_format=detected_format,
        width=width,
        height=height,
        channels=channels,
        frames_total=frames_total,
    )
