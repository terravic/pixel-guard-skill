"""Non-pixel container metadata harvester (EXIF, PNG chunks, XMP, IPTC, GIF comments)."""

from __future__ import annotations

import logging
import os
import re
import struct
import urllib.parse
import xml.etree.ElementTree as ET
import zlib
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from PIL import ExifTags, Image

from .config import (
    DEFAULT_MAX_FILE_BYTES,
    DEFAULT_MAX_IMAGE_PIXELS,
    DEFAULT_MAX_METADATA_CHUNK_BYTES,
)
from .models import MetadataEntry
from .validator import pil_image_limit

logger = logging.getLogger("pixel_guard.metadata")

try:
    import piexif  # type: ignore[import-untyped]
except ImportError:  # pragma: no cover
    piexif = None

_PRINTABLE_CLEAN_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]+")
_WHITESPACE_COLLAPSE_RE = re.compile(r"\s{2,}")
_XML_TAG_STRIP_RE = re.compile(r"<[^>]+>")
_IGNORED_PIL_INFO_KEYS: frozenset[str] = frozenset({
    "exif",
    "icc_profile",
    "dpi",
    "gamma",
    "jfif",
    "jfif_version",
    "jfif_unit",
    "jfif_density",
    "transparency",
    "loop",
    "duration",
    "background",
    "aspect",
})

# Benign standard encoder/camera tags whose numeric/enum values are ignored unless textual
_TEXTUAL_EXIF_TAGS: set[str] = {
    "ImageDescription",
    "Make",
    "Model",
    "Software",
    "Artist",
    "Copyright",
    "DocumentName",
    "PageName",
    "HostComputer",
    "UserComment",
    "MakerNote",
    "XPTitle",
    "XPComment",
    "XPAuthor",
    "XPKeywords",
    "XPSubject",
    "CameraOwnerName",
    "BodySerialNumber",
    "LensModel",
}

_XP_UTF16_TAGS: set[str] = {"XPTitle", "XPComment", "XPAuthor", "XPKeywords", "XPSubject"}


_XMP_BENIGN_SCHEMA_HOSTS: frozenset[str] = frozenset({
    "w3.org",
    "www.w3.org",
    "purl.org",
    "www.purl.org",
})


def _decode_metadata_bytes(raw: bytes, tag_name: str) -> str:
    if not raw:
        return ""
    if tag_name in _XP_UTF16_TAGS:
        if raw.startswith((b"\xfe\xff", b"\xff\xfe")):
            return raw.decode("utf-16", errors="ignore")
        return raw.decode("utf-16-le", errors="ignore")
    if raw.startswith(b"ASCII\x00\x00\x00"):
        return raw[8:].decode("utf-8-sig", errors="replace")
    if raw.startswith(b"UNICODE\x00"):
        payload = raw[8:]
        if payload.startswith((b"\xfe\xff", b"\xff\xfe")):
            return payload.decode("utf-16", errors="ignore")
        # Try UTF-16BE then UTF-16LE based on null-byte alignment
        encoding = "utf-16-be" if (len(payload) >= 2 and payload[0] == 0 and payload[1] != 0) else "utf-16-le"
        return payload.decode(encoding, errors="ignore")
    if raw.startswith(b"JIS\x00\x00\x00\x00\x00"):
        return raw[8:].decode("shift_jis", errors="ignore")
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("latin-1", errors="ignore")


def sanitize_metadata_text(raw: Any, tag_name: str = "") -> str:
    """Convert raw metadata value (bytes, tuple, str) into clean printable text."""
    if raw is None:
        return ""
    if isinstance(raw, (tuple, list)):
        # EXIF XP* UTF-16LE tags are sometimes exposed as tuples of byte integers
        if not all(isinstance(x, int) and 0 <= x <= 255 for x in raw):
            return ""
        raw = bytes(raw)

    if isinstance(raw, bytes):
        decoded = _decode_metadata_bytes(raw, tag_name)
    elif isinstance(raw, str):
        decoded = raw
    else:
        return ""

    if not decoded:
        return ""
    cleaned = _PRINTABLE_CLEAN_RE.sub(" ", decoded).strip()
    return _WHITESPACE_COLLAPSE_RE.sub(" ", cleaned)


_PNG_CRC_BYTES = 4
_PNG_TEXT_CHUNK_TYPES: frozenset[bytes] = frozenset({b"tEXt", b"zTXt", b"iTXt"})


def _safe_zlib_decompress(data: bytes, max_bytes: int = DEFAULT_MAX_METADATA_CHUNK_BYTES) -> bytes:
    """Decompress a zlib stream with a strict upper bound to prevent decompression bombs."""
    decompressor = zlib.decompressobj()
    out = decompressor.decompress(data, max_bytes + 1)
    if len(out) > max_bytes or decompressor.unconsumed_tail:
        logger.warning("Truncated oversized compressed metadata chunk at %d bytes", max_bytes)
        return out[:max_bytes]
    return out


def _decode_png_text_chunk(
    chunk_type: bytes,
    chunk_data: bytes,
    max_chunk_bytes: int,
) -> tuple[str, str] | None:
    """Decode a single PNG tEXt, zTXt, or iTXt chunk payload."""
    if b"\x00" not in chunk_data:
        return None
    key_bytes, rest = chunk_data.split(b"\x00", 1)
    chunk_label = chunk_type.decode("ascii")

    if chunk_type == b"tEXt":
        key = key_bytes.decode("latin-1", errors="replace").strip()
        val = sanitize_metadata_text(rest[:max_chunk_bytes])
    elif chunk_type == b"zTXt":
        if len(rest) < 2 or rest[0] != 0:
            return None
        key = key_bytes.decode("latin-1", errors="replace").strip()
        try:
            decompressed = _safe_zlib_decompress(rest[1:], max_bytes=max_chunk_bytes)
        except zlib.error:
            return None
        val = sanitize_metadata_text(decompressed)
    else:
        # iTXt: keyword \0 comp_flag(1B) comp_method(1B) lang \0 translated_key \0 text
        if len(rest) < 2:
            return None
        parts = rest[2:].split(b"\x00", 2)
        if len(parts) != 3:
            return None
        key = key_bytes.decode("utf-8", errors="replace").strip()
        try:
            text_bytes = (
                _safe_zlib_decompress(parts[2], max_bytes=max_chunk_bytes)
                if rest[0] == 1
                else parts[2][:max_chunk_bytes]
            )
        except zlib.error:
            return None
        val = sanitize_metadata_text(text_bytes)

    return (f"PNG:{chunk_label}:{key}", val) if val else None


def _parse_png_text_chunks(
    path: Path,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_chunk_bytes: int = DEFAULT_MAX_METADATA_CHUNK_BYTES,
) -> list[tuple[str, str]]:
    """Stream PNG TLV headers to parse tEXt/zTXt/iTXt chunks without loading IDAT pixel data."""
    results: list[tuple[str, str]] = []
    try:
        with path.open("rb") as fh:
            limit = min(os.fstat(fh.fileno()).st_size, max_file_bytes)
            if limit < 8 or fh.read(8) != b"\x89PNG\r\n\x1a\n":
                return results

            offset = 8
            while offset + 8 <= limit:
                header = fh.read(8)
                if len(header) < 8:
                    break
                length = struct.unpack(">I", header[:4])[0]
                chunk_type = header[4:8]
                chunk_end = offset + 8 + length
                if chunk_end + _PNG_CRC_BYTES > limit or chunk_type == b"IEND":
                    break

                if chunk_type in _PNG_TEXT_CHUNK_TYPES:
                    chunk_data = fh.read(length)
                    if len(chunk_data) < length:
                        break
                    fh.seek(_PNG_CRC_BYTES, os.SEEK_CUR)
                    decoded = _decode_png_text_chunk(chunk_type, chunk_data, max_chunk_bytes)
                    if decoded is not None:
                        results.append(decoded)
                else:
                    fh.seek(length + _PNG_CRC_BYTES, os.SEEK_CUR)
                offset = chunk_end + _PNG_CRC_BYTES
    except OSError:
        return results
    return results


def _strip_xml_tags(raw_xml: str) -> str:
    return sanitize_metadata_text(_XML_TAG_STRIP_RE.sub(" ", raw_xml))


def _extract_safe_xmp_strings(xmp_xml: str, max_chars: int = DEFAULT_MAX_METADATA_CHUNK_BYTES) -> list[str]:
    """Safely extract text values from XMP XML while blocking entity expansion and oversized packets."""
    bounded_xml = xmp_xml[:max_chars]
    lowered = bounded_xml.lower()
    if "<!entity" in lowered or "<!doctype" in lowered:
        # Strip DOCTYPE headers rather than expanding entities; return stripped text fallback
        clean = _strip_xml_tags(bounded_xml)
        return [clean] if clean else []

    try:
        root = ET.fromstring(bounded_xml)
    except ET.ParseError:
        clean = _strip_xml_tags(bounded_xml)
        return [clean] if clean else []

    extracted: list[str] = []
    for elem in root.iter():
        if elem.text and elem.text.strip():
            clean = sanitize_metadata_text(elem.text)
            if clean and len(clean) >= 3:
                extracted.append(clean)
        for attr_name, attr_val in elem.attrib.items():
            if attr_val.startswith(("http://", "https://")):
                host = (urllib.parse.urlparse(attr_val).hostname or "").lower()
                if host in _XMP_BENIGN_SCHEMA_HOSTS:
                    continue
            local_attr = attr_name.split("}")[-1]
            if local_attr in {"about", "parseType", "lang", "xmptk"}:
                continue
            clean_attr = sanitize_metadata_text(attr_val)
            if clean_attr and len(clean_attr) >= 4:
                extracted.append(f"{local_attr}={clean_attr}")
    return extracted


def _extract_jpeg_xmp_packet(path: Path, max_file_bytes: int, max_chunk_bytes: int) -> str | None:
    """Scan a JPEG stream in 64 KiB chunks for a raw <x:xmpmeta>...</x:xmpmeta> packet."""
    start_tag = b"<x:xmpmeta"
    end_tag = b"</x:xmpmeta>"
    start_overlap = len(start_tag) - 1
    end_overlap = len(end_tag) - 1
    try:
        with path.open("rb") as fh:
            remaining = max_file_bytes
            carry = b""
            buf: bytearray | None = None
            while remaining > 0:
                chunk = fh.read(min(65536, remaining))
                if not chunk:
                    return None
                remaining -= len(chunk)
                window = carry + chunk
                idx = window.find(start_tag)
                if idx != -1:
                    buf = bytearray(window[idx : idx + max_chunk_bytes])
                    break
                carry = window[-start_overlap:] if len(window) >= start_overlap else window

            if buf is None:
                return None

            end_idx = buf.find(end_tag)
            while end_idx == -1 and len(buf) < max_chunk_bytes and remaining > 0:
                extra = fh.read(min(65536, max_chunk_bytes - len(buf), remaining))
                if not extra:
                    break
                remaining -= len(extra)
                search_from = max(0, len(buf) - end_overlap)
                buf.extend(extra)
                end_idx = buf.find(end_tag, search_from)

            cutoff = max_chunk_bytes if end_idx == -1 else min(end_idx + len(end_tag), max_chunk_bytes)
            return bytes(buf[:cutoff]).decode("utf-8", errors="ignore")
    except OSError:
        return None


class _MetadataCollector:
    """Deduplicating collector for harvested container metadata entries."""

    def __init__(self) -> None:
        self.entries: list[MetadataEntry] = []
        self._seen: set[tuple[str, str]] = set()
        self._seen_contents: set[str] = set()

    def add(self, source: str, content: str, *, skip_if_seen_content: bool = False) -> None:
        if not content or len(content) < 2:
            return
        if skip_if_seen_content and content in self._seen_contents:
            return
        dedup_key = (source, content)
        if dedup_key not in self._seen:
            self._seen.add(dedup_key)
            self._seen_contents.add(content)
            self.entries.append(MetadataEntry(source=source, content=content))


def _emit_xmp_packet(
    raw_xmp: str,
    max_chunk_bytes: int,
    collector: _MetadataCollector,
    *,
    fallback_text: str = "",
) -> None:
    """Extract and emit deduplicated XMP text entries with optional raw fallback."""
    xmp_pieces = _extract_safe_xmp_strings(raw_xmp, max_chars=max_chunk_bytes)
    if xmp_pieces:
        for piece in xmp_pieces:
            collector.add("XMP:Packet", piece, skip_if_seen_content=True)
    elif fallback_text:
        collector.add("XMP:Packet", fallback_text[:max_chunk_bytes], skip_if_seen_content=True)


def _bound_raw_metadata(raw_val: Any, max_chunk_bytes: int) -> Any:
    if isinstance(raw_val, (bytes, str, tuple, list)):
        return raw_val[:max_chunk_bytes]
    return raw_val


def _harvest_piexif(
    path: Path,
    collector: _MetadataCollector,
    max_chunk_bytes: int = DEFAULT_MAX_METADATA_CHUNK_BYTES,
) -> None:
    if piexif is None:
        return
    try:
        exif_dict = piexif.load(str(path))
    except Exception as exc:  # noqa: BLE001
        logger.debug("piexif extraction skipped on %s: %s", path.name, exc)
        return

    for ifd_name in ("0th", "Exif", "1st", "GPS", "Interop"):
        ifd_map = exif_dict.get(ifd_name) or {}
        tag_table = piexif.TAGS.get(ifd_name, {})
        for tag_id, raw_val in ifd_map.items():
            tag_name = tag_table.get(tag_id, {}).get("name", f"Tag_{tag_id}")
            if tag_name not in _TEXTUAL_EXIF_TAGS and not isinstance(raw_val, (bytes, str)):
                continue
            text_val = sanitize_metadata_text(_bound_raw_metadata(raw_val, max_chunk_bytes), tag_name=tag_name)
            if text_val and not text_val.isdigit():
                collector.add(f"EXIF:{tag_name}", text_val)


def _harvest_pillow_exif_ifd(
    ifd_map: Mapping[Any, Any],
    fallback_prefix: str,
    collector: _MetadataCollector,
    max_chunk_bytes: int = DEFAULT_MAX_METADATA_CHUNK_BYTES,
) -> None:
    for tag_id, raw_val in ifd_map.items():
        if not isinstance(raw_val, (bytes, str, tuple)):
            continue
        tag_name = ExifTags.TAGS.get(tag_id, f"{fallback_prefix}_{tag_id}")
        text_val = sanitize_metadata_text(_bound_raw_metadata(raw_val, max_chunk_bytes), tag_name=str(tag_name))
        if text_val and not text_val.isdigit():
            collector.add(f"EXIF:{tag_name}", text_val, skip_if_seen_content=True)


def _harvest_pillow_info(
    info_map: Mapping[str, Any],
    detected_format: str,
    max_chunk_bytes: int,
    collector: _MetadataCollector,
) -> None:
    for info_key, info_val in info_map.items():
        if info_key in _IGNORED_PIL_INFO_KEYS:
            continue
        if "xmp" in info_key.lower():
            raw_xmp = (
                info_val[:max_chunk_bytes].decode("utf-8", errors="ignore")
                if isinstance(info_val, bytes)
                else str(info_val)[:max_chunk_bytes]
            )
            fallback = sanitize_metadata_text(
                info_val[:max_chunk_bytes] if isinstance(info_val, (bytes, str)) else info_val
            )
            _emit_xmp_packet(raw_xmp, max_chunk_bytes, collector, fallback_text=fallback)
        elif isinstance(info_val, (str, bytes)):
            clean_info = sanitize_metadata_text(info_val[:max_chunk_bytes])
            if clean_info:
                collector.add(f"{detected_format}:{info_key}", clean_info)


def _harvest_pillow_metadata(
    path: Path,
    detected_format: str,
    max_chunk_bytes: int,
    max_image_pixels: int,
    collector: _MetadataCollector,
) -> None:
    try:
        with pil_image_limit(max_image_pixels), Image.open(path) as img:
            exif = img.getexif()
            if exif:
                _harvest_pillow_exif_ifd(exif, "Tag", collector, max_chunk_bytes=max_chunk_bytes)
                try:
                    _harvest_pillow_exif_ifd(
                        exif.get_ifd(0x8769),
                        "SubTag",
                        collector,
                        max_chunk_bytes=max_chunk_bytes,
                    )
                except Exception:  # noqa: BLE001
                    pass

            if img.info:
                _harvest_pillow_info(img.info, detected_format, max_chunk_bytes, collector)
    except Exception as exc:  # noqa: BLE001
        logger.debug("Pillow metadata inspection warning on %s: %s", path.name, exc)


def harvest_metadata(
    image_path: str | Path,
    detected_format: str,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_chunk_bytes: int = DEFAULT_MAX_METADATA_CHUNK_BYTES,
    max_image_pixels: int = DEFAULT_MAX_IMAGE_PIXELS,
) -> list[MetadataEntry]:
    """Harvest textual metadata across EXIF, PNG chunks, XMP, IPTC, and GIF comments."""
    path = Path(image_path)
    collector = _MetadataCollector()

    if detected_format in {"JPEG", "TIFF", "WEBP"}:
        _harvest_piexif(path, collector, max_chunk_bytes=max_chunk_bytes)

    _harvest_pillow_metadata(path, detected_format, max_chunk_bytes, max_image_pixels, collector)

    # Direct PNG chunk scan so multiple tEXt/zTXt/iTXt chunks with identical keys are preserved
    if detected_format == "PNG":
        for chunk_source, chunk_val in _parse_png_text_chunks(
            path,
            max_file_bytes=max_file_bytes,
            max_chunk_bytes=max_chunk_bytes,
        ):
            if "xmp" in chunk_source.lower():
                _emit_xmp_packet(chunk_val, max_chunk_bytes, collector, fallback_text=chunk_val)
            else:
                collector.add(chunk_source, chunk_val, skip_if_seen_content=True)

    # Scan raw JPEG APP1 XMP packet if present and missed by Pillow
    if detected_format == "JPEG":
        packet = _extract_jpeg_xmp_packet(path, max_file_bytes=max_file_bytes, max_chunk_bytes=max_chunk_bytes)
        if packet:
            _emit_xmp_packet(packet, max_chunk_bytes, collector)

    return collector.entries
