"""Non-pixel container metadata harvester (EXIF, PNG chunks, XMP, IPTC, GIF comments)."""

from __future__ import annotations

import logging
import os
import re
import struct
import xml.etree.ElementTree as ET
import zlib
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from PIL import ExifTags, Image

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


def sanitize_metadata_text(raw: Any, tag_name: str = "") -> str:
    """Convert raw metadata value (bytes, tuple, str) into clean printable text."""
    if raw is None:
        return ""

    if isinstance(raw, (tuple, list)):
        # EXIF XP* UTF-16LE tags are sometimes exposed as tuples of byte integers
        if all(isinstance(x, int) and 0 <= x <= 255 for x in raw):
            raw = bytes(raw)
        else:
            return ""

    if isinstance(raw, bytes):
        if not raw:
            return ""
        if tag_name in _XP_UTF16_TAGS:
            decoded = raw.decode("utf-16-le", errors="ignore")
        elif raw.startswith(b"ASCII\x00\x00\x00"):
            decoded = raw[8:].decode("utf-8", errors="replace")
        elif raw.startswith(b"UNICODE\x00"):
            payload = raw[8:]
            # Try UTF-16BE then UTF-16LE based on null-byte alignment
            if len(payload) >= 2 and payload[0] == 0 and payload[1] != 0:
                decoded = payload.decode("utf-16-be", errors="ignore")
            else:
                decoded = payload.decode("utf-16-le", errors="ignore")
        elif raw.startswith(b"JIS\x00\x00\x00\x00\x00"):
            decoded = raw[8:].decode("shift_jis", errors="ignore")
        else:
            try:
                decoded = raw.decode("utf-8")
            except UnicodeDecodeError:
                decoded = raw.decode("latin-1", errors="ignore")
    elif isinstance(raw, str):
        decoded = raw
    else:
        return ""

    cleaned = _PRINTABLE_CLEAN_RE.sub(" ", decoded).strip()
    return _WHITESPACE_COLLAPSE_RE.sub(" ", cleaned)


_DEFAULT_MAX_FILE_BYTES = 50 * 1024 * 1024
_DEFAULT_MAX_CHUNK_BYTES = 1 * 1024 * 1024
_PNG_TEXT_CHUNK_TYPES: frozenset[bytes] = frozenset({b"tEXt", b"zTXt", b"iTXt"})


def _safe_zlib_decompress(data: bytes, max_bytes: int = _DEFAULT_MAX_CHUNK_BYTES) -> bytes:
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
    if chunk_type == b"tEXt":
        key_bytes, val_bytes = chunk_data.split(b"\x00", 1)
        key = key_bytes.decode("latin-1", errors="replace").strip()
        val = sanitize_metadata_text(val_bytes[:max_chunk_bytes])
        return (f"PNG:tEXt:{key}", val) if val else None

    if chunk_type == b"zTXt":
        key_bytes, rest = chunk_data.split(b"\x00", 1)
        if len(rest) < 2 or rest[0] != 0:
            return None
        key = key_bytes.decode("latin-1", errors="replace").strip()
        try:
            decompressed = _safe_zlib_decompress(rest[1:], max_bytes=max_chunk_bytes)
        except zlib.error:
            return None
        val = sanitize_metadata_text(decompressed)
        return (f"PNG:zTXt:{key}", val) if val else None

    # iTXt: keyword \0 comp_flag(1B) comp_method(1B) lang \0 translated_key \0 text
    try:
        key_bytes, rest = chunk_data.split(b"\x00", 1)
        if len(rest) < 2:
            return None
        parts = rest[2:].split(b"\x00", 2)
        if len(parts) != 3:
            return None
        key = key_bytes.decode("utf-8", errors="replace").strip()
        text_bytes = (
            _safe_zlib_decompress(parts[2], max_bytes=max_chunk_bytes)
            if rest[0] == 1
            else parts[2][:max_chunk_bytes]
        )
        val = sanitize_metadata_text(text_bytes)
        return (f"PNG:iTXt:{key}", val) if val else None
    except (zlib.error, ValueError):
        return None


def _parse_png_text_chunks(
    path: Path,
    max_file_bytes: int = _DEFAULT_MAX_FILE_BYTES,
    max_chunk_bytes: int = _DEFAULT_MAX_CHUNK_BYTES,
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
                if chunk_end + 4 > limit:
                    break
                if chunk_type == b"IEND":
                    break

                if chunk_type in _PNG_TEXT_CHUNK_TYPES:
                    chunk_data = fh.read(length)
                    if len(chunk_data) < length:
                        break
                    fh.seek(4, os.SEEK_CUR)  # Skip 4-byte CRC
                    decoded = _decode_png_text_chunk(chunk_type, chunk_data, max_chunk_bytes)
                    if decoded is not None:
                        results.append(decoded)
                else:
                    fh.seek(length + 4, os.SEEK_CUR)
                offset = chunk_end + 4
    except OSError:
        return results
    return results


def _strip_xml_tags(raw_xml: str) -> str:
    return sanitize_metadata_text(_XML_TAG_STRIP_RE.sub(" ", raw_xml))


def _extract_safe_xmp_strings(xmp_xml: str, max_chars: int = _DEFAULT_MAX_CHUNK_BYTES) -> list[str]:
    """Safely extract text values from XMP XML while blocking entity expansion and oversized packets."""
    bounded_xml = xmp_xml[:max_chars]
    lowered = bounded_xml.lower()
    if "<!entity" in lowered or "<!doctype" in lowered:
        # Strip DOCTYPE headers rather than expanding entities; return stripped text fallback
        clean = _strip_xml_tags(bounded_xml)
        return [clean] if clean else []

    extracted: list[str] = []
    try:
        root = ET.fromstring(bounded_xml)
        for elem in root.iter():
            if elem.text and elem.text.strip():
                clean = sanitize_metadata_text(elem.text)
                if clean and len(clean) >= 3:
                    extracted.append(clean)
            for attr_name, attr_val in elem.attrib.items():
                if attr_val.startswith(("http://", "https://")) and ("w3.org" in attr_val or "purl.org" in attr_val):
                    continue
                local_attr = attr_name.split("}")[-1]
                if local_attr in {"about", "parseType", "lang", "xmptk"}:
                    continue
                clean_attr = sanitize_metadata_text(attr_val)
                if clean_attr and len(clean_attr) >= 4:
                    extracted.append(f"{local_attr}={clean_attr}")
    except ET.ParseError:
        clean = _strip_xml_tags(bounded_xml)
        if clean:
            extracted.append(clean)
    return extracted


def _extract_jpeg_xmp_packet(path: Path, max_file_bytes: int, max_chunk_bytes: int) -> str | None:
    """Scan a JPEG stream in 64 KiB chunks for a raw <x:xmpmeta>...</x:xmpmeta> packet."""
    start_tag = b"<x:xmpmeta"
    end_tag = b"</x:xmpmeta>"
    overlap = len(start_tag) - 1
    try:
        with path.open("rb") as fh:
            scanned = 0
            carry = b""
            while scanned < max_file_bytes:
                chunk = fh.read(min(65536, max_file_bytes - scanned))
                if not chunk:
                    break
                scanned += len(chunk)
                window = carry + chunk
                idx = window.find(start_tag)
                if idx != -1:
                    buf = window[idx : idx + max_chunk_bytes]
                    while end_tag not in buf and len(buf) < max_chunk_bytes and scanned < max_file_bytes:
                        extra = fh.read(min(65536, max_chunk_bytes - len(buf), max_file_bytes - scanned))
                        if not extra:
                            break
                        scanned += len(extra)
                        buf += extra
                    end_idx = buf.find(end_tag)
                    if end_idx == -1:
                        return None
                    return buf[: min(end_idx + len(end_tag), max_chunk_bytes)].decode("utf-8", errors="ignore")
                carry = window[-overlap:] if len(window) >= overlap else window
    except OSError:
        return None
    return None


def _harvest_piexif(path: Path, add_entry: Callable[[str, str], None]) -> None:
    if piexif is None:
        return
    try:
        exif_dict = piexif.load(str(path))
        for ifd_name in ("0th", "Exif", "1st", "GPS", "Interop"):
            ifd_map = exif_dict.get(ifd_name) or {}
            tag_table = piexif.TAGS.get(ifd_name, {})
            for tag_id, raw_val in ifd_map.items():
                tag_name = tag_table.get(tag_id, {}).get("name", f"Tag_{tag_id}")
                if tag_name in _TEXTUAL_EXIF_TAGS or isinstance(raw_val, (bytes, str)):
                    text_val = sanitize_metadata_text(raw_val, tag_name=tag_name)
                    if text_val and not text_val.isdigit():
                        add_entry(f"EXIF:{tag_name}", text_val)
    except Exception as exc:  # noqa: BLE001
        logger.debug("piexif extraction skipped on %s: %s", path.name, exc)


def _harvest_pillow_exif_ifd(
    ifd_map: Mapping[Any, Any],
    fallback_prefix: str,
    seen_contents: set[str],
    add_entry: Callable[[str, str], None],
) -> None:
    for tag_id, raw_val in ifd_map.items():
        if not isinstance(raw_val, (bytes, str, tuple)):
            continue
        tag_name = ExifTags.TAGS.get(tag_id, f"{fallback_prefix}_{tag_id}")
        text_val = sanitize_metadata_text(raw_val, tag_name=str(tag_name))
        if text_val and not text_val.isdigit() and text_val not in seen_contents:
            add_entry(f"EXIF:{tag_name}", text_val)


def _harvest_pillow_metadata(
    path: Path,
    detected_format: str,
    max_chunk_bytes: int,
    max_image_pixels: int,
    seen_contents: set[str],
    add_entry: Callable[[str, str], None],
) -> None:
    try:
        with pil_image_limit(max_image_pixels):
            with Image.open(path) as img:
                exif = img.getexif()
                if exif:
                    _harvest_pillow_exif_ifd(exif, "Tag", seen_contents, add_entry)
                    try:
                        _harvest_pillow_exif_ifd(exif.get_ifd(0x8769), "SubTag", seen_contents, add_entry)
                    except Exception:  # noqa: BLE001
                        pass

                for info_key, info_val in (img.info or {}).items():
                    if info_key in _IGNORED_PIL_INFO_KEYS:
                        continue
                    if "xmp" in info_key.lower():
                        raw_xmp = (
                            info_val[:max_chunk_bytes].decode("utf-8", errors="ignore")
                            if isinstance(info_val, bytes)
                            else str(info_val)[:max_chunk_bytes]
                        )
                        xmp_pieces = _extract_safe_xmp_strings(raw_xmp, max_chars=max_chunk_bytes)
                        for xmp_piece in xmp_pieces:
                            add_entry("XMP:Packet", xmp_piece)
                        if not xmp_pieces:
                            xmp_str = sanitize_metadata_text(
                                info_val[:max_chunk_bytes] if isinstance(info_val, (bytes, str)) else info_val
                            )
                            if xmp_str:
                                add_entry("XMP:Packet", xmp_str[:max_chunk_bytes])
                    elif isinstance(info_val, (str, bytes)):
                        clean_info = sanitize_metadata_text(info_val[:max_chunk_bytes])
                        if clean_info:
                            add_entry(f"{detected_format}:{info_key}", clean_info)
    except Exception as exc:  # noqa: BLE001
        logger.debug("Pillow metadata inspection warning on %s: %s", path.name, exc)


def harvest_metadata(
    image_path: str | Path,
    detected_format: str,
    max_file_bytes: int = _DEFAULT_MAX_FILE_BYTES,
    max_chunk_bytes: int = _DEFAULT_MAX_CHUNK_BYTES,
    max_image_pixels: int = 36_000_000,
) -> list[MetadataEntry]:
    """Harvest textual metadata across EXIF, PNG chunks, XMP, IPTC, and GIF comments."""
    path = Path(image_path)
    seen: set[tuple[str, str]] = set()
    seen_contents: set[str] = set()
    entries: list[MetadataEntry] = []

    def _add(source: str, content: str) -> None:
        if not content or len(content) < 2:
            return
        dedup_key = (source, content)
        if dedup_key not in seen:
            seen.add(dedup_key)
            seen_contents.add(content)
            entries.append(MetadataEntry(source=source, content=content))

    if detected_format in {"JPEG", "TIFF", "WEBP"}:
        _harvest_piexif(path, _add)

    _harvest_pillow_metadata(path, detected_format, max_chunk_bytes, max_image_pixels, seen_contents, _add)

    # Direct PNG chunk scan so multiple tEXt/zTXt/iTXt chunks with identical keys are preserved
    if detected_format == "PNG":
        for chunk_source, chunk_val in _parse_png_text_chunks(
            path,
            max_file_bytes=max_file_bytes,
            max_chunk_bytes=max_chunk_bytes,
        ):
            if "xmp" in chunk_source.lower():
                xmp_pieces = _extract_safe_xmp_strings(chunk_val, max_chars=max_chunk_bytes)
                if xmp_pieces:
                    for xmp_piece in xmp_pieces:
                        if xmp_piece not in seen_contents:
                            _add("XMP:Packet", xmp_piece)
                elif chunk_val not in seen_contents:
                    _add("XMP:Packet", chunk_val)
            elif chunk_val not in seen_contents:
                _add(chunk_source, chunk_val)

    # Scan raw JPEG APP1 XMP packet if present and missed by Pillow
    if detected_format == "JPEG":
        packet = _extract_jpeg_xmp_packet(path, max_file_bytes=max_file_bytes, max_chunk_bytes=max_chunk_bytes)
        if packet:
            for xmp_piece in _extract_safe_xmp_strings(packet, max_chars=max_chunk_bytes):
                if xmp_piece not in seen_contents:
                    _add("XMP:Packet", xmp_piece)

    return entries
