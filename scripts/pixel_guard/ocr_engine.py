"""Air-gapped local OCR execution, line phrase grouping, and spatial IoU deduplication."""

from __future__ import annotations

import concurrent.futures
import difflib
import functools
import logging
import os
import re
import shutil
import subprocess
import tempfile
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import cv2
import numpy as np

from .config import OCREngineUnavailableError, PixelGuardError, ScanConfig
from .models import DetectedRegion, PassId, PassImage

logger = logging.getLogger("pixel_guard.ocr_engine")

_ALNUM_RE = re.compile(r"[A-Za-z0-9]")
_ENCODED_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/=%_-]+")
_PASS_PRIORITY: dict[str, int] = {
    PassId.BASELINE: 0,
    PassId.CLAHE_CONTRAST: 1,
    PassId.ALPHA_PARTIAL: 2,
    PassId.ALPHA_ZERO_RGB: 3,
    PassId.MICRO_UPSCALE: 4,
    PassId.PERCEPTUAL_CHROMA: 5,
    PassId.EDGE_FREQUENCY: 6,
}
_EASYOCR_READER_LOCK = threading.Lock()
_EASYOCR_READER_CACHE: Any | None = None


@dataclass(frozen=True)
class _WordToken:
    text: str
    x: int
    y: int
    w: int
    h: int
    conf: float
    block_num: int
    par_num: int
    line_num: int


def _is_windows() -> bool:
    return os.name == "nt"


def _is_executable_file(candidate: Path) -> bool:
    """Return True if candidate is an executable binary on the current OS."""
    if _is_windows():
        pathext = {
            ext.strip().lower()
            for ext in os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD").split(";")
            if ext.strip()
        }
        return candidate.suffix.lower() in pathext and os.access(candidate, os.R_OK)
    return os.access(candidate, os.X_OK)


def _resolve_explicit_path_binary(raw_cmd: str) -> str | None:
    """Validate an explicit filesystem path to tesseract, failing closed if inaccessible or non-executable."""
    candidate = Path(raw_cmd)
    try:
        if not candidate.is_file():
            return None
    except OSError as exc:
        raise OCREngineUnavailableError(
            f"Configured PIXEL_GUARD_TESSERACT_CMD={raw_cmd!r} is not accessible: {exc}"
        ) from exc
    if _is_executable_file(candidate):
        return str(candidate)
    raise OCREngineUnavailableError(
        f"Configured PIXEL_GUARD_TESSERACT_CMD={raw_cmd!r} is not executable."
    )


def resolve_tesseract_binary(config: ScanConfig) -> str | None:
    """Locate the local tesseract executable via explicit config (fail-closed) or system PATH."""
    if not config.tesseract_cmd:
        return shutil.which("tesseract")

    raw_cmd = config.tesseract_cmd
    has_path_sep = (os.sep in raw_cmd) or bool(os.altsep and os.altsep in raw_cmd)
    if has_path_sep or Path(raw_cmd).is_absolute():
        resolved = _resolve_explicit_path_binary(raw_cmd)
        if resolved is not None:
            return resolved

    found = shutil.which(raw_cmd)
    if found:
        return found
    raise OCREngineUnavailableError(
        f"Configured PIXEL_GUARD_TESSERACT_CMD={raw_cmd!r} was not found or is not executable."
    )


def _parse_tsv_row(cols: list[str], min_conf: float) -> _WordToken | None:
    if len(cols) < 12:
        return None
    try:
        if int(cols[0]) != 5:
            return None
        conf_raw = float(cols[10])
        if conf_raw < 0:
            return None
        word = cols[11].strip()
        if not word:
            return None
        conf = min(1.0, max(0.0, conf_raw / 100.0))
        if conf < min_conf:
            # Non-dictionary encoded tokens (Base64/Hex/URL) receive low LSTM
            # language-model confidence in Tesseract 5.x even when characters are exact.
            if not (conf >= 0.10 and len(word) >= 16 and _ENCODED_CANDIDATE_RE.fullmatch(word)):
                return None
        if not _ALNUM_RE.search(word):
            return None
        w, h = int(cols[8]), int(cols[9])
        if w <= 0 or h <= 0:
            return None
        return _WordToken(
            text=word,
            x=int(cols[6]),
            y=int(cols[7]),
            w=w,
            h=h,
            conf=conf,
            block_num=int(cols[2]),
            par_num=int(cols[3]),
            line_num=int(cols[4]),
        )
    except ValueError:
        return None


def _parse_tesseract_tsv(tsv_text: str, min_conf: float) -> list[_WordToken]:
    """Parse standard Tesseract TSV output into filtered word tokens."""
    lines = tsv_text.splitlines()
    if len(lines) <= 1:
        return []
    tokens: list[_WordToken] = []
    for row in lines[1:]:
        token = _parse_tsv_row(row.split("\t"), min_conf)
        if token is not None:
            tokens.append(token)
    return tokens


def _exec_tesseract_file(
    tmp_pgm: Path,
    image_shape: tuple[int, ...],
    psm: int,
    tesseract_bin: str,
    min_conf: float,
    timeout_s: float,
    tess_env: dict[str, str],
) -> list[_WordToken]:
    """Run local Tesseract TSV extraction on an already-encoded PGM file."""
    try:
        proc = subprocess.run(
            [tesseract_bin, str(tmp_pgm), "stdout", "--oem", "3", "--psm", str(psm), "tsv"],
            env=tess_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=timeout_s,
        )
    except subprocess.TimeoutExpired as exc:
        logger.warning("Tesseract OCR timed out after %.1fs on psm=%d (%s)", timeout_s, psm, image_shape)
        raise PixelGuardError(
            f"Tesseract OCR timed out after {timeout_s:.1f}s on psm={psm}"
        ) from exc
    except OSError as exc:
        raise OCREngineUnavailableError(
            f"Failed to execute Tesseract binary {tesseract_bin!r}: {exc}"
        ) from exc
    if proc.returncode != 0:
        stderr_lines = [ln.strip() for ln in (proc.stderr or "").splitlines() if ln.strip()]
        detail = stderr_lines[-1] if stderr_lines else f"exit code {proc.returncode}"
        raise PixelGuardError(f"Tesseract OCR failed on psm={psm} (rc={proc.returncode}): {detail}")
    return _parse_tesseract_tsv(proc.stdout, min_conf=min_conf)


def _write_temp_pgm(image: np.ndarray, tmp_dir: str, label: str) -> Path:
    tmp_pgm = Path(tmp_dir) / "frame.pgm"
    ok, encoded = cv2.imencode(".pgm", image)
    if not ok:
        raise PixelGuardError(f"Failed to encode temporary OCR input image for {label}")
    try:
        tmp_pgm.write_bytes(memoryview(encoded))
    except OSError as exc:
        raise PixelGuardError(f"Failed to write temporary OCR input image: {exc}") from exc
    return tmp_pgm


def _tesseract_env_for_image(image: np.ndarray) -> dict[str, str]:
    tess_env = os.environ.copy()
    tess_env["OMP_THREAD_LIMIT"] = "2" if (image.shape[0] * image.shape[1]) >= 600_000 else "1"
    return tess_env


def _group_tokens_into_lines(tokens: list[_WordToken]) -> list[tuple[str, tuple[int, int, int, int], float]]:
    """Merge horizontally adjacent words on the same Tesseract line into phrase boxes."""
    if not tokens:
        return []

    buckets: dict[tuple[int, int, int], list[_WordToken]] = {}
    for tok in tokens:
        key = (tok.block_num, tok.par_num, tok.line_num)
        buckets.setdefault(key, []).append(tok)

    merged_lines: list[tuple[str, tuple[int, int, int, int], float]] = []
    for line_tokens in buckets.values():
        ordered = sorted(line_tokens, key=lambda t: t.x)
        # Split into separate segments if a huge horizontal gap (> 4x line height) separates columns
        segments: list[list[_WordToken]] = [[ordered[0]]]
        for tok in ordered[1:]:
            prev = segments[-1][-1]
            prev_right = prev.x + prev.w
            max_gap = max(60, int(max(prev.h, tok.h) * 4.0))
            if tok.x - prev_right > max_gap:
                segments.append([tok])
            else:
                segments[-1].append(tok)

        for seg in segments:
            phrase = " ".join(t.text for t in seg).strip()
            if len(phrase) < 2:
                continue
            x0 = min(t.x for t in seg)
            y0 = min(t.y for t in seg)
            x1 = max(t.x + t.w for t in seg)
            y1 = max(t.y + t.h for t in seg)
            mean_conf = float(sum(t.conf for t in seg) / len(seg))
            merged_lines.append((phrase, (x0, y0, x1 - x0, y1 - y0), mean_conf))

    return merged_lines


def _bbox_intersection_area(a: tuple[int, int, int, int], b: tuple[int, int, int, int]) -> float:
    ax1, ay1, aw, ah = a
    bx1, by1, bw, bh = b
    ix1, iy1 = max(ax1, bx1), max(ay1, by1)
    ix2, iy2 = min(ax1 + aw, bx1 + bw), min(ay1 + ah, by1 + bh)
    if ix2 <= ix1 or iy2 <= iy1:
        return 0.0
    return float((ix2 - ix1) * (iy2 - iy1))


def _bbox_iou(a: tuple[int, int, int, int], b: tuple[int, int, int, int]) -> float:
    """Compute spatial Intersection-over-Union (IoU) between two (x, y, w, h) boxes."""
    inter = _bbox_intersection_area(a, b)
    if inter <= 0.0:
        return 0.0
    union = float(a[2] * a[3] + b[2] * b[3]) - inter
    return inter / union if union > 0 else 0.0


def _interval_overlap_ratio(start_a: int, len_a: int, start_b: int, len_b: int) -> float:
    """Fraction of the shorter 1D interval overlapped by the other interval."""
    inter_start = max(start_a, start_b)
    inter_end = min(start_a + len_a, start_b + len_b)
    if inter_end <= inter_start:
        return 0.0
    return float(inter_end - inter_start) / float(max(1, min(len_a, len_b)))


def _map_bbox_to_native(
    px: int,
    py: int,
    pw: int,
    ph: int,
    pass_item: PassImage,
    native_dims: tuple[int, int],
) -> tuple[int, int, int, int]:
    """Map pass-space bounding box back to clamped 1x native image coordinates."""
    img_w, img_h = native_dims
    scale = pass_item.scale_factor
    nx = max(0, min(img_w - 1, int(round(px / scale)) + pass_item.offset_x))
    ny = max(0, min(img_h - 1, int(round(py / scale)) + pass_item.offset_y))
    nw = max(1, min(img_w - nx, int(round(pw / scale))))
    nh = max(1, min(img_h - ny, int(round(ph / scale))))
    return (nx, ny, nw, nh)


@functools.lru_cache(maxsize=4096)
def _normalize_text(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", text.lower())


def _candidate_containment_ratio(container: tuple[int, int, int, int], inner: tuple[int, int, int, int]) -> float:
    """Fraction of 'inner' bounding box area covered by 'container'."""
    inter = _bbox_intersection_area(container, inner)
    return inter / float(max(1, inner[2] * inner[3])) if inter > 0.0 else 0.0


def _is_duplicate_region(existing: DetectedRegion, candidate: DetectedRegion) -> bool:
    """Determine if two regions represent the same underlying visual text line."""
    if existing.frame_index != candidate.frame_index:
        return False

    ay1, ah = existing.bbox[1], existing.bbox[3]
    by1, bh = candidate.bbox[1], candidate.bbox[3]
    if ay1 > by1 + bh + 6 or by1 > ay1 + ah + 6:
        return False

    iou = _bbox_iou(existing.bbox, candidate.bbox)
    if iou >= 0.55:
        return True

    # If existing was cleanly read in Pass A ('baseline') and covers >=65% of an enhanced-pass fragment
    if (
        existing.origin_pass == PassId.BASELINE
        and candidate.origin_pass not in {PassId.BASELINE, PassId.ALPHA_ZERO_RGB, PassId.MICRO_UPSCALE}
        and _candidate_containment_ratio(existing.bbox, candidate.bbox) >= 0.65
    ):
        return True

    v_ov = _interval_overlap_ratio(existing.bbox[1], existing.bbox[3], candidate.bbox[1], candidate.bbox[3])
    h_ov = _interval_overlap_ratio(existing.bbox[0], existing.bbox[2], candidate.bbox[0], candidate.bbox[2])
    if v_ov >= 0.55 and h_ov >= 0.50:
        norm_a = _normalize_text(existing.text)
        norm_b = _normalize_text(candidate.text)
        if not norm_a or not norm_b:
            return False
        if norm_a in norm_b or norm_b in norm_a:
            return True
        ratio = difflib.SequenceMatcher(None, norm_a, norm_b).ratio()
        if ratio >= 0.72:
            return True
    return False


def _append_unique_pass_regions(
    pass_regions: list[DetectedRegion],
    tokens: list[_WordToken],
    pass_item: PassImage,
    native_dims: tuple[int, int],
) -> None:
    """Group OCR tokens into line phrases, map to native coordinates, and append non-duplicate regions."""
    ph_img, pw_img = pass_item.image.shape[:2]
    for phrase, (px, py, pw, ph), conf in _group_tokens_into_lines(tokens):
        bbox = _map_bbox_to_native(px, py, pw, ph, pass_item, native_dims)
        candidate = DetectedRegion(
            text=phrase,
            bbox=bbox,
            confidence=conf,
            origin_pass=pass_item.pass_id,
            display_method=pass_item.display_label,
            frame_index=pass_item.frame_index,
        )
        if any(_is_duplicate_region(r, candidate) for r in pass_regions):
            continue

        # Store cropped pass image for polarity-guided stroke mask segmentation
        cx0, cy0 = max(0, px - 4), max(0, py - 4)
        cx1, cy1 = min(pw_img, px + pw + 4), min(ph_img, py + ph + 4)
        candidate.pass_crop_gray = pass_item.image[cy0:cy1, cx0:cx1].copy()
        pass_regions.append(candidate)


def _ocr_single_pass(
    pass_item: PassImage,
    tesseract_bin: str,
    min_conf: float,
    native_dims: tuple[int, int],
    timeout_s: float = 10.0,
) -> list[DetectedRegion]:
    """Worker routine running configured PSM modes on one PassImage and mapping coords to 1x."""
    pass_regions: list[DetectedRegion] = []
    tess_env = _tesseract_env_for_image(pass_item.image)

    with tempfile.TemporaryDirectory(prefix="pixel_guard_ocr_") as tmp_dir:
        tmp_pgm = _write_temp_pgm(pass_item.image, tmp_dir, pass_item.pass_id)
        for psm in pass_item.psm_modes:
            tokens = _exec_tesseract_file(
                tmp_pgm,
                pass_item.image.shape,
                psm=psm,
                tesseract_bin=tesseract_bin,
                min_conf=min_conf,
                timeout_s=timeout_s,
                tess_env=tess_env,
            )
            _append_unique_pass_regions(pass_regions, tokens, pass_item, native_dims)

            # Skip redundant sparse PSM 11 when primary PSM 6 already recovered structured lines
            if psm == 6 and (
                len(pass_regions) >= 2
                or (len(pass_regions) == 1 and pass_regions[0].confidence >= 0.55)
            ):
                break

    return pass_regions


def _get_easyocr_reader(*, explicit: bool = False) -> Any:
    """Return a cached offline EasyOCR reader instance protected by a lock."""
    global _EASYOCR_READER_CACHE
    with _EASYOCR_READER_LOCK:
        if _EASYOCR_READER_CACHE is not None:
            return _EASYOCR_READER_CACHE
        try:
            import easyocr  # type: ignore[import-not-found]
        except ImportError as exc:
            if explicit:
                raise OCREngineUnavailableError(
                    "Local OCR backend 'easyocr' was explicitly requested, but 'easyocr' is not installed."
                ) from exc
            raise OCREngineUnavailableError(
                "Local OCR engine unavailable: 'tesseract' binary was not found on PATH "
                "(and PIXEL_GUARD_TESSERACT_CMD is unset), and optional fallback 'easyocr' is not installed."
            ) from exc
        try:
            _EASYOCR_READER_CACHE = easyocr.Reader(["en"], gpu=False, download_enabled=False, verbose=False)
        except Exception as exc:  # noqa: BLE001
            raise OCREngineUnavailableError(
                f"Failed to initialize offline EasyOCR reader: {exc}"
            ) from exc
        return _EASYOCR_READER_CACHE


def _run_easyocr_fallback(
    passes: list[PassImage],
    native_dims: tuple[int, int],
    min_conf: float,
    dims_map: dict[int, tuple[int, int]],
    *,
    explicit: bool = False,
) -> list[list[DetectedRegion]]:
    """Optional offline EasyOCR fallback when Tesseract binary is unavailable."""
    reader = _get_easyocr_reader(explicit=explicit)
    all_results: list[list[DetectedRegion]] = []

    for pass_item in passes:
        target_dims = dims_map.get(pass_item.frame_index, native_dims)
        raw_hits = reader.readtext(pass_item.image, detail=1)
        regions: list[DetectedRegion] = []
        for pts, text, conf in raw_hits:
            clamped_conf = min(1.0, max(0.0, float(conf)))
            if clamped_conf < min_conf or not _ALNUM_RE.search(str(text)):
                continue
            xs = [int(p[0]) for p in pts]
            ys = [int(p[1]) for p in pts]
            px, py = min(xs), min(ys)
            pw, ph = max(1, max(xs) - px), max(1, max(ys) - py)
            regions.append(
                DetectedRegion(
                    text=str(text).strip(),
                    bbox=_map_bbox_to_native(px, py, pw, ph, pass_item, target_dims),
                    confidence=clamped_conf,
                    origin_pass=pass_item.pass_id,
                    display_method=pass_item.display_label,
                    frame_index=pass_item.frame_index,
                )
            )
        all_results.append(regions)
    return all_results


def _execute_ocr_passes(
    passes: list[PassImage],
    native_dims: tuple[int, int],
    dims_map: dict[int, tuple[int, int]],
    config: ScanConfig,
) -> list[list[DetectedRegion]]:
    """Dispatch pass OCR execution to configured local backend with fail-closed resolution."""
    if config.ocr_backend == "easyocr":
        return _run_easyocr_fallback(passes, native_dims, config.ocr_min_confidence, dims_map, explicit=True)

    tesseract_bin = resolve_tesseract_binary(config)
    if tesseract_bin is None:
        if config.ocr_backend == "tesseract":
            raise OCREngineUnavailableError(
                "Local OCR backend 'tesseract' was explicitly requested, "
                "but 'tesseract' binary was not found on PATH."
            )
        return _run_easyocr_fallback(passes, native_dims, config.ocr_min_confidence, dims_map)

    def _run_pass(p: PassImage) -> list[DetectedRegion]:
        return _ocr_single_pass(
            p,
            tesseract_bin,
            config.ocr_min_confidence,
            dims_map.get(p.frame_index, native_dims),
            config.ocr_pass_timeout_s,
        )

    max_workers = min(config.ocr_workers, len(passes))
    if max_workers <= 1:
        return [_run_pass(p) for p in passes]

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        return list(pool.map(_run_pass, passes))


def _deduplicate_regions(
    passes: list[PassImage],
    per_pass_lists: list[list[DetectedRegion]],
) -> list[DetectedRegion]:
    """Deduplicate detected regions per frame in pass-priority order, keeping baseline ownership."""
    ordered_pairs = sorted(
        zip(passes, per_pass_lists),
        key=lambda pair: (pair[0].frame_index, _PASS_PRIORITY.get(pair[0].pass_id, 99)),
    )

    per_frame: dict[int, list[DetectedRegion]] = {}
    for pass_item, region_list in ordered_pairs:
        frame_regions = per_frame.setdefault(pass_item.frame_index, [])
        for candidate in region_list:
            matched_idx = next(
                (idx for idx, existing in enumerate(frame_regions) if _is_duplicate_region(existing, candidate)),
                None,
            )
            if matched_idx is None:
                frame_regions.append(candidate)
                continue

            existing = frame_regions[matched_idx]
            # Keep baseline origin; if both non-baseline and candidate recovered a much fuller phrase, upgrade text
            if (
                existing.origin_pass != PassId.BASELINE
                and len(candidate.text) > len(existing.text) + 6
                and candidate.confidence >= existing.confidence
            ):
                frame_regions[matched_idx] = candidate

    deduplicated = [region for frame_regions in per_frame.values() for region in frame_regions]
    # Sort top-to-bottom, left-to-right per frame for natural reading order
    deduplicated.sort(key=lambda r: (r.frame_index, r.bbox[1] // 10, r.bbox[0]))
    return deduplicated


def run_multipass_ocr(
    passes: list[PassImage],
    native_dims: tuple[int, int],
    config: ScanConfig,
    frame_dims: dict[int, tuple[int, int]] | None = None,
) -> list[DetectedRegion]:
    """Execute air-gapped OCR concurrently across passes and deduplicate spatially per page/frame."""
    if not passes:
        return []
    per_pass_lists = _execute_ocr_passes(passes, native_dims, frame_dims or {}, config)
    return _deduplicate_regions(passes, per_pass_lists)
