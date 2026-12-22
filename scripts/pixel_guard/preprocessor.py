"""Deterministic multi-pass computer vision preprocessing and multi-frame extraction."""

from __future__ import annotations

import logging
import math
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import cv2
import numpy as np
from PIL import Image, ImageSequence, UnidentifiedImageError

from .config import ScanConfig, ValidationError
from .models import PassId, PassImage
from .validator import pil_image_limit

logger = logging.getLogger("pixel_guard.preprocessor")

_KERNEL_3X3 = cv2.getStructuringElement(cv2.MORPH_RECT, (3, 3))
_KERNEL_13X13 = cv2.getStructuringElement(cv2.MORPH_RECT, (13, 13))
_KERNEL_25X25 = cv2.getStructuringElement(cv2.MORPH_RECT, (25, 25))
_KERNEL_16X3 = cv2.getStructuringElement(cv2.MORPH_RECT, (16, 3))
_KERNEL_28X7 = cv2.getStructuringElement(cv2.MORPH_RECT, (28, 7))


@dataclass(frozen=True)
class _PassSpec:
    pass_id: str
    display_label: str
    psm_modes: tuple[int, ...]


_PASS_CONTRAST = _PassSpec(PassId.CLAHE_CONTRAST, "Pass B (Local Median & Micro-Contrast Enhancement)", (6, 11))
_PASS_CHROMA = _PassSpec(PassId.PERCEPTUAL_CHROMA, "Pass C (CIE LAB Chrominance & HSV Saturation Isolation)", (6,))
_PASS_ALPHA_PARTIAL = _PassSpec(PassId.ALPHA_PARTIAL, "Pass D (Alpha Channel Opacity Isolation)", (6, 11))
_PASS_ALPHA_ZERO = _PassSpec(PassId.ALPHA_ZERO_RGB, "Pass D (Zero/Low-Alpha Raw RGB Extraction)", (6, 11))
_PASS_EDGE = _PassSpec(PassId.EDGE_FREQUENCY, "Pass E (High-Pass Sobel/Laplacian Frequency Residual)", (6,))


@dataclass(frozen=True)
class ExtractedFrame:
    """Native RGBA (when alpha is present) and white-composited RGB arrays for a container page or frame."""

    frame_index: int
    raw_rgba: np.ndarray | None  # uint8 (H, W, 4) when has_alpha_channel; None for opaque frames
    composited_rgb: np.ndarray   # uint8 (H, W, 3), alpha-composited onto opaque white (#FFFFFF)
    has_alpha_channel: bool
    is_document_page: bool = False


def pil_frame_has_alpha(frame: Image.Image) -> bool:
    """Return True if a PIL frame carries an explicit alpha or palette transparency channel."""
    mode = frame.mode
    return mode in {"RGBA", "LA", "PA"} or (mode == "P" and "transparency" in frame.info)


def pil_frame_to_raw_rgba(frame: Image.Image) -> tuple[np.ndarray, bool]:
    """Extract raw RGBA uint8 array without destroying RGB values beneath alpha=0 pixels."""
    has_alpha = pil_frame_has_alpha(frame)
    converted = frame if frame.mode == "RGBA" else frame.convert("RGBA")
    return np.array(converted, dtype=np.uint8), has_alpha


def composite_rgba_on_white(rgba: np.ndarray) -> np.ndarray:
    """Alpha-composite an RGBA uint8 image onto an opaque #FFFFFF background."""
    if int(rgba[:, :, 3].min()) == 255:
        return rgba[:, :, :3].copy()
    h, w = rgba.shape[:2]
    white_bg = Image.new("RGBA", (w, h), (255, 255, 255, 255))
    return np.array(
        Image.alpha_composite(white_bg, Image.fromarray(rgba, mode="RGBA")).convert("RGB"),
        dtype=np.uint8,
    )


def _is_static_hold_frame(prev_gray: np.ndarray | None, gray: np.ndarray, threshold: float) -> bool:
    if prev_gray is None or prev_gray.shape != gray.shape:
        return False
    diff_arr = cv2.absdiff(prev_gray, gray)
    return float(np.mean(diff_arr)) < threshold and int(diff_arr.max()) < 3


def _decode_pil_frame(
    raw_frame: Image.Image,
    idx: int,
    image_name: str,
    max_image_pixels: int,
) -> tuple[np.ndarray | None, np.ndarray, bool]:
    """Validate frame dimensions and decode raw RGBA (when alpha is present) plus white-composited RGB."""
    fw, fh = raw_frame.size
    if fw <= 0 or fh <= 0:
        raise ValidationError(
            f"Invalid frame {idx} dimensions ({fw}x{fh}) in {image_name}.",
            error_code="CORRUPTED_IMAGE_STREAM",
        )
    if fw * fh > max_image_pixels:
        raise ValidationError(
            f"Frame {idx} pixel count ({fw * fh}) exceeds configured safety limit ({max_image_pixels}).",
            error_code="IMAGE_DIMENSIONS_EXCEEDED",
        )

    if pil_frame_has_alpha(raw_frame):
        rgba, has_alpha = pil_frame_to_raw_rgba(raw_frame)
        return rgba, composite_rgba_on_white(rgba), has_alpha

    rgb_img = raw_frame if raw_frame.mode == "RGB" else raw_frame.convert("RGB")
    return None, np.array(rgb_img, dtype=np.uint8), False


def extract_distinct_frames(image_path: str | Path, config: ScanConfig) -> list[ExtractedFrame]:
    """Iterate container pages/frames, preserving all TIFF pages and skipping identical animation holds."""
    frames: list[ExtractedFrame] = []
    prev_gray: np.ndarray | None = None
    image_name = Path(image_path).name

    try:
        with pil_image_limit(config.max_image_pixels), Image.open(image_path) as img:
            is_tiff = (getattr(img, "format", "") or "").upper() == "TIFF"
            needs_frame_diff = not is_tiff and int(getattr(img, "n_frames", 1) or 1) > 1
            max_raw_frames = config.max_frames * 4  # Bounded upper ceiling for static-hold skipping
            for idx, raw_frame in enumerate(ImageSequence.Iterator(img)):
                if len(frames) >= config.max_frames or idx >= max_raw_frames:
                    logger.debug(
                        "Reached frame cap (distinct=%d/%d, raw=%d/%d) on %s",
                        len(frames),
                        config.max_frames,
                        idx,
                        max_raw_frames,
                        image_path,
                    )
                    break

                rgba, comp_rgb, has_alpha = _decode_pil_frame(raw_frame, idx, image_name, config.max_image_pixels)
                if needs_frame_diff:
                    gray = cv2.cvtColor(comp_rgb, cv2.COLOR_RGB2GRAY)
                    if _is_static_hold_frame(prev_gray, gray, config.frame_diff_threshold):
                        continue
                    prev_gray = gray

                frames.append(
                    ExtractedFrame(
                        frame_index=idx,
                        raw_rgba=rgba,
                        composited_rgb=comp_rgb,
                        has_alpha_channel=has_alpha,
                        is_document_page=is_tiff,
                    )
                )
    except Image.DecompressionBombError as exc:
        raise ValidationError(
            f"Rejected potential decompression bomb during frame extraction: {exc}",
            error_code="IMAGE_DIMENSIONS_EXCEEDED",
        ) from exc
    except ValidationError:
        raise
    except (UnidentifiedImageError, OSError, SyntaxError, ValueError, EOFError) as exc:
        raise ValidationError(
            f"Corrupted or truncated image stream in {image_name}: {exc}",
            error_code="CORRUPTED_IMAGE_STREAM",
        ) from exc

    if not frames:
        raise ValidationError(
            f"Image stream yielded no decodable frames in {image_name}.",
            error_code="CORRUPTED_IMAGE_STREAM",
        )

    return frames


def _uint8_hist_stats(arr: np.ndarray, mask: np.ndarray | None = None) -> tuple[float, int, int, int]:
    """Compute exact (median, count, min_val, max_val) for a uint8 2D array via 256-bin OpenCV histogram."""
    hist = cv2.calcHist([arr], [0], mask, [256], [0, 256]).ravel().astype(np.int64)
    total = int(hist.sum())
    if total == 0:
        return 0.0, 0, 0, 0
    nz = np.flatnonzero(hist)
    cdf = np.cumsum(hist)
    lo = int(np.searchsorted(cdf, (total - 1) // 2 + 1, side="left"))
    hi = int(np.searchsorted(cdf, total // 2 + 1, side="left"))
    return 0.5 * (lo + hi), total, int(nz[0]), int(nz[-1])


def _has_chromatic_variance(rgb: np.ndarray) -> bool:
    """Short-circuiting check for non-grayscale content (max channel delta >= 3)."""
    return (
        int(cv2.absdiff(rgb[:, :, 0], rgb[:, :, 1]).max()) >= 3
        or int(cv2.absdiff(rgb[:, :, 1], rgb[:, :, 2]).max()) >= 3
    )


def _morphological_deviation(channel: np.ndarray, kernel_size: int = 35) -> np.ndarray:
    """Compute halo-free, bridge-free local stroke deviation |ch - medianBlur(ch)|."""
    h, w = channel.shape[:2]
    if h * w >= 900_000 and kernel_size >= 31:
        half_k = max(3, (kernel_size // 2) | 1)
        small = cv2.resize(channel, (max(1, w // 2), max(1, h // 2)), interpolation=cv2.INTER_AREA)
        small_bg = cv2.medianBlur(small, half_k)
        bg = cv2.resize(small_bg, (w, h), interpolation=cv2.INTER_LINEAR)
        return cv2.absdiff(channel, bg)
    k = kernel_size if kernel_size % 2 == 1 else kernel_size + 1
    bg = cv2.medianBlur(channel, k)
    return cv2.absdiff(channel, bg)


def _amplify_deviation_to_ocr_surface(
    deviation: np.ndarray,
    noise_floor: float = 2.5,
    min_cut: float = 1.5,
    envelope_source: np.ndarray | None = None,
) -> np.ndarray:
    """Locally normalize stroke deviations by local peak envelope to preserve anti-aliasing."""
    peak_input = envelope_source if envelope_source is not None else deviation
    denom = cv2.dilate(peak_input, _KERNEL_25X25).astype(np.float32)
    np.maximum(denom, np.float32(noise_floor), out=denom)
    dev_f = deviation.astype(np.float32)
    if min_cut > 0.0:
        dev_f[deviation < min_cut] = np.float32(0.0)
    np.divide(dev_f, denom, out=dev_f)
    np.clip(dev_f, np.float32(0.0), np.float32(1.0), out=dev_f)
    np.subtract(np.float32(1.0), dev_f, out=dev_f)
    dev_f *= np.float32(255.0)
    np.rint(dev_f, out=dev_f)
    return dev_f.astype(np.uint8)


def _despeckle_deviation(
    deviation: np.ndarray,
    min_val: int = 3,
    min_area: int = 4,
) -> tuple[np.ndarray, np.ndarray]:
    """Suppress isolated sub-glyph noise speckles while preserving anti-aliased stroke halos."""
    _, seed_bin = cv2.threshold(deviation, min_val - 1, 255, cv2.THRESH_BINARY)
    if int(np.count_nonzero(seed_bin)) < min_area:
        empty = np.zeros_like(deviation, dtype=np.uint8)
        return empty, empty

    _, labels, stats, _ = cv2.connectedComponentsWithStats(seed_bin, connectivity=8)
    areas = stats[:, cv2.CC_STAT_AREA]
    valid_lut = (areas >= min_area).astype(np.uint8) * 255
    valid_lut[0] = 0
    clean_bin = valid_lut[labels]
    if int(np.count_nonzero(clean_bin)) < min_area:
        empty = np.zeros_like(deviation, dtype=np.uint8)
        return empty, empty

    halo_mask = cv2.dilate(clean_bin, _KERNEL_3X3, iterations=1)
    cleaned_dev = cv2.bitwise_and(deviation, halo_mask)
    return cleaned_dev, clean_bin


def extract_low_alpha_rgb_deviation(
    rgba: np.ndarray,
    *,
    alpha_cutoff: int = 77,
    min_span: int = 3,
    kernel_size: int = 35,
) -> np.ndarray | None:
    """Isolate morphological luminance deviation of raw RGB pixels hidden beneath low/zero alpha."""
    low_alpha_mask = rgba[:, :, 3] < alpha_cutoff
    if not bool(np.any(low_alpha_mask)):
        return None
    raw_gray = cv2.cvtColor(rgba[:, :, :3], cv2.COLOR_RGB2GRAY)
    med, count, min_v, max_v = _uint8_hist_stats(raw_gray, mask=low_alpha_mask.view(np.uint8))
    if count <= 16 or (max_v - min_v) < min_span:
        return None
    raw_gray[~low_alpha_mask] = int(med)
    return _morphological_deviation(raw_gray, kernel_size=kernel_size)


def build_reveal_surface(frame_pixels: np.ndarray, has_alpha: bool) -> np.ndarray:
    """Synthesize a single high-contrast grayscale Reveal surface across luminance, chroma, and alpha."""
    comp_rgb = composite_rgba_on_white(frame_pixels) if has_alpha else frame_pixels
    gray = cv2.cvtColor(comp_rgb, cv2.COLOR_RGB2GRAY)
    layers: list[np.ndarray] = [_morphological_deviation(gray, kernel_size=35)]

    if _has_chromatic_variance(comp_rgb):
        _, a_ch, b_ch = cv2.split(cv2.cvtColor(comp_rgb, cv2.COLOR_RGB2LAB))
        layers.append(_morphological_deviation(a_ch, kernel_size=35))
        layers.append(_morphological_deviation(b_ch, kernel_size=35))

    if has_alpha:
        alpha = frame_pixels[:, :, 3]
        if int(alpha.max()) - int(alpha.min()) >= 2:
            layers.append(_morphological_deviation(alpha, kernel_size=35))
        low_alpha_dev = extract_low_alpha_rgb_deviation(frame_pixels, alpha_cutoff=77, min_span=2, kernel_size=35)
        if low_alpha_dev is not None:
            layers.append(low_alpha_dev)

    combined_dev = np.maximum.reduce(layers)
    return _amplify_deviation_to_ocr_surface(combined_dev, noise_floor=2.5, min_cut=1.0)


def _merge_rects_once(rects: list[list[int]]) -> tuple[list[list[int]], bool]:
    """Run one x-sorted sweep pass merging overlapping or touching [x0, y0, x1, y1] rectangles."""
    rects.sort(key=lambda r: r[0])
    merged: list[list[int]] = []
    used = [False] * len(rects)
    changed = False
    for i, (ax0, ay0, ax1, ay1) in enumerate(rects):
        if used[i]:
            continue
        for j in range(i + 1, len(rects)):
            if used[j]:
                continue
            bx0, by0, bx1, by1 = rects[j]
            if bx0 > ax1:
                break
            if ay0 <= by1 and by0 <= ay1:
                ay0 = min(ay0, by0)
                ax1 = max(ax1, bx1)
                ay1 = max(ay1, by1)
                used[j] = True
                changed = True
        merged.append([ax0, ay0, ax1, ay1])
    return merged, changed


def _merge_overlapping_boxes(boxes: list[tuple[int, int, int, int]]) -> list[tuple[int, int, int, int]]:
    """Iteratively merge overlapping or touching (x, y, w, h) rectangles using x-sorted sweep pruning."""
    if len(boxes) <= 1:
        return boxes
    rects = [[x, y, x + w, y + h] for x, y, w, h in boxes]
    changed = True
    while changed:
        rects, changed = _merge_rects_once(rects)
    out = [(r[0], r[1], r[2] - r[0], r[3] - r[1]) for r in rects]
    out.sort(key=lambda b: (b[1], b[0]))
    return out


def _connected_padded_boxes(
    binary: np.ndarray,
    kernel: np.ndarray,
    pad_x: int,
    pad_y: int,
    predicate: Callable[[int, int], bool],
) -> list[tuple[int, int, int, int]]:
    """Dilate a binary mask and extract clamped, padded bounding boxes passing predicate(w, h)."""
    img_h, img_w = binary.shape[:2]
    merged = cv2.dilate(binary, kernel, iterations=1)
    num_labels, _, stats, _ = cv2.connectedComponentsWithStats(merged, connectivity=8)

    boxes: list[tuple[int, int, int, int]] = []
    for idx in range(1, num_labels):
        w = int(stats[idx, cv2.CC_STAT_WIDTH])
        h = int(stats[idx, cv2.CC_STAT_HEIGHT])
        if not predicate(w, h):
            continue
        x = int(stats[idx, cv2.CC_STAT_LEFT])
        y = int(stats[idx, cv2.CC_STAT_TOP])
        bx = max(0, x - pad_x)
        by = max(0, y - pad_y)
        bw = min(img_w - bx, w + 2 * pad_x)
        bh = min(img_h - by, h + 2 * pad_y)
        boxes.append((bx, by, bw, bh))
    return boxes


def _build_anomaly_pass_images(
    surface: np.ndarray,
    clean_bin: np.ndarray,
    work_scale: float,
    spec: _PassSpec,
    frame_index: int,
) -> list[PassImage]:
    """Emit tight ROI-cropped PassImages around surviving anomaly clusters or skip empty passes."""
    if int(np.count_nonzero(clean_bin)) < 10:
        return []

    raw_boxes = _connected_padded_boxes(
        clean_bin,
        _KERNEL_28X7,
        pad_x=18,
        pad_y=12,
        predicate=lambda w, h: w >= 14 and h >= 4,
    )
    if not raw_boxes:
        return []

    work_h, work_w = surface.shape[:2]
    boxes = _merge_overlapping_boxes(raw_boxes)
    total_box_area = sum(bw * bh for _, _, bw, bh in boxes)
    if len(boxes) > 6 or total_box_area >= int(0.50 * work_w * work_h):
        return [
            PassImage(
                pass_id=spec.pass_id,
                display_label=spec.display_label,
                frame_index=frame_index,
                image=surface,
                scale_factor=work_scale,
                psm_modes=spec.psm_modes,
            )
        ]

    border = 12
    roi_psms = (6, 11) if (len(boxes) == 1 and 11 in spec.psm_modes) else (6,)
    roi_passes: list[PassImage] = []
    for bx, by, bw, bh in boxes:
        crop = surface[by : by + bh, bx : bx + bw]
        padded = cv2.copyMakeBorder(
            crop,
            border,
            border,
            border,
            border,
            cv2.BORDER_CONSTANT,
            value=255,
        )
        roi_passes.append(
            PassImage(
                pass_id=spec.pass_id,
                display_label=spec.display_label,
                frame_index=frame_index,
                image=padded,
                scale_factor=work_scale,
                offset_x=int(round((bx - border) / work_scale)),
                offset_y=int(round((by - border) / work_scale)),
                psm_modes=roi_psms,
            )
        )
    return roi_passes


def _emit_deviation_passes(
    raw_dev: np.ndarray,
    *,
    work_scale: float,
    spec: _PassSpec,
    frame_index: int,
    min_val: int,
    min_area: int,
    noise_floor: float,
    exclude_mask: np.ndarray | None = None,
    use_raw_envelope: bool = False,
    surface_cutoff: int | None = None,
) -> list[PassImage]:
    """Despeckle, locally normalize, optionally surface-gate, and emit anomaly OCR PassImages."""
    masked_dev = np.where(exclude_mask, 0, raw_dev) if exclude_mask is not None else raw_dev
    cleaned_dev, clean_bin = _despeckle_deviation(masked_dev, min_val=min_val, min_area=min_area)
    if int(cleaned_dev.max()) < min_val:
        return []
    surface = _amplify_deviation_to_ocr_surface(
        cleaned_dev,
        noise_floor=noise_floor,
        envelope_source=raw_dev if use_raw_envelope else None,
    )
    if surface_cutoff is not None:
        _, active_mask = cv2.threshold(surface, surface_cutoff, 255, cv2.THRESH_BINARY_INV)
        clean_bin = cv2.bitwise_and(clean_bin, active_mask)
    return _build_anomaly_pass_images(surface, clean_bin, work_scale, spec, frame_index)


def _extract_micro_text_rois(
    deviation: np.ndarray,
    min_h: int = 2,
    max_h: int = 9,
) -> list[tuple[int, int, int, int]]:
    """Locate horizontal ROI clusters containing micro-glyph connected components (2px-9px tall)."""
    _, binary = _despeckle_deviation(deviation, min_val=10, min_area=3)
    if int(np.count_nonzero(binary)) < 10:
        return []

    # Merged height adds up to +2px from the 3px vertical kernel
    rois = _connected_padded_boxes(
        binary,
        _KERNEL_16X3,
        pad_x=12,
        pad_y=6,
        predicate=lambda w, h: (min_h <= h <= max_h + 3) and w >= 16 and (w / max(1, h)) >= 2.2,
    )
    rois.sort(key=lambda r: r[2] * r[3], reverse=True)
    return rois[:6]


def _build_visible_stroke_masks(work_dev: np.ndarray | None) -> tuple[np.ndarray | None, np.ndarray | None]:
    """Build dilated masks covering high-contrast strokes (and 8x8 DCT ringing halos) for enhanced passes."""
    if work_dev is None:
        return None, None
    _, vis_raw = cv2.threshold(work_dev, 39, 255, cv2.THRESH_BINARY)
    if not bool(np.any(vis_raw)):
        return None, None
    # Minkowski sum identity: rect(13x13) dilated by rect(3x3) == rect(15x15)
    vis_13 = cv2.dilate(vis_raw, _KERNEL_13X13, iterations=1)
    vis_15 = cv2.dilate(vis_13, _KERNEL_3X3, iterations=1)
    return vis_13 > 0, vis_15 > 0


def _build_micro_text_passes(native_dev: np.ndarray | None, frame_index: int, config: ScanConfig) -> list[PassImage]:
    if native_dev is None or int(native_dev.max()) < 10:
        return []
    scale = 4.0
    out: list[PassImage] = []
    for rx, ry, rw, rh in _extract_micro_text_rois(
        native_dev,
        min_h=2,
        max_h=max(12, config.micro_text_height_px + 4),
    ):
        roi_norm = _amplify_deviation_to_ocr_surface(native_dev[ry : ry + rh, rx : rx + rw], noise_floor=2.5, min_cut=0.0)
        upscaled = cv2.resize(roi_norm, None, fx=scale, fy=scale, interpolation=cv2.INTER_CUBIC)
        padded = cv2.copyMakeBorder(upscaled, 20, 20, 20, 20, cv2.BORDER_CONSTANT, value=255)
        out.append(
            PassImage(
                pass_id=PassId.MICRO_UPSCALE,
                display_label="Pass F (4x Cubic Micro-Text Upscale)",
                frame_index=frame_index,
                image=padded,
                scale_factor=scale,
                offset_x=rx - 5,  # 20px border / 4.0 scale = 5px offset compensation
                offset_y=ry - 5,
                psm_modes=(7, 6),
            )
        )
    return out


def _build_contrast_passes(
    work_dev: np.ndarray | None,
    vis_stroke_mask: np.ndarray | None,
    work_scale: float,
    frame_index: int,
) -> list[PassImage]:
    if work_dev is None or int(work_dev.max()) < 2:
        return []
    return _emit_deviation_passes(
        work_dev,
        work_scale=work_scale,
        spec=_PASS_CONTRAST,
        frame_index=frame_index,
        min_val=3,
        min_area=6,
        noise_floor=2.5,
        exclude_mask=vis_stroke_mask,
        use_raw_envelope=True,
        surface_cutoff=220,
    )


def _build_chroma_passes(
    work_rgb: np.ndarray,
    vis_stroke_mask: np.ndarray | None,
    work_scale: float,
    frame_index: int,
) -> list[PassImage]:
    if not _has_chromatic_variance(work_rgb):
        return []
    _, a_ch, b_ch = cv2.split(cv2.cvtColor(work_rgb, cv2.COLOR_RGB2LAB))
    dev_a = _morphological_deviation(a_ch, kernel_size=35)
    dev_b = _morphological_deviation(b_ch, kernel_size=35)
    _, s_ch, _ = cv2.split(cv2.cvtColor(work_rgb, cv2.COLOR_RGB2HSV))
    dev_s = _morphological_deviation(s_ch, kernel_size=35)
    raw_chroma_dev = np.maximum(np.maximum(dev_a, dev_b), dev_s // 2)
    return _emit_deviation_passes(
        raw_chroma_dev,
        work_scale=work_scale,
        spec=_PASS_CHROMA,
        frame_index=frame_index,
        min_val=3,
        min_area=5,
        noise_floor=2.5,
        exclude_mask=vis_stroke_mask,
        use_raw_envelope=True,
        surface_cutoff=220,
    )


def _build_alpha_passes(
    work_rgba: np.ndarray,
    work_scale: float,
    frame_index: int,
    config: ScanConfig,
) -> list[PassImage]:
    out: list[PassImage] = []
    alpha = work_rgba[:, :, 3]

    # D1: Partial or modulated alpha mask
    if int(alpha.max()) - int(alpha.min()) >= 2:
        alpha_dev = _morphological_deviation(alpha, kernel_size=35)
        out.extend(
            _emit_deviation_passes(
                alpha_dev,
                work_scale=work_scale,
                spec=_PASS_ALPHA_PARTIAL,
                frame_index=frame_index,
                min_val=2,
                min_area=4,
                noise_floor=2.0,
            )
        )

    # D2: Uncomposited raw RGB hidden beneath low/zero alpha (alpha < threshold)
    low_alpha_cutoff = int(round(config.alpha_opacity_threshold * 255.0))
    raw_dev = extract_low_alpha_rgb_deviation(work_rgba, alpha_cutoff=low_alpha_cutoff, min_span=3, kernel_size=35)
    if raw_dev is not None:
        out.extend(
            _emit_deviation_passes(
                raw_dev,
                work_scale=work_scale,
                spec=_PASS_ALPHA_ZERO,
                frame_index=frame_index,
                min_val=2,
                min_area=4,
                noise_floor=2.5,
            )
        )
    return out


def _upper_percentile_above_floor(arr: np.ndarray, q: float, floor: float) -> float | None:
    """Compute exact linear-interpolated percentile q if >= floor, else return None without full partition."""
    n = arr.size
    pos = (q / 100.0) * (n - 1)
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    high = arr[arr >= floor]
    below = n - high.size
    if hi < below:
        return None
    if lo < below:
        return float(np.percentile(arr, q))
    kth = [lo - below] if lo == hi else [lo - below, hi - below]
    part = np.partition(high, kth)
    if lo == hi:
        return float(part[lo - below])
    return float(part[lo - below] + (pos - lo) * (part[hi - below] - part[lo - below]))


def _build_edge_passes(
    work_gray: np.ndarray,
    gray_span: int,
    vis_edge_mask: np.ndarray | None,
    work_scale: float,
    frame_index: int,
) -> list[PassImage]:
    if gray_span < 2:
        return []
    gx = cv2.Sobel(work_gray, cv2.CV_32F, 1, 0, ksize=3)
    gy = cv2.Sobel(work_gray, cv2.CV_32F, 0, 1, ksize=3)
    grad_mag = cv2.magnitude(gx, gy)
    if vis_edge_mask is not None:
        grad_mag[vis_edge_mask] = 0.0
    max_grad = float(grad_mag.max())
    if max_grad < 24.0:
        return []
    if max_grad < 28.0:
        # Mild residual peaks (24..28) are frequently JPEG/dither noise; require >=0.5% pixels >=4.0.
        p99 = _upper_percentile_above_floor(grad_mag, 99.5, 4.0)
        if p99 is None:
            return []
        denom = max(p99, 16.0)
    else:
        # Strong gradients normalize against p99.5 clamped at >=16.0 (skipping full partition below 16.0).
        p99 = _upper_percentile_above_floor(grad_mag, 99.5, 16.0)
        denom = max(p99, 16.0) if p99 is not None else 16.0
    grad_mag *= np.float32(255.0 / denom)
    np.clip(grad_mag, np.float32(0.0), np.float32(255.0), out=grad_mag)
    scaled_edge = grad_mag.astype(np.uint8)
    cleaned_edge, edge_bin = _despeckle_deviation(scaled_edge, min_val=110, min_area=12)
    if int(cleaned_edge.max()) < 110:
        return []
    edge_surface = 255 - cv2.morphologyEx(cleaned_edge, cv2.MORPH_CLOSE, _KERNEL_3X3)
    return _build_anomaly_pass_images(edge_surface, edge_bin, work_scale, _PASS_EDGE, frame_index)


@dataclass(frozen=True)
class _FrameSurfaces:
    """Working (optionally downscaled) and native surfaces derived once per frame."""

    work_scale: float
    work_rgb: np.ndarray
    work_gray: np.ndarray
    work_median: float
    gray_span: int
    work_dev: np.ndarray | None
    native_dev: np.ndarray | None


def _prepare_frame_surfaces(comp_rgb: np.ndarray, max_ocr_dimension: int) -> _FrameSurfaces:
    """Downscale oversized full-frame surfaces to max_ocr_dimension while preserving native micro-text deviation."""
    orig_h, orig_w = comp_rgb.shape[:2]
    max_dim = max(orig_h, orig_w)
    work_scale = min(1.0, float(max_ocr_dimension) / float(max_dim)) if max_dim > 0 else 1.0

    if work_scale < 1.0:
        work_size = (max(1, int(round(orig_w * work_scale))), max(1, int(round(orig_h * work_scale))))
        work_rgb = cv2.resize(comp_rgb, work_size, interpolation=cv2.INTER_AREA)
        work_gray = cv2.cvtColor(work_rgb, cv2.COLOR_RGB2GRAY)
        work_median, _, work_min, work_max = _uint8_hist_stats(work_gray)
        native_gray = cv2.cvtColor(comp_rgb, cv2.COLOR_RGB2GRAY) if max_dim <= 4096 else None
        gray_span = (
            int(native_gray.max()) - int(native_gray.min())
            if native_gray is not None
            else work_max - work_min
        )
        work_dev = _morphological_deviation(work_gray, kernel_size=35) if gray_span >= 2 else None
        native_dev = (
            _morphological_deviation(native_gray, kernel_size=35)
            if (gray_span >= 2 and native_gray is not None)
            else None
        )
    else:
        work_rgb = comp_rgb
        work_gray = cv2.cvtColor(comp_rgb, cv2.COLOR_RGB2GRAY)
        work_median, _, work_min, work_max = _uint8_hist_stats(work_gray)
        gray_span = work_max - work_min
        work_dev = _morphological_deviation(work_gray, kernel_size=35) if gray_span >= 2 else None
        native_dev = work_dev

    return _FrameSurfaces(
        work_scale=work_scale,
        work_rgb=work_rgb,
        work_gray=work_gray,
        work_median=work_median,
        gray_span=gray_span,
        work_dev=work_dev,
        native_dev=native_dev,
    )


def _generate_frame_passes(frame: ExtractedFrame, config: ScanConfig) -> list[PassImage]:
    """Generate smart-gated CV passes for a single distinct frame."""
    passes: list[PassImage] = []
    f_idx = frame.frame_index
    surfaces = _prepare_frame_surfaces(frame.composited_rgb, config.max_ocr_dimension)

    # Pass A scheduled first so ThreadPoolExecutor starts full-frame baseline OCR immediately
    if surfaces.gray_span >= 15:
        baseline_gray = (255 - surfaces.work_gray) if surfaces.work_median < 96.0 else surfaces.work_gray
        passes.append(
            PassImage(
                pass_id=PassId.BASELINE,
                display_label="Pass A (Baseline RGB)",
                frame_index=f_idx,
                image=baseline_gray,
                scale_factor=surfaces.work_scale,
                psm_modes=(6, 11),
            )
        )

    # Pass F runs on native 1x pixels to preserve sub-8px micro-typography and flush border text
    passes.extend(_build_micro_text_passes(surfaces.native_dev, f_idx, config))

    vis_stroke_mask, vis_edge_mask = _build_visible_stroke_masks(surfaces.work_dev)
    passes.extend(_build_contrast_passes(surfaces.work_dev, vis_stroke_mask, surfaces.work_scale, f_idx))
    passes.extend(_build_chroma_passes(surfaces.work_rgb, vis_stroke_mask, surfaces.work_scale, f_idx))

    if frame.has_alpha_channel and frame.raw_rgba is not None:
        work_h, work_w = surfaces.work_rgb.shape[:2]
        work_rgba = (
            cv2.resize(frame.raw_rgba, (work_w, work_h), interpolation=cv2.INTER_AREA)
            if surfaces.work_scale < 1.0
            else frame.raw_rgba
        )
        passes.extend(_build_alpha_passes(work_rgba, surfaces.work_scale, f_idx, config))

    passes.extend(_build_edge_passes(surfaces.work_gray, surfaces.gray_span, vis_edge_mask, surfaces.work_scale, f_idx))
    return passes


def generate_vision_passes(
    frames: list[ExtractedFrame],
    config: ScanConfig,
) -> tuple[list[PassImage], tuple[str, ...]]:
    """Generate smart-gated deterministic CV passes across all distinct frames."""
    analyzed_channels = ("RGB", "CLAHE", "LAB/HSV", "Alpha", "High-Pass", "Metadata")
    passes: list[PassImage] = []
    for frame in frames:
        passes.extend(_generate_frame_passes(frame, config))
    return passes, analyzed_channels
