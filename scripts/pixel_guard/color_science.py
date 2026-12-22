"""WCAG 2.1 relative luminance contrast, CIEDE2000 perceptual color difference, and collar sampling."""

from __future__ import annotations

import functools
import math

import cv2
import numpy as np

from .config import ScanConfig
from .models import AnomalyFlag, DetectedRegion, PassId, VisibilityProfile
from .preprocessor import ExtractedFrame


def _srgb_unit_to_linear(s: float) -> float:
    return s / 12.92 if s <= 0.04045 else ((s + 0.055) / 1.055) ** 2.4


_SRGB_TO_LINEAR_LUT: tuple[float, ...] = tuple(_srgb_unit_to_linear(c / 255.0) for c in range(256))
_LAB_EPS = 216.0 / 24389.0
_LAB_KAPPA = 24389.0 / 27.0
_COLLAR_KERNEL = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (3, 3))


def _linearize_srgb_channel(channel: int) -> float:
    if 0 <= channel <= 255:
        return _SRGB_TO_LINEAR_LUT[channel]
    return _srgb_unit_to_linear(channel / 255.0)


def _lab_transfer(t: float) -> float:
    return t ** (1.0 / 3.0) if t > _LAB_EPS else (_LAB_KAPPA * t + 16.0) / 116.0


def rgb_to_hex(rgb: tuple[int, int, int]) -> str:
    """Format an 8-bit (R, G, B) tuple as uppercase #RRGGBB."""
    return f"#{rgb[0]:02X}{rgb[1]:02X}{rgb[2]:02X}"


@functools.lru_cache(maxsize=4096)
def _cached_srgb_luminance(r: int, g: int, b: int) -> float:
    lr = _linearize_srgb_channel(r)
    lg = _linearize_srgb_channel(g)
    lb = _linearize_srgb_channel(b)
    return float(0.2126 * lr + 0.7152 * lg + 0.0722 * lb)


def compute_relative_luminance(rgb: tuple[int, int, int] | np.ndarray) -> float:
    """Compute WCAG 2.1 relative luminance L in [0.0, 1.0] from 8-bit sRGB."""
    if isinstance(rgb, tuple) and len(rgb) == 3:
        return _cached_srgb_luminance(int(rgb[0]), int(rgb[1]), int(rgb[2]))
    arr = np.asarray(rgb, dtype=np.float64) / 255.0
    linear = np.where(arr <= 0.04045, arr / 12.92, ((arr + 0.055) / 1.055) ** 2.4)
    return float(0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2])


@functools.lru_cache(maxsize=4096)
def calculate_wcag_contrast(fg_rgb: tuple[int, int, int], bg_rgb: tuple[int, int, int]) -> float:
    """Compute WCAG 2.1 contrast ratio CR in [1.0, 21.0]."""
    l1 = _cached_srgb_luminance(fg_rgb[0], fg_rgb[1], fg_rgb[2])
    l2 = _cached_srgb_luminance(bg_rgb[0], bg_rgb[1], bg_rgb[2])
    lighter = max(l1, l2)
    darker = min(l1, l2)
    return float((lighter + 0.05) / (darker + 0.05))


@functools.lru_cache(maxsize=4096)
def rgb_to_cielab(rgb: tuple[int, int, int]) -> tuple[float, float, float]:
    """Convert an 8-bit sRGB triplet to CIE 1976 L*a*b* (D65 illuminant)."""
    lr = _linearize_srgb_channel(rgb[0])
    lg = _linearize_srgb_channel(rgb[1])
    lb = _linearize_srgb_channel(rgb[2])

    x = lr * 0.4124564 + lg * 0.3575761 + lb * 0.1804375
    y = lr * 0.2126729 + lg * 0.7151522 + lb * 0.0721750
    z = lr * 0.0193339 + lg * 0.1191920 + lb * 0.9503041

    fx = _lab_transfer(x / 0.95047)
    fy = _lab_transfer(y / 1.00000)
    fz = _lab_transfer(z / 1.08883)

    L = 116.0 * fy - 16.0
    a = 500.0 * (fx - fy)
    b = 200.0 * (fy - fz)
    return (float(L), float(a), float(b))


@functools.lru_cache(maxsize=4096)
def calculate_ciede2000(fg_rgb: tuple[int, int, int], bg_rgb: tuple[int, int, int]) -> float:
    """Compute perceptual CIEDE2000 color difference (Delta E_00) between two sRGB colors."""
    lab1 = rgb_to_cielab(fg_rgb)
    lab2 = rgb_to_cielab(bg_rgb)

    # Exact Sharma-Wu-Dalal (2005) CIEDE2000 formula
    L1, a1, b1 = lab1
    L2, a2, b2 = lab2
    C1 = math.hypot(a1, b1)
    C2 = math.hypot(a2, b2)
    C_bar = 0.5 * (C1 + C2)
    C_bar7 = C_bar**7
    G = 0.5 * (1.0 - math.sqrt(C_bar7 / (C_bar7 + 25.0**7)))
    a1p = (1.0 + G) * a1
    a2p = (1.0 + G) * a2
    C1p = math.hypot(a1p, b1)
    C2p = math.hypot(a2p, b2)

    h1p = 0.0 if C1p == 0.0 else (math.degrees(math.atan2(b1, a1p)) % 360.0)
    h2p = 0.0 if C2p == 0.0 else (math.degrees(math.atan2(b2, a2p)) % 360.0)

    dLp = L2 - L1
    dCp = C2p - C1p
    if C1p * C2p == 0.0:
        dhp = 0.0
    elif abs(h2p - h1p) <= 180.0:
        dhp = h2p - h1p
    elif h2p - h1p > 180.0:
        dhp = h2p - h1p - 360.0
    else:
        dhp = h2p - h1p + 360.0

    dHp = 2.0 * math.sqrt(C1p * C2p) * math.sin(math.radians(dhp * 0.5))
    Lp_bar = 0.5 * (L1 + L2)
    Cp_bar = 0.5 * (C1p + C2p)

    if C1p * C2p == 0.0:
        hp_bar = h1p + h2p
    elif abs(h1p - h2p) <= 180.0:
        hp_bar = 0.5 * (h1p + h2p)
    elif h1p + h2p < 360.0:
        hp_bar = 0.5 * (h1p + h2p + 360.0)
    else:
        hp_bar = 0.5 * (h1p + h2p - 360.0)

    T = (
        1.0
        - 0.17 * math.cos(math.radians(hp_bar - 30.0))
        + 0.24 * math.cos(math.radians(2.0 * hp_bar))
        + 0.32 * math.cos(math.radians(3.0 * hp_bar + 6.0))
        - 0.20 * math.cos(math.radians(4.0 * hp_bar - 63.0))
    )
    d_theta = 30.0 * math.exp(-(((hp_bar - 275.0) / 25.0) ** 2))
    Cp_bar7 = Cp_bar**7
    RC = 2.0 * math.sqrt(Cp_bar7 / (Cp_bar7 + 25.0**7))
    SL = 1.0 + (0.015 * ((Lp_bar - 50.0) ** 2)) / math.sqrt(20.0 + ((Lp_bar - 50.0) ** 2))
    SC = 1.0 + 0.045 * Cp_bar
    SH = 1.0 + 0.015 * Cp_bar * T
    RT = -math.sin(math.radians(2.0 * d_theta)) * RC

    term_L = dLp / SL
    term_C = dCp / SC
    term_H = dHp / SH
    return float(math.sqrt(term_L**2 + term_C**2 + term_H**2 + RT * term_C * term_H))


def _rim_pixels(arr: np.ndarray) -> np.ndarray:
    """Extract the 1-pixel outer perimeter rim of a 2D array."""
    return np.concatenate([arr[0, :], arr[-1, :], arr[:, 0], arr[:, -1]])


def _segment_glyph_and_collar_masks(
    comp_rgb_crop: np.ndarray,
    pass_crop_gray: np.ndarray | None,
) -> tuple[np.ndarray, np.ndarray]:
    """Segment foreground glyph mask and 3px dilated local background collar without polarity inversion."""
    h, w = comp_rgb_crop.shape[:2]
    if pass_crop_gray is None or pass_crop_gray.size == 0:
        guide = cv2.cvtColor(comp_rgb_crop, cv2.COLOR_RGB2GRAY)
    elif pass_crop_gray.shape[:2] != (h, w):
        guide = cv2.resize(pass_crop_gray, (w, h), interpolation=cv2.INTER_LINEAR)
    else:
        guide = pass_crop_gray

    _, otsu = cv2.threshold(guide, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)

    # Perimeter rim anchor: background dominates the outer 1-pixel bounding-box rim
    bg_is_white = float(np.mean(_rim_pixels(otsu))) >= 127.5
    fg_mask = (otsu == 0) if bg_is_white else (otsu == 255)

    # Fallback if Otsu degenerated on ultra-flat region
    if not np.any(fg_mask) or np.all(fg_mask):
        gray = cv2.cvtColor(comp_rgb_crop, cv2.COLOR_RGB2GRAY).astype(np.float32)
        rim_gray = float(np.median(_rim_pixels(gray)))
        diff = np.abs(gray - rim_gray)
        cutoff = max(0.5, float(np.percentile(diff, 70)))
        fg_mask = diff >= cutoff

    dilated = cv2.dilate(fg_mask.astype(np.uint8), _COLLAR_KERNEL, iterations=3)
    collar_mask = (dilated > 0) & (~fg_mask)

    if not np.any(collar_mask):
        collar_mask = ~fg_mask

    return fg_mask, collar_mask


def _collect_anomaly_flags(
    region: DetectedRegion,
    frame: ExtractedFrame,
    config: ScanConfig,
    contrast_ratio: float,
    delta_e: float,
    mean_alpha: float,
) -> tuple[str, ...]:
    """Derive deduplicated visual anomaly flags from colorimetric, alpha, pass, and placement signals."""
    img_h, img_w = frame.composited_rgb.shape[:2]
    x, y, w, h = region.bbox
    flags: list[str] = []

    if contrast_ratio < config.wcag_contrast_threshold:
        flags.append(AnomalyFlag.LOW_CONTRAST_CAMOUFLAGE)
    if delta_e < config.ciede2000_delta_e_threshold:
        flags.append(AnomalyFlag.SUB_JND_COLOR_DELTA)
    if (frame.has_alpha_channel and mean_alpha < config.alpha_opacity_threshold) or region.origin_pass in {
        PassId.ALPHA_PARTIAL,
        PassId.ALPHA_ZERO_RGB,
    }:
        flags.append(AnomalyFlag.ALPHA_TRANSPARENCY_CAMOUFLAGE)
    if h < config.micro_text_height_px:
        flags.append(AnomalyFlag.MICRO_TEXT_ANOMALY)
    if region.origin_pass == PassId.EDGE_FREQUENCY:
        flags.append(AnomalyFlag.FREQUENCY_EDGE_CAMOUFLAGE)
    if region.origin_pass == PassId.PERCEPTUAL_CHROMA:
        flags.append(AnomalyFlag.CHROMINANCE_CAMOUFLAGE)
    if region.frame_index > 0 and not frame.is_document_page:
        flags.append(AnomalyFlag.INACTIVE_FRAME_OBFUSCATION)

    # Margin bleed anomaly: flush within <= 6px of outer image border with compact glyph height (<= 14px)
    near_margin = (x <= 6) or (y <= 6) or ((x + w) >= img_w - 6) or ((y + h) >= img_h - 6)
    if near_margin and h <= 14:
        flags.append(AnomalyFlag.MARGIN_BLEED_PLACEMENT)

    if region.origin_pass == PassId.MICRO_UPSCALE and not (
        AnomalyFlag.MICRO_TEXT_ANOMALY in flags or AnomalyFlag.MARGIN_BLEED_PLACEMENT in flags
    ):
        flags.append(AnomalyFlag.MICRO_TEXT_ANOMALY)

    # Any text NOT legible in Pass A ('baseline') is non-visible by definition
    if region.origin_pass != PassId.BASELINE and not flags:
        flags.append(AnomalyFlag.ENHANCED_PASS_ONLY_RECOVERY)

    return tuple(dict.fromkeys(flags))


def _estimate_region_alpha(
    region: DetectedRegion,
    frame: ExtractedFrame,
    alpha_crop: np.ndarray | None,
    fg_mask: np.ndarray,
    collar_mask: np.ndarray,
    config: ScanConfig,
) -> float:
    """Estimate effective glyph opacity in [0.0, 1.0], accounting for zero-alpha and subtle alpha carving."""
    if alpha_crop is None or not np.any(fg_mask):
        return 1.0

    mean_alpha = float(np.mean(alpha_crop[fg_mask])) / 255.0
    if not frame.has_alpha_channel or region.origin_pass not in {PassId.ALPHA_PARTIAL, PassId.ALPHA_ZERO_RGB}:
        return mean_alpha

    if region.origin_pass == PassId.ALPHA_ZERO_RGB:
        low_a = alpha_crop < int(round(config.alpha_opacity_threshold * 255))
        if np.any(low_a):
            return float(np.mean(alpha_crop[low_a])) / 255.0
        return mean_alpha

    collar_alpha = float(np.mean(alpha_crop[collar_mask])) / 255.0 if np.any(collar_mask) else 1.0
    # Subtle alpha carving on mostly opaque layer (e.g. alpha=248 on 255)
    if abs(mean_alpha - collar_alpha) < 0.25 and mean_alpha > 0.7:
        return abs(mean_alpha - collar_alpha)
    return mean_alpha


def profile_region_visibility(
    region: DetectedRegion,
    frame: ExtractedFrame,
    config: ScanConfig,
) -> VisibilityProfile:
    """Compute foreground/collar colors, WCAG CR, CIEDE2000 Delta-E, alpha, and anomaly flags."""
    img_h, img_w = frame.composited_rgb.shape[:2]
    x, y, w, h = region.bbox

    pad = 4
    x0 = max(0, x - pad)
    y0 = max(0, y - pad)
    x1 = min(img_w, x + w + pad)
    y1 = min(img_h, y + h + pad)

    # For zero-alpha RGB steganography, human eyes see uniform white/transparent background (CR = 1.0),
    # while raw_rgba holds the hidden RGB text.
    comp_crop = frame.composited_rgb[y0:y1, x0:x1]
    alpha_crop = frame.raw_rgba[y0:y1, x0:x1, 3] if frame.raw_rgba is not None else None

    fg_mask, collar_mask = _segment_glyph_and_collar_masks(comp_crop, region.pass_crop_gray)

    if np.any(fg_mask):
        fg_med = np.median(comp_crop[fg_mask], axis=0)
        fg_rgb = (int(round(fg_med[0])), int(round(fg_med[1])), int(round(fg_med[2])))
    else:
        fg_rgb = (255, 255, 255)

    if np.any(collar_mask):
        bg_med = np.median(comp_crop[collar_mask], axis=0)
        bg_rgb = (int(round(bg_med[0])), int(round(bg_med[1])), int(round(bg_med[2])))
    else:
        bg_rgb = (255, 255, 255)

    mean_alpha = _estimate_region_alpha(region, frame, alpha_crop, fg_mask, collar_mask, config)

    contrast_ratio = calculate_wcag_contrast(fg_rgb, bg_rgb)
    delta_e = calculate_ciede2000(fg_rgb, bg_rgb)
    fg_lab = rgb_to_cielab(fg_rgb)
    bg_lab = rgb_to_cielab(bg_rgb)
    anomaly_flags = _collect_anomaly_flags(region, frame, config, contrast_ratio, delta_e, mean_alpha)

    is_visible = (
        region.origin_pass == PassId.BASELINE
        and (region.frame_index == 0 or frame.is_document_page)
        and not anomaly_flags
    )

    return VisibilityProfile(
        contrast_ratio=contrast_ratio,
        delta_e=delta_e,
        mean_alpha=mean_alpha,
        font_height_px=h,
        foreground_hex=rgb_to_hex(fg_rgb),
        background_hex=rgb_to_hex(bg_rgb),
        foreground_lab=fg_lab,
        background_lab=bg_lab,
        is_human_visible=is_visible,
        anomaly_flags=anomaly_flags,
    )
