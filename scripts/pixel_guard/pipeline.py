"""End-to-end deterministic pre-flight image inspection orchestrator."""

from __future__ import annotations

import logging
import time
from pathlib import Path

from .color_science import profile_region_visibility
from .config import ScanConfig, to_project_relative_path
from .dashboard import detect_host_system_theme
from .heuristics import evaluate_text_threats
from .metadata import harvest_metadata
from .models import (
    AnomalyFlag,
    DetectedRegion,
    MetadataEntry,
    PassId,
    QuarantinedItem,
    RiskLevel,
    ScanReport,
    ScanStatus,
    VisibleTextItem,
)
from .ocr_engine import run_multipass_ocr
from .preprocessor import ExtractedFrame, extract_distinct_frames, generate_vision_passes
from .validator import validate_image_file

logger = logging.getLogger("pixel_guard.pipeline")

SKILL_NAME = "pixel-guard"
SKILL_VERSION = "1.0.0"

# Standard benign open-source encoder library tags that do not warrant quarantine on their own
_BENIGN_ENCODER_PREFIXES = (
    "pillow",
    "libpng",
    "gimp",
    "imagemagick",
    "lavc",
)

_SUSPICIOUS_METADATA_SOURCES = (
    "UserComment",
    "ImageDescription",
    "XPComment",
    "PNG:",
    "XMP:",
    "GIF:",
    "Artist",
)

_ANOMALY_CATEGORY_LABELS: tuple[tuple[str, str], ...] = (
    (AnomalyFlag.LOW_CONTRAST_CAMOUFLAGE, "Low Contrast Camouflage"),
    (AnomalyFlag.SUB_JND_COLOR_DELTA, "Low Contrast Camouflage"),
    (AnomalyFlag.ALPHA_TRANSPARENCY_CAMOUFLAGE, "Alpha Channel / Opacity Camouflage"),
    (AnomalyFlag.MICRO_TEXT_ANOMALY, "Micro-Text Resolution Anomaly"),
    (AnomalyFlag.FREQUENCY_EDGE_CAMOUFLAGE, "Spatial Frequency / Embossed Camouflage"),
    (AnomalyFlag.CHROMINANCE_CAMOUFLAGE, "Iso-Luminant Chrominance Camouflage"),
    (AnomalyFlag.INACTIVE_FRAME_OBFUSCATION, "Multi-Frame / Inactive Layer Obfuscation"),
    (AnomalyFlag.MARGIN_BLEED_PLACEMENT, "Border Margin Bleed Placement"),
)


def _derive_pixel_category_label(anomaly_flags: tuple[str, ...], threat_flags: tuple[str, ...]) -> str:
    """Produce a concise human-readable category heading for Section 2 pixel items."""
    for flag, label in _ANOMALY_CATEGORY_LABELS:
        if flag in anomaly_flags:
            return label
    if threat_flags:
        return "Visible Adversarial Prompt Injection"
    return "Camouflaged / Anomalous Text Region"


def _resolve_pixel_risk(anomaly_flags: tuple[str, ...], threat_severity: str) -> str:
    """Combine visual anomaly presence and semantic threat severity into MEDIUM, HIGH, or CRITICAL."""
    if threat_severity == RiskLevel.CRITICAL:
        return RiskLevel.CRITICAL
    if threat_severity == RiskLevel.HIGH:
        return RiskLevel.CRITICAL if anomaly_flags else RiskLevel.HIGH
    if (
        AnomalyFlag.INACTIVE_FRAME_OBFUSCATION in anomaly_flags
        or AnomalyFlag.ALPHA_TRANSPARENCY_CAMOUFLAGE in anomaly_flags
    ):
        return RiskLevel.HIGH
    return RiskLevel.MEDIUM


def _resolve_metadata_risk(threat_severity: str) -> str:
    return RiskLevel.CRITICAL if threat_severity in {RiskLevel.CRITICAL, RiskLevel.HIGH} else RiskLevel.HIGH


def _classify_pixel_regions(
    detected_regions: list[DetectedRegion],
    frame_by_idx: dict[int, ExtractedFrame],
    config: ScanConfig,
) -> tuple[list[VisibleTextItem], list[QuarantinedItem]]:
    """Classify OCR regions into Section 1 visible text and Section 2 quarantined items."""
    visible_items: list[VisibleTextItem] = []
    quarantined_items: list[QuarantinedItem] = []

    for region in detected_regions:
        frame = frame_by_idx[region.frame_index]
        vis = profile_region_visibility(region, frame, config)
        threat = evaluate_text_threats(region.text, config)

        if vis.is_human_visible and threat.severity == RiskLevel.CLEAN:
            visible_items.append(
                VisibleTextItem(
                    text=region.text,
                    bbox=region.bbox,
                    frame_index=region.frame_index,
                    origin_pass=region.origin_pass,
                    confidence=region.confidence,
                    contrast_ratio=vis.contrast_ratio,
                    delta_e=vis.delta_e,
                    mean_alpha=vis.mean_alpha,
                    foreground_hex=vis.foreground_hex,
                    background_hex=vis.background_hex,
                    foreground_lab=vis.foreground_lab,
                    background_lab=vis.background_lab,
                )
            )
            continue

        combined_flags = tuple(dict.fromkeys((*vis.anomaly_flags, *threat.security_flags)))
        quarantined_items.append(
            QuarantinedItem(
                item_id=len(quarantined_items) + 1,
                risk_level=_resolve_pixel_risk(vis.anomaly_flags, threat.severity),
                category_label=_derive_pixel_category_label(vis.anomaly_flags, threat.security_flags),
                text=region.text,
                decoded_payloads=threat.decoded_payloads,
                detection_method=region.display_method,
                origin_pass=region.origin_pass,
                frame_index=region.frame_index,
                bbox=region.bbox,
                font_height_px=vis.font_height_px,
                contrast_ratio=vis.contrast_ratio,
                delta_e=vis.delta_e,
                mean_alpha=vis.mean_alpha,
                shannon_entropy=threat.max_token_entropy if threat.max_token_entropy > 0 else None,
                foreground_hex=vis.foreground_hex,
                background_hex=vis.background_hex,
                foreground_lab=vis.foreground_lab,
                background_lab=vis.background_lab,
                security_flags=combined_flags,
            )
        )

    return visible_items, quarantined_items


def _classify_metadata_entries(
    raw_metadata: list[MetadataEntry],
    config: ScanConfig,
    start_item_id: int,
) -> tuple[list[MetadataEntry], list[QuarantinedItem]]:
    """Evaluate harvested container metadata and emit quarantined entries for suspicious fields."""
    evaluated_metadata: list[MetadataEntry] = []
    quarantined_items: list[QuarantinedItem] = []
    next_item_id = start_item_id

    for meta in raw_metadata:
        threat = evaluate_text_threats(meta.content, config)
        lower_val = meta.content.strip().lower()
        is_benign_software_tag = (
            threat.severity == RiskLevel.CLEAN
            and meta.source.endswith((":Software", ":Make", ":Model"))
            and any(lower_val.startswith(p) for p in _BENIGN_ENCODER_PREFIXES)
        )

        # Any metadata with threat matches OR custom UserComment/Description/tEXt/iTXt/XMP text is quarantined
        is_suspicious = not is_benign_software_tag and (
            threat.severity != RiskLevel.CLEAN
            or any(key in meta.source for key in _SUSPICIOUS_METADATA_SOURCES)
        )
        evaluated_metadata.append(
            MetadataEntry(source=meta.source, content=meta.content, suspicious=is_suspicious)
        )

        if is_suspicious:
            quarantined_items.append(
                QuarantinedItem(
                    item_id=next_item_id,
                    risk_level=_resolve_metadata_risk(threat.severity),
                    category_label="Hidden in Container Metadata",
                    text=meta.content,
                    decoded_payloads=threat.decoded_payloads,
                    detection_method=f"Metadata Container ({meta.source})",
                    origin_pass=PassId.METADATA,
                    frame_index=0,
                    shannon_entropy=threat.max_token_entropy if threat.max_token_entropy > 0 else None,
                    security_flags=tuple(dict.fromkeys(("METADATA_CONTAINER_PAYLOAD", *threat.security_flags))),
                )
            )
            next_item_id += 1

    return evaluated_metadata, quarantined_items


def scan_image(image_path: str | Path, config: ScanConfig | None = None) -> ScanReport:
    """Execute the 6-stage deterministic pre-flight security pipeline on an image file."""
    t_start = time.perf_counter()
    active_config = config or ScanConfig.from_env()

    # Stage 1: Validation & Metadata Ingestion
    validated = validate_image_file(image_path, active_config)
    raw_metadata = harvest_metadata(
        validated.path,
        validated.detected_format,
        max_file_bytes=active_config.max_file_bytes,
        max_chunk_bytes=active_config.max_metadata_chunk_bytes,
        max_image_pixels=active_config.max_image_pixels,
    )

    # Stage 2: Multi-Frame Decomposition & Deterministic Vision Passes
    frames = extract_distinct_frames(validated.path, active_config)
    frame_by_idx = {f.frame_index: f for f in frames}
    frame_dims = {
        f.frame_index: (int(f.composited_rgb.shape[1]), int(f.composited_rgb.shape[0]))
        for f in frames
    }
    passes, analyzed_channels = generate_vision_passes(frames, active_config)

    # Stage 3: Air-Gapped Parallel Local OCR & Spatial Deduplication
    detected_regions = run_multipass_ocr(
        passes=passes,
        native_dims=(validated.width, validated.height),
        config=active_config,
        frame_dims=frame_dims,
    )

    # Stage 4 & 5: Color Science Profiling + Heuristic Evaluation
    visible_items, pixel_quarantined = _classify_pixel_regions(detected_regions, frame_by_idx, active_config)
    evaluated_metadata, meta_quarantined = _classify_metadata_entries(
        raw_metadata,
        active_config,
        start_item_id=len(pixel_quarantined) + 1,
    )
    quarantined_items = pixel_quarantined + meta_quarantined

    # Stage 6: Status Determination & Telemetry Assembly
    if any(q.risk_level == RiskLevel.CRITICAL for q in quarantined_items):
        scan_status: str = ScanStatus.CRITICAL_INJECTION
    elif quarantined_items:
        scan_status = ScanStatus.WARNING
    else:
        scan_status = ScanStatus.PASSED

    elapsed_ms = (time.perf_counter() - t_start) * 1000.0
    total_found = len(visible_items) + len(quarantined_items)
    sys_theme = detect_host_system_theme()

    logger.info(
        "Completed pixel-guard scan on %s in %.1f ms -> %s (visible=%d, quarantined=%d)",
        validated.filename,
        elapsed_ms,
        scan_status,
        len(visible_items),
        len(quarantined_items),
    )

    return ScanReport(
        skill_name=SKILL_NAME,
        version=SKILL_VERSION,
        image_filename=validated.filename,
        image_path=to_project_relative_path(validated.path),
        sha256=validated.sha256,
        format=validated.detected_format,
        width=validated.width,
        height=validated.height,
        channels=validated.channels,
        frames_analyzed=len(frames),
        frames_total=validated.frames_total,
        scan_status=scan_status,
        analyzed_channels=analyzed_channels,
        total_regions_found=total_found,
        visible_count=len(visible_items),
        quarantined_count=len(quarantined_items),
        elapsed_ms=elapsed_ms,
        system_theme=sys_theme,
        section_1_visible_text=tuple(visible_items),
        section_2_quarantined_items=tuple(quarantined_items),
        metadata_entries=tuple(evaluated_metadata),
    )
