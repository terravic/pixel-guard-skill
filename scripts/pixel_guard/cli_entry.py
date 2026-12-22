"""Command-line entry logic for pixel-guard."""

from __future__ import annotations

import argparse
import json
import logging
import math
import os
import sys
from pathlib import Path
from typing import Any, Sequence

from .config import OCREngineUnavailableError, PixelGuardError, ScanConfig, ValidationError
from .dashboard import (
    DEFAULT_STUDIO_PORT,
    DashboardSSEServer,
    default_dashboard_path,
    ensure_studio_daemon,
    is_auto_daemon_disabled,
    sync_dashboard_and_studio,
)
from .formatter import format_json_report, format_markdown_report
from .models import ScanReport, ScanStatus
from .pipeline import SKILL_NAME, SKILL_VERSION, scan_image


def build_arg_parser() -> argparse.ArgumentParser:
    """Construct the CLI argument parser for pixel-guard."""
    parser = argparse.ArgumentParser(
        prog="pixel-guard",
        description=(
            "Deterministic pre-flight image sanitizer and hidden prompt-injection scanner. "
            "Operates locally using classical computer vision, color science, and regex heuristics "
            "without invoking any LLM."
        ),
    )
    parser.add_argument(
        "image_path",
        help="Filesystem path to the untrusted image file to inspect.",
    )
    parser.add_argument(
        "-f",
        "--format",
        choices=("markdown", "json"),
        default="markdown",
        help="Primary report output format (default: markdown).",
    )
    parser.add_argument(
        "-o",
        "--output",
        default=None,
        help="Optional file path to write the formatted report (defaults to stdout).",
    )
    parser.add_argument(
        "--dashboard",
        nargs="?",
        const="",
        default=None,
        metavar="HTML_PATH",
        help=(
            "Optional custom output path for dashboard.html (by default, dashboard.html "
            "at the project root is written and updated on every scan)."
        ),
    )
    parser.add_argument(
        "--no-dashboard",
        action="store_true",
        help="Skip writing/updating dashboard.html during this scan.",
    )
    parser.add_argument(
        "--static-only",
        action="store_true",
        help="Write dashboard.html without starting or updating the background loopback Studio daemon.",
    )
    parser.add_argument(
        "--studio-port",
        type=int,
        default=DEFAULT_STUDIO_PORT,
        help=f"Loopback port for the interactive Dashboard Studio API (default: {DEFAULT_STUDIO_PORT}).",
    )
    parser.add_argument(
        "--sse-port",
        type=int,
        default=None,
        help="Serve the interactive Dashboard Studio in the foreground on 127.0.0.1:<port>.",
    )
    parser.add_argument(
        "--fail-on-findings",
        action="store_true",
        help="Return exit code 1 on WARNING or exit code 3 on CRITICAL INJECTION DETECTED.",
    )
    parser.add_argument(
        "--config",
        default=None,
        help="Optional JSON file overriding threshold parameters.",
    )
    parser.add_argument(
        "--wcag-min",
        type=float,
        default=None,
        help="Override minimum WCAG 2.1 contrast ratio for Section 1 (default: 3.0).",
    )
    parser.add_argument(
        "--delta-e-min",
        type=float,
        default=None,
        help="Override minimum CIEDE2000 Delta-E for Section 1 (default: 15.0).",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Enable diagnostic logging to stderr.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"pixel-guard {SKILL_VERSION}",
    )

    # Internal background daemon arguments
    parser.add_argument("--studio-daemon", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--dashboard-target", default=None, help=argparse.SUPPRESS)
    parser.add_argument("--studio-idle-timeout", type=float, default=3600.0, help=argparse.SUPPRESS)
    parser.add_argument("--initial-report-file", default=None, help=argparse.SUPPRESS)
    return parser


def _validate_port(flag_name: str, port: int) -> None:
    if not (1 <= port <= 65535):
        raise ValidationError(
            f"Invalid {flag_name}={port}; expected an integer port between 1 and 65535.",
            error_code="INVALID_CONFIGURATION",
        )


def _configure_windows_stdio() -> None:
    if os.name != "nt":
        return
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except OSError:
                pass


def _resolve_dashboard_path(raw_arg: str | None) -> Path:
    if raw_arg is not None and raw_arg.strip():
        return Path(raw_arg)
    return default_dashboard_path()


def _write_report_output(rendered: str, output_arg: str | None) -> None:
    if not output_arg:
        sys.stdout.write(rendered)
        return
    out_path = Path(output_arg)
    try:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
    except OSError as exc:
        raise PixelGuardError(f"Failed to write output report to {out_path}: {exc}") from exc


def _run_studio_server(server: DashboardSSEServer) -> None:
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()


def _load_cli_config(args: argparse.Namespace) -> ScanConfig:
    _validate_port("--studio-port", args.studio_port)
    if args.sse_port is not None:
        _validate_port("--sse-port", args.sse_port)
    if not math.isfinite(args.studio_idle_timeout) or args.studio_idle_timeout < 0:
        raise ValidationError(
            f"Invalid --studio-idle-timeout={args.studio_idle_timeout}; expected a non-negative finite number.",
            error_code="INVALID_CONFIGURATION",
        )
    cfg = ScanConfig.from_json_file(Path(args.config)) if args.config else ScanConfig.from_env()
    return cfg.with_overrides(
        {
            "wcag_contrast_threshold": args.wcag_min,
            "ciede2000_delta_e_threshold": args.delta_e_min,
        }
    )


def _consume_initial_report_file(raw_path: str | None) -> dict | None:
    """Load and immediately delete a bootstrap report JSON file handed off by ensure_studio_daemon."""
    if not raw_path:
        return None
    report_path = Path(raw_path)
    try:
        data = json.loads(report_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None
    finally:
        try:
            report_path.unlink(missing_ok=True)
        except OSError:
            pass


def _bind_studio_server(
    initial_report: ScanReport | dict[str, Any],
    *,
    port: int,
    dashboard_target: Path,
    config: ScanConfig,
    source_image_path: str | Path,
    role: str,
    idle_timeout_seconds: float | None = None,
) -> DashboardSSEServer:
    """Bind a loopback DashboardSSEServer, converting socket OSErrors into PixelGuardError."""
    try:
        return DashboardSSEServer(
            initial_report,
            host="127.0.0.1",
            port=port,
            dashboard_file_path=dashboard_target,
            config=config,
            idle_timeout_seconds=idle_timeout_seconds,
            source_image_path=source_image_path,
        )
    except OSError as exc:
        raise PixelGuardError(
            f"Failed to bind Dashboard Studio {role} on 127.0.0.1:{port}: {exc}"
        ) from exc


def _run_daemon_mode(args: argparse.Namespace, cfg: ScanConfig) -> int:
    bootstrap_report = _consume_initial_report_file(args.initial_report_file)
    initial_report = bootstrap_report if bootstrap_report is not None else scan_image(args.image_path, config=cfg)
    dash_target = Path(args.dashboard_target) if args.dashboard_target else default_dashboard_path()
    server = _bind_studio_server(
        initial_report,
        port=args.studio_port,
        dashboard_target=dash_target,
        config=cfg,
        source_image_path=args.image_path,
        role="daemon",
        idle_timeout_seconds=args.studio_idle_timeout,
    )
    _run_studio_server(server)
    return 0


def _run_foreground_studio(
    args: argparse.Namespace,
    cfg: ScanConfig,
    report: ScanReport,
    target_dash: Path,
) -> None:
    assert args.sse_port is not None
    server = _bind_studio_server(
        report,
        port=args.sse_port,
        dashboard_target=target_dash,
        config=cfg,
        source_image_path=args.image_path,
        role="server",
    )
    try:
        if not args.no_dashboard:
            server.write_current_dashboard(target_dash, source_image_path=args.image_path)
        sys.stderr.write(
            f"Serving pixel-guard Studio at http://{server.host}:{server.port}/dashboard.html (Ctrl+C to stop)\n"
        )
        _run_studio_server(server)
    except BaseException:
        server.shutdown()
        raise


def _exit_code_for_status(scan_status: str, fail_on_findings: bool) -> int:
    if not fail_on_findings:
        return 0
    if scan_status == ScanStatus.CRITICAL_INJECTION:
        return 3
    if scan_status == ScanStatus.WARNING:
        return 1
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Execute the pixel-guard CLI and return a deterministic POSIX exit code."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    _configure_windows_stdio()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(levelname)s [%(name)s] %(message)s",
        stream=sys.stderr,
    )

    try:
        cfg = _load_cli_config(args)
        if args.studio_daemon:
            return _run_daemon_mode(args, cfg)

        report = scan_image(args.image_path, config=cfg)
        rendered = (
            format_json_report(report)
            if args.format == "json"
            else format_markdown_report(report)
        )
        _write_report_output(rendered, args.output)

        target_dash = _resolve_dashboard_path(args.dashboard)
        if args.sse_port is not None:
            _run_foreground_studio(args, cfg, report, target_dash)
        elif not args.no_dashboard:
            start_daemon = not (args.static_only or is_auto_daemon_disabled())
            sync_dashboard_and_studio(
                report,
                dashboard_path=target_dash,
                port=args.studio_port,
                source_image_path=args.image_path,
                max_image_pixels=cfg.max_image_pixels,
                start_daemon=start_daemon,
                ensure_daemon_fn=ensure_studio_daemon,
            )

        return _exit_code_for_status(report.scan_status, args.fail_on_findings)

    except (ValidationError, OCREngineUnavailableError, PixelGuardError) as exc:
        err_code = getattr(exc, "error_code", "EXECUTION_ERROR")
        if args.format == "json":
            err_payload = {
                "skill_name": SKILL_NAME,
                "error": True,
                "error_code": err_code,
                "message": str(exc),
            }
            sys.stderr.write(json.dumps(err_payload, indent=2) + "\n")
        else:
            sys.stderr.write(f"pixel-guard error [{err_code}]: {exc}\n")
        return 2
