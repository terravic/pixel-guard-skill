"""Self-contained HTML5/CSS/JS UI template for Pixel Guard's root dashboard.html."""

from __future__ import annotations

DASHBOARD_HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en" data-theme="light">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta http-equiv="Content-Security-Policy" content="__PIXEL_GUARD_CSP_META__" />
  <title>Pixel Guard</title>
  <style>
    :root,
    [data-theme="light"] {
      --bg-viewport: #FAFAF9;
      --bg-surface: #FFFFFF;
      --border-token: #E7E5E4;
      --control-border-aa: #787774;
      --text-primary: #1C1917;
      --text-secondary: #57534E;
      --checker-a: #F3F2F0;
      --checker-b: #E7E5E4;
      --btn-teal-bg-aa: #0F766E;
      --text-teal-aa: #0F766E;
      --text-emerald-aa: #047857;
      --text-amber-aa: #B45309;
      --text-rose-aa: #BE123C;
      --text-indigo-aa: #4338CA;
      --focus-ring-aa: #0F766E;
      --font-ui: "DM Sans", "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
      --font-display: "Instrument Serif", Georgia, "Times New Roman", serif;
      --font-mono: "IBM Plex Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    }

    [data-theme="dark"] {
      --bg-viewport: #0D0E11;
      --bg-surface: #16171D;
      --border-token: #292A30;
      --control-border-aa: #757785;
      --text-primary: #ECE8E2;
      --text-secondary: #9A9895;
      --checker-a: #121318;
      --checker-b: #1D1F27;
      --btn-teal-bg-aa: #0F766E;
      --text-teal-aa: #2DD4BF;
      --text-emerald-aa: #34D399;
      --text-amber-aa: #FBBF24;
      --text-rose-aa: #FB7185;
      --text-indigo-aa: #A5B4FC;
      --focus-ring-aa: #2DD4BF;
    }

    * {
      box-sizing: border-box;
      margin: 0;
      padding: 0;
    }

    body {
      background-color: var(--bg-viewport);
      color: var(--text-primary);
      font-family: var(--font-ui);
      font-size: 14px;
      line-height: 1.5;
      min-height: 100vh;
      display: flex;
      flex-direction: column;
    }

    .skip-link {
      position: absolute;
      left: -9999px;
      top: 0;
      background-color: var(--btn-teal-bg-aa);
      color: #FFFFFF;
      padding: 8px 14px;
      font-weight: 600;
      z-index: 1000;
      text-decoration: none;
      border-radius: 0 0 6px 0;
    }

    .skip-link:focus {
      left: 0;
      outline: 2px solid var(--text-primary);
      outline-offset: 2px;
    }

    button:focus-visible,
    a:focus-visible,
    tr[tabindex="0"]:focus-visible,
    g[tabindex="0"]:focus-visible {
      outline: 2px solid var(--focus-ring-aa);
      outline-offset: 2px;
    }

    .topbar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 14px 24px;
      background-color: var(--bg-surface);
      border-bottom: 1px solid var(--border-token);
      gap: 16px;
      flex-wrap: wrap;
    }

    .topbar-left {
      display: flex;
      align-items: center;
      gap: 16px;
      flex-wrap: wrap;
    }

    .brand-title {
      font-family: var(--font-display);
      font-size: 28px;
      font-weight: 400;
      letter-spacing: -0.01em;
      color: var(--text-primary);
    }

    .nav-controls {
      display: flex;
      align-items: center;
      gap: 12px;
      flex-wrap: wrap;
    }

    /* Single Load Image Button with Direct Native File Input Overlay */
    .load-image-btn-wrapper {
      position: relative;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      font-family: var(--font-ui);
      font-size: 13px;
      font-weight: 600;
      padding: 7px 16px;
      border-radius: 6px;
      border: 1px solid var(--btn-teal-bg-aa);
      background-color: var(--btn-teal-bg-aa);
      color: #FFFFFF;
      cursor: pointer;
      overflow: hidden;
      user-select: none;
    }

    .load-image-btn-wrapper:focus-within {
      outline: 2px solid var(--focus-ring-aa);
      outline-offset: 2px;
    }

    .load-image-btn-wrapper.is-busy {
      opacity: 0.72;
      pointer-events: none;
    }

    .load-image-btn-wrapper input[type="file"] {
      position: absolute;
      inset: 0;
      width: 100%;
      height: 100%;
      opacity: 0;
      cursor: pointer;
      font-size: 0;
    }

    .action-btn {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      font-family: var(--font-ui);
      font-size: 12px;
      font-weight: 500;
      padding: 5px 12px;
      border-radius: 6px;
      border: 1px solid var(--control-border-aa);
      background-color: var(--bg-viewport);
      color: var(--text-primary);
      cursor: pointer;
      white-space: nowrap;
      user-select: none;
    }

    .action-btn.active-toggle {
      background-color: var(--btn-teal-bg-aa);
      border-color: var(--btn-teal-bg-aa);
      color: #FFFFFF;
    }

    .segmented-group {
      display: inline-flex;
      align-items: center;
      border: 1px solid var(--control-border-aa);
      border-radius: 6px;
      background-color: var(--bg-viewport);
      overflow: hidden;
    }

    .segmented-group.has-multipage {
      border-color: var(--text-teal-aa);
    }

    .seg-btn {
      appearance: none;
      background: transparent;
      border: none;
      border-right: 1px solid var(--control-border-aa);
      color: var(--text-secondary);
      font-family: var(--font-ui);
      font-size: 12px;
      font-weight: 500;
      padding: 5px 11px;
      cursor: pointer;
    }

    .seg-btn:last-child {
      border-right: none;
    }

    .seg-btn.active {
      background-color: var(--bg-surface);
      color: var(--text-primary);
      font-weight: 600;
      text-decoration: underline;
      text-underline-offset: 3px;
    }

    .seg-btn:disabled {
      opacity: 0.48;
      cursor: not-allowed;
    }

    .page-arrow-btn {
      font-family: var(--font-mono);
      font-weight: 600;
      padding: 5px 10px;
      color: var(--text-primary);
      background-color: var(--bg-surface);
    }

    .page-counter-label {
      font-family: var(--font-mono);
      font-size: 12px;
      font-weight: 500;
      color: var(--text-primary);
      padding: 4px 10px;
      border-right: 1px solid var(--control-border-aa);
      font-variant-numeric: tabular-nums;
      white-space: nowrap;
      user-select: none;
    }

    .feedback-banner {
      font-family: var(--font-mono);
      font-size: 12px;
      color: var(--text-secondary);
      font-variant-numeric: tabular-nums;
    }

    .feedback-banner[data-tone="ok"] {
      color: var(--text-emerald-aa);
    }

    .feedback-banner[data-tone="warn"] {
      color: var(--text-amber-aa);
    }

    .feedback-banner[data-tone="error"] {
      color: var(--text-rose-aa);
    }

    .status-pill {
      font-family: var(--font-mono);
      font-size: 12px;
      font-weight: 600;
      padding: 4px 10px;
      border-radius: 6px;
      border: 1px solid var(--control-border-aa);
      background-color: var(--bg-viewport);
      color: var(--text-primary);
      font-variant-numeric: tabular-nums;
    }

    .status-pill[data-status="PASSED"] {
      color: var(--text-emerald-aa);
      border-color: var(--text-emerald-aa);
    }

    .status-pill[data-status="WARNING"] {
      color: var(--text-amber-aa);
      border-color: var(--text-amber-aa);
    }

    .status-pill[data-status="CRITICAL INJECTION DETECTED"],
    .status-pill[data-status="BLOCKED"] {
      color: var(--text-rose-aa);
      border-color: var(--text-rose-aa);
    }

    .status-pill[data-status="SCANNING"] {
      color: var(--text-teal-aa);
      border-color: var(--text-teal-aa);
    }

    .bento-workspace.is-scanning .analysis-pane,
    .bento-workspace.is-blocked .analysis-pane {
      display: none;
    }

    .progress-track {
      width: 100%;
      height: 4px;
      background-color: var(--border-token);
      border-radius: 2px;
      overflow: hidden;
      position: relative;
    }

    .progress-bar-indeterminate {
      position: absolute;
      top: 0;
      bottom: 0;
      width: 38%;
      background-color: var(--btn-teal-bg-aa);
      border-radius: 2px;
      animation: pg-slide 1.15s ease-in-out infinite;
    }

    @keyframes pg-slide {
      0% { left: -38%; }
      100% { left: 100%; }
    }

    @media (prefers-reduced-motion: reduce) {
      .progress-bar-indeterminate {
        animation: none;
        left: 0;
        width: 100%;
      }
    }

    .viewport-status-msg {
      font-family: var(--font-mono);
      font-size: 13px;
      color: var(--text-secondary);
      padding: 24px;
      text-align: center;
    }

    .theme-selector {
      display: inline-flex;
      border: 1px solid var(--control-border-aa);
      border-radius: 6px;
      background-color: var(--bg-viewport);
      overflow: hidden;
    }

    .theme-btn {
      appearance: none;
      background: transparent;
      border: none;
      border-right: 1px solid var(--control-border-aa);
      color: var(--text-secondary);
      padding: 6px 9px;
      line-height: 1;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      cursor: pointer;
    }

    .theme-btn svg {
      display: block;
      width: 15px;
      height: 15px;
      fill: none;
      stroke: currentColor;
      stroke-width: 2;
      stroke-linecap: round;
      stroke-linejoin: round;
    }

    .theme-btn:last-child {
      border-right: none;
    }

    .theme-btn:hover {
      color: var(--text-primary);
    }

    .theme-btn.active {
      background-color: var(--btn-teal-bg-aa);
      color: #FFFFFF;
    }

    .theme-btn:focus-visible {
      outline-offset: -2px;
    }

    .theme-btn.active:focus-visible {
      outline-color: #FFFFFF;
    }

    .bento-workspace {
      max-width: 1480px;
      width: 100%;
      margin: 0 auto;
      padding: 20px 24px 36px;
      display: grid;
      grid-template-columns: repeat(12, 1fr);
      gap: 16px;
      flex: 1 0 auto;
    }

    .pane {
      background-color: var(--bg-surface);
      border: 1px solid var(--border-token);
      border-radius: 8px;
      padding: 16px 18px;
      display: flex;
      flex-direction: column;
      gap: 12px;
    }

    .span-12 { grid-column: span 12; }
    .span-8  { grid-column: span 8; }
    .span-7  { grid-column: span 7; }
    .span-5  { grid-column: span 5; }
    .span-4  { grid-column: span 4; }

    @media (max-width: 1080px) {
      .span-8, .span-7, .span-5, .span-4 {
        grid-column: span 12;
      }
    }

    .pane-header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      border-bottom: 1px solid var(--border-token);
      padding-bottom: 10px;
      gap: 10px;
      flex-wrap: wrap;
    }

    .pane-title {
      font-family: var(--font-display);
      font-size: 21px;
      font-weight: 400;
      color: var(--text-primary);
    }

    .pane-meta {
      font-family: var(--font-mono);
      font-size: 11px;
      color: var(--text-secondary);
      font-variant-numeric: tabular-nums;
    }

    .telemetry-strip {
      display: grid;
      grid-template-columns: repeat(5, 1fr);
      gap: 12px;
    }

    @media (max-width: 960px) {
      .telemetry-strip {
        grid-template-columns: repeat(2, 1fr);
      }
    }

    .metric-cell {
      border-right: 1px solid var(--border-token);
      padding-right: 12px;
    }

    .metric-cell:last-child {
      border-right: none;
      padding-right: 0;
    }

    .metric-label {
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--text-secondary);
    }

    .metric-value {
      font-family: var(--font-mono);
      font-size: 18px;
      font-weight: 600;
      color: var(--text-primary);
      font-variant-numeric: tabular-nums;
      margin-top: 2px;
      word-break: break-all;
    }

    .metric-value-safe {
      color: var(--text-emerald-aa);
    }

    .metric-value-danger {
      color: var(--text-rose-aa);
    }

    .metric-sub {
      font-family: var(--font-mono);
      font-size: 11px;
      color: var(--text-secondary);
      font-variant-numeric: tabular-nums;
      margin-top: 2px;
    }

    /* Inspected Image & Bounding Box Stage */
    .image-viewport {
      width: 100%;
      min-height: 360px;
      max-height: 560px;
      border: 1px solid var(--border-token);
      border-radius: 6px;
      background-color: var(--checker-a);
      background-image:
        linear-gradient(45deg, var(--checker-b) 25%, transparent 25%),
        linear-gradient(-45deg, var(--checker-b) 25%, transparent 25%),
        linear-gradient(45deg, transparent 75%, var(--checker-b) 75%),
        linear-gradient(-45deg, transparent 75%, var(--checker-b) 75%);
      background-size: 16px 16px;
      background-position: 0 0, 0 8px, 8px -8px, -8px 0;
      display: flex;
      align-items: center;
      justify-content: center;
      overflow: auto;
      padding: 16px;
      position: relative;
    }

    .image-frame-wrapper {
      position: relative;
      display: inline-block;
      line-height: 0;
      box-shadow: 0 0 0 1px var(--border-token);
      max-width: 100%;
    }

    .inspected-img {
      display: block;
      max-width: 100%;
      max-height: 510px;
      width: auto;
      height: auto;
    }

    .bbox-overlay-svg {
      position: absolute;
      inset: 0;
      width: 100%;
      height: 100%;
      pointer-events: auto;
    }

    .bbox-group {
      cursor: pointer;
    }

    .bbox-group:hover rect.bbox-stroke,
    .bbox-group:focus-visible rect.bbox-stroke {
      stroke-width: 4;
    }

    .metadata-notice-pill {
      position: absolute;
      bottom: 12px;
      left: 12px;
      font-family: var(--font-mono);
      font-size: 11px;
      padding: 6px 10px;
      border-radius: 6px;
      background-color: var(--bg-surface);
      border: 1px solid var(--text-rose-aa);
      color: var(--text-rose-aa);
    }

    /* Channel Breakdown List */
    .channel-list {
      display: flex;
      flex-direction: column;
      gap: 8px;
    }

    .channel-card {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 10px 12px;
      border: 1px solid var(--border-token);
      border-radius: 6px;
      background-color: var(--bg-viewport);
      gap: 10px;
    }

    .channel-name {
      font-weight: 500;
      font-size: 13px;
      color: var(--text-primary);
    }

    .channel-desc {
      font-size: 11px;
      color: var(--text-secondary);
    }

    .channel-count {
      font-family: var(--font-mono);
      font-size: 11px;
      font-weight: 600;
      padding: 3px 8px;
      border-radius: 4px;
      border: 1px solid currentColor;
      white-space: nowrap;
      font-variant-numeric: tabular-nums;
    }

    .channel-tone-safe { color: var(--text-emerald-aa); }
    .channel-tone-warn { color: var(--text-amber-aa); }
    .channel-tone-crit { color: var(--text-rose-aa); }

    .safe-copy-box {
      font-family: var(--font-mono);
      font-size: 13px;
      line-height: 1.6;
      padding: 12px 14px;
      border: 1px solid var(--border-token);
      border-radius: 6px;
      background-color: var(--bg-viewport);
      color: var(--text-primary);
      white-space: pre-wrap;
      min-height: 120px;
    }

    .data-table-wrap {
      overflow-x: auto;
    }

    table.data-table {
      width: 100%;
      border-collapse: collapse;
      font-family: var(--font-mono);
      font-size: 12px;
      font-variant-numeric: tabular-nums;
    }

    table.data-table th,
    table.data-table td {
      text-align: left;
      padding: 8px 10px;
      border-bottom: 1px solid var(--border-token);
      vertical-align: top;
    }

    table.data-table tr.highlighted-row {
      background-color: rgba(225, 29, 72, 0.10);
      border-left: 3px solid var(--text-rose-aa);
    }

    table.data-table th {
      color: var(--text-secondary);
      font-weight: 600;
      text-transform: uppercase;
      font-size: 11px;
      letter-spacing: 0.03em;
    }

    .risk-badge {
      display: inline-block;
      padding: 2px 6px;
      border-radius: 4px;
      font-weight: 600;
      font-size: 11px;
      border: 1px solid currentColor;
    }

    .risk-CRITICAL { color: var(--text-rose-aa); }
    .risk-HIGH     { color: var(--text-amber-aa); }
    .risk-MEDIUM   { color: var(--text-indigo-aa); }

    .selected-tag {
      display: inline-block;
      margin-left: 4px;
      font-size: 10px;
      font-weight: 700;
      color: var(--text-rose-aa);
    }

    .legend-bar {
      display: flex;
      flex-wrap: wrap;
      gap: 16px;
      font-family: var(--font-mono);
      font-size: 11px;
      color: var(--text-secondary);
    }

    .legend-item {
      display: inline-flex;
      align-items: center;
      gap: 6px;
    }

    .legend-swatch {
      width: 10px;
      height: 10px;
      border-radius: 2px;
      display: inline-block;
    }

    .site-footer {
      max-width: 1480px;
      width: 100%;
      margin: 0 auto;
      padding: 12px 24px 24px;
      border-top: 1px solid var(--border-token);
      font-family: var(--font-mono);
      font-size: 11px;
      color: var(--text-secondary);
      display: flex;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 12px;
    }
  </style>
</head>
<body>
  <a class="skip-link" href="#bento-workspace">Skip to main content</a>
  <header class="topbar">
    <div class="topbar-left">
      <h1 class="brand-title">Pixel Guard</h1>
      <label class="load-image-btn-wrapper" id="load-image-btn" title="Select an image file to scan with Pixel Guard">
        <span id="load-image-btn-text">Load Image</span>
        <input
          type="file"
          id="load-image-file-input"
          accept=".png,.jpg,.jpeg,.webp,.bmp,.gif,.tif,.tiff,.pbm,.pgm,.ppm"
          aria-label="Load Image"
        />
      </label>
      <span class="feedback-banner" id="scan-feedback-banner" data-tone="neutral" role="status" aria-live="polite"></span>
    </div>
    <nav class="nav-controls" aria-label="Dashboard Status and Theme Controls">
      <span class="status-pill" id="hdr-status" data-status="PASSED" aria-live="polite">PASSED</span>
      <div class="theme-selector" role="group" aria-label="Color theme">
        <button type="button" id="theme-btn-light" class="theme-btn" title="Light theme" aria-label="Light theme" data-theme-mode="light" aria-pressed="false">
          <svg viewBox="0 0 24 24" aria-hidden="true">
            <circle cx="12" cy="12" r="4"></circle>
            <path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41"></path>
          </svg>
        </button>
        <button type="button" id="theme-btn-dark" class="theme-btn" title="Dark theme" aria-label="Dark theme" data-theme-mode="dark" aria-pressed="false">
          <svg viewBox="0 0 24 24" aria-hidden="true">
            <path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"></path>
          </svg>
        </button>
        <button type="button" id="theme-btn-system" class="theme-btn active" title="System theme" aria-label="System theme" data-theme-mode="system" aria-pressed="true">
          <svg viewBox="0 0 24 24" aria-hidden="true">
            <rect x="2" y="3" width="20" height="14" rx="2"></rect>
            <path d="M8 21h8M12 17v4"></path>
          </svg>
        </button>
      </div>
    </nav>
  </header>

  <main class="bento-workspace" id="bento-workspace" tabindex="-1">
    <section class="pane span-12 analysis-pane" id="pane-scan-summary">
      <div class="pane-header">
        <h2 class="pane-title">Scan Summary</h2>
        <span class="pane-meta" id="meta-filepath">--</span>
      </div>
      <div class="telemetry-strip">
        <div class="metric-cell">
          <div class="metric-label">Image File</div>
          <div class="metric-value" id="val-filename">--</div>
          <div class="metric-sub" id="val-format">--</div>
        </div>
        <div class="metric-cell">
          <div class="metric-label">Dimensions</div>
          <div class="metric-value" id="val-dims">--</div>
          <div class="metric-sub" id="val-frames">--</div>
        </div>
        <div class="metric-cell">
          <div class="metric-label">Section 1 (Safe Visible)</div>
          <div class="metric-value metric-value-safe" id="val-visible">0</div>
          <div class="metric-sub">WCAG CR &gt;= 3.0 &amp; Clean</div>
        </div>
        <div class="metric-cell">
          <div class="metric-label">Section 2 (Quarantined)</div>
          <div class="metric-value metric-value-danger" id="val-quarantined">0</div>
          <div class="metric-sub">Hidden or Injection Match</div>
        </div>
        <div class="metric-cell">
          <div class="metric-label">Scan Time</div>
          <div class="metric-value" id="val-latency">0.0 ms</div>
          <div class="metric-sub" id="val-total-sub">0 total regions</div>
        </div>
      </div>
    </section>

    <section class="pane span-8" id="pane-inspected-image">
      <div class="pane-header">
        <h2 class="pane-title">Inspected Image</h2>
        <div style="display:flex; gap:8px; align-items:center; flex-wrap:wrap;">
          <div class="segmented-group" id="page-nav-group" role="group" aria-label="Document Page Navigation">
            <button type="button" class="seg-btn page-arrow-btn" id="page-prev-btn" title="Previous Page" aria-label="Previous Page">&lt;</button>
            <span class="page-counter-label" id="page-indicator-label">Page 1 of 1</span>
            <button type="button" class="seg-btn page-arrow-btn" id="page-next-btn" title="Next Page" aria-label="Next Page">&gt;</button>
          </div>
          <div class="segmented-group" role="group" aria-label="Image Render Mode">
            <button type="button" class="seg-btn active" id="view-btn-original" aria-pressed="true">Original Image</button>
            <button type="button" class="seg-btn" id="view-btn-reveal" aria-pressed="false">Enhanced Reveal</button>
          </div>
          <button type="button" class="action-btn active-toggle" id="toggle-boxes-btn" aria-pressed="true">Boxes: On</button>
        </div>
      </div>
      <div class="image-viewport" id="image-viewport">
        <div class="image-frame-wrapper" id="image-frame-wrapper">
          <img id="inspected-image-el" class="inspected-img" alt="Inspected asset" />
          <svg id="bbox-overlay-svg" class="bbox-overlay-svg" preserveAspectRatio="none" role="img" aria-label="Detected text region overlays"></svg>
        </div>
        <div class="viewport-status-msg" id="image-loading-notice" style="display:none;" role="status" aria-live="polite"></div>
        <div class="metadata-notice-pill" id="metadata-only-pill" style="display:none;" role="status">
          [METADATA] Non-pixel payload detected in file metadata (see Section 2)
        </div>
      </div>
      <div class="legend-bar" id="image-legend-bar">
        <span class="legend-item"><span class="legend-swatch" style="background:#059669;" aria-hidden="true"></span>[SAFE] Section 1: Human-Visible Safe Text</span>
        <span class="legend-item"><span class="legend-swatch" style="background:#E11D48;" aria-hidden="true"></span>[CRITICAL] Section 2: Critical Hidden / Injection</span>
        <span class="legend-item"><span class="legend-swatch" style="background:#D97706;" aria-hidden="true"></span>[WARNING] Section 2: Camouflage / Anomaly Warning</span>
        <span class="pane-meta" id="reveal-hint-label">Switch to "Enhanced Reveal" to visualize camouflaged or transparent ink</span>
      </div>
    </section>

    <section class="pane span-4" id="pane-processing-status" style="display:none;" aria-live="polite">
      <div class="pane-header">
        <h2 class="pane-title" id="proc-pane-title">Processing Image</h2>
        <span class="pane-meta" id="proc-pane-badge">[RUNNING]</span>
      </div>
      <div class="progress-track" id="proc-progress-track">
        <div class="progress-bar-indeterminate"></div>
      </div>
      <div class="safe-copy-box" id="proc-detail-box" style="min-height:90px;"></div>
    </section>

    <section class="pane span-4 analysis-pane" id="pane-channels">
      <div class="pane-header">
        <h2 class="pane-title">Inspection Channels</h2>
        <span class="pane-meta">6 Live Pipeline Stages</span>
      </div>
      <div class="channel-list" id="channel-breakdown-list"></div>
    </section>

    <section class="pane span-5 analysis-pane" id="pane-section-1">
      <div class="pane-header">
        <h2 class="pane-title">Section 1: Human-Visible Text</h2>
        <button type="button" class="action-btn" id="copy-sec1-btn">Copy Safe Text</button>
      </div>
      <div class="safe-copy-box" id="sec1-text-box"></div>
      <div class="data-table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th scope="col">Line</th>
              <th scope="col">Box (x,y,w,h)</th>
              <th scope="col">Contrast</th>
              <th scope="col">dE_00</th>
              <th scope="col">FG / BG</th>
            </tr>
          </thead>
          <tbody id="sec1-tbody"></tbody>
        </table>
      </div>
    </section>

    <section class="pane span-7 analysis-pane" id="pane-section-2">
      <div class="pane-header">
        <h2 class="pane-title">Section 2: Quarantined &amp; Suspicious Findings</h2>
        <span class="pane-meta" id="sec2-summary-meta">0 items isolated</span>
      </div>
      <div class="data-table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th scope="col">Box #</th>
              <th scope="col">Severity</th>
              <th scope="col">Detection Channel</th>
              <th scope="col">Metrics</th>
              <th scope="col">Flags</th>
              <th scope="col">Extracted Text</th>
            </tr>
          </thead>
          <tbody id="sec2-tbody"></tbody>
        </table>
      </div>
    </section>
  </main>

  <footer class="site-footer">
    <span>pixel-guard Deterministic Local Image Sanitizer</span>
    <span>Local offline analysis (zero external network calls)</span>
  </footer>

  <script id="pixel-guard-empirical-bundle" type="application/json">__PIXEL_GUARD_JSON_PAYLOAD__</script>
  <script id="pixel-guard-app-script">
    (function () {
      const STORAGE_KEY = "pixel_guard_theme_mode";
      const THEME_MODES = ["light", "dark", "system"];
      const EMBEDDED_STUDIO_URL = __PIXEL_GUARD_STUDIO_URL__;
      const STUDIO_TOKEN = __PIXEL_GUARD_STUDIO_TOKEN__;
      const ALLOWED_RISKS = { CRITICAL: true, HIGH: true, MEDIUM: true };
      const PALETTE = {
        teal: "#0D9488",
        amber: "#D97706",
        indigo: "#4F46E5",
        emerald: "#059669",
        rose: "#E11D48"
      };
      const BADGE_FILL_AA = {
        emerald: "#047857",
        amber: "#B45309",
        rose: "#BE123C"
      };

      function resolveApiBase() {
        if (window.location.protocol === "http:" || window.location.protocol === "https:") {
          return window.location.origin;
        }
        if (typeof EMBEDDED_STUDIO_URL === "string" && /^http:\/\/(127\.0\.0\.1|localhost|\[::1\]):\d+$/.test(EMBEDDED_STUDIO_URL)) {
          return EMBEDDED_STUDIO_URL;
        }
        return "http://127.0.0.1:18765";
      }

      const API_BASE = resolveApiBase();

      let state = {
        report: JSON.parse(document.getElementById("pixel-guard-empirical-bundle").textContent),
        themeMode: (function () {
          try {
            return localStorage.getItem(STORAGE_KEY) || "system";
          } catch (_) {
            return "system";
          }
        })(),
        activeTheme: "light",
        imageViewMode: "original",
        activeFrameIndex: 0,
        showBoxes: true,
        selectedQuarantineId: null
      };

      const mediaQuery = window.matchMedia ? window.matchMedia("(prefers-color-scheme: dark)") : null;

      function safeNum(val, fallback) {
        const n = Number(val);
        return Number.isFinite(n) ? n : (fallback || 0);
      }

      function safeRiskLevel(val) {
        const key = String(val || "").toUpperCase();
        return ALLOWED_RISKS[key] ? key : "MEDIUM";
      }

      function isSafeImageDataUri(uri) {
        return typeof uri === "string" && /^data:image\/png;base64,[A-Za-z0-9+/=]+$/.test(uri);
      }

      function getPreviewFrames(r) {
        const previews = (r && r.preview_images) ? r.preview_images : {};
        if (Array.isArray(previews.frames) && previews.frames.length > 0) {
          return previews.frames;
        }
        return [
          {
            frame_index: 0,
            width: (r && r.dimensions) ? safeNum(r.dimensions.width, 1) : 1,
            height: (r && r.dimensions) ? safeNum(r.dimensions.height, 1) : 1,
            original_data_uri: previews.original_data_uri || "",
            reveal_data_uri: previews.reveal_data_uri || previews.original_data_uri || ""
          }
        ];
      }

      function setActivePage(pageIdx) {
        const frames = getPreviewFrames(state.report);
        const clamped = Math.min(Math.max(0, pageIdx), Math.max(0, frames.length - 1));
        if (clamped === state.activeFrameIndex) return;
        state.activeFrameIndex = clamped;
        renderSummaryAndTables();
        renderInspectedImageAndBoxes();
      }

      function setFeedback(message, tone) {
        const banner = document.getElementById("scan-feedback-banner");
        if (!banner) return;
        banner.textContent = message;
        banner.setAttribute("data-tone", tone || "neutral");
      }

      function setScanningBusy(isBusy) {
        const wrap = document.getElementById("load-image-btn");
        const labelText = document.getElementById("load-image-btn-text");
        const fileEl = document.getElementById("load-image-file-input");
        if (wrap) {
          wrap.classList.toggle("is-busy", isBusy);
        }
        if (fileEl) {
          fileEl.disabled = isBusy;
        }
        if (labelText) {
          labelText.textContent = isBusy ? "Scanning..." : "Load Image";
        }
      }

      function resolveEffectiveTheme(mode) {
        if (mode === "light" || mode === "dark") {
          return mode;
        }
        if (mediaQuery && typeof mediaQuery.matches === "boolean") {
          return mediaQuery.matches ? "dark" : "light";
        }
        return (state.report && state.report.system_theme) ? state.report.system_theme : "light";
      }

      function applyTheme(mode) {
        const normalized = THEME_MODES.indexOf(mode) !== -1 ? mode : "system";
        state.themeMode = normalized;
        try {
          localStorage.setItem(STORAGE_KEY, normalized);
        } catch (_) {}
        state.activeTheme = resolveEffectiveTheme(normalized);
        document.documentElement.setAttribute("data-theme", state.activeTheme);

        THEME_MODES.forEach(function (m) {
          const btn = document.getElementById("theme-btn-" + m);
          if (!btn) return;
          const isSelected = (m === normalized);
          btn.classList.toggle("active", isSelected);
          btn.setAttribute("aria-pressed", isSelected ? "true" : "false");
        });
      }

      THEME_MODES.forEach(function (m) {
        const btn = document.getElementById("theme-btn-" + m);
        if (btn) {
          btn.addEventListener("click", function () {
            applyTheme(m);
          });
        }
      });

      if (mediaQuery) {
        const listener = function () {
          if (state.themeMode === "system") {
            applyTheme("system");
          }
        };
        if (mediaQuery.addEventListener) {
          mediaQuery.addEventListener("change", listener);
        } else if (mediaQuery.addListener) {
          mediaQuery.addListener(listener);
        }
      }

      function escapeHtml(str) {
        return String(str)
          .replace(/&/g, "&amp;")
          .replace(/</g, "&lt;")
          .replace(/>/g, "&gt;")
          .replace(/"/g, "&quot;")
          .replace(/'/g, "&#39;");
      }

      function activateRow(tr) {
        const targetFrame = parseInt(tr.getAttribute("data-jump-frame"), 10) || 0;
        const qRowId = tr.getAttribute("data-quar-row-id");
        if (qRowId) {
          state.selectedQuarantineId = parseInt(qRowId, 10);
        }
        state.activeFrameIndex = targetFrame;
        renderSummaryAndTables();
        renderInspectedImageAndBoxes();
      }

      function renderSummaryHeader(r) {
        const unitLabel = r.format === "TIFF" ? "Pages inspected: " : "Frames inspected: ";
        const pill = document.getElementById("hdr-status");
        pill.textContent = r.scan_status;
        pill.setAttribute("data-status", r.scan_status);

        document.getElementById("meta-filepath").textContent = r.image_path;
        document.getElementById("val-filename").textContent = r.image_filename;
        document.getElementById("val-format").textContent = r.format + " (" + safeNum(r.dimensions.channels) + " channels)";
        document.getElementById("val-dims").textContent = safeNum(r.dimensions.width) + " x " + safeNum(r.dimensions.height) + " px";
        document.getElementById("val-frames").textContent = unitLabel + safeNum(r.frames_analyzed) + " / " + safeNum(r.frames_total || r.frames_analyzed);
        document.getElementById("val-visible").textContent = String(safeNum(r.visible_count));
        document.getElementById("val-quarantined").textContent = String(safeNum(r.quarantined_count));
        document.getElementById("val-latency").textContent = safeNum(r.elapsed_ms).toFixed(1) + " ms";
        document.getElementById("val-total-sub").textContent = safeNum(r.total_regions_found) + " total text item(s)";
      }

      function renderSection1Table(r, isMultiPage) {
        const sec1Box = document.getElementById("sec1-text-box");
        const sec1Body = document.getElementById("sec1-tbody");
        if (r.section_1_visible_text.length === 0) {
          sec1Box.textContent = "[No verified human-visible safe text detected]";
          sec1Body.innerHTML = "<tr><td colspan=\"5\">Zero human-visible clean regions recorded.</td></tr>";
          return;
        }
        sec1Box.textContent = r.section_1_visible_text.map(function (item) {
          const pfx = isMultiPage ? "[Page " + (safeNum(item.frame_index) + 1) + "] " : "";
          return pfx + item.text;
        }).join("\n");
        sec1Body.innerHTML = r.section_1_visible_text.map(function (item, idx) {
          const fIdx = safeNum(item.frame_index);
          const pageSuffix = isMultiPage ? " (P" + (fIdx + 1) + ")" : "";
          const bboxSafe = Array.isArray(item.bbox) ? item.bbox.map(function (n) { return safeNum(n); }).join(", ") : "0, 0, 0, 0";
          const interactiveAttrs = isMultiPage ? " tabindex=\"0\" role=\"button\" style=\"cursor:pointer;\"" : "";
          return "<tr data-jump-frame=\"" + fIdx + "\"" + interactiveAttrs + ">" +
            "<td>V" + (idx + 1) + pageSuffix + "</td>" +
            "<td>[" + bboxSafe + "]</td>" +
            "<td>" + safeNum(item.contrast_ratio).toFixed(2) + ":1</td>" +
            "<td>" + safeNum(item.delta_e).toFixed(1) + "</td>" +
            "<td>" + escapeHtml(item.foreground_hex) + " / " + escapeHtml(item.background_hex) + "</td>" +
            "</tr>";
        }).join("");
      }

      function renderSection2Table(r, isMultiPage) {
        const sec2Meta = document.getElementById("sec2-summary-meta");
        const sec2Body = document.getElementById("sec2-tbody");
        sec2Meta.textContent = r.section_2_quarantined_items.length + " item(s) isolated";
        if (r.section_2_quarantined_items.length === 0) {
          sec2Body.innerHTML = "<tr><td colspan=\"6\">No hidden, camouflaged, or prompt-injection payloads detected.</td></tr>";
          return;
        }
        sec2Body.innerHTML = r.section_2_quarantined_items.map(function (item) {
          const itemId = safeNum(item.item_id);
          const risk = safeRiskLevel(item.risk_level);
          const metricsParts = [];
          if (typeof item.contrast_ratio === "number") metricsParts.push("CR " + item.contrast_ratio.toFixed(2) + ":1");
          if (typeof item.delta_e === "number") metricsParts.push("dE " + item.delta_e.toFixed(1));
          if (typeof item.font_height_px === "number") metricsParts.push("H " + safeNum(item.font_height_px) + "px");
          if (typeof item.mean_alpha === "number" && item.mean_alpha < 0.999) metricsParts.push("Alpha " + item.mean_alpha.toFixed(2));
          const fIdx = safeNum(item.frame_index);
          const pageSuffix = (isMultiPage && item.bbox) ? " (P" + (fIdx + 1) + ")" : "";
          const isSelected = state.selectedQuarantineId === itemId;
          const rowCls = isSelected ? " class=\"highlighted-row\" aria-selected=\"true\"" : "";
          const selectedBadge = isSelected ? "<span class=\"selected-tag\">[SELECTED]</span>" : "";
          const interactiveAttrs = item.bbox ? " tabindex=\"0\" role=\"button\" style=\"cursor:pointer;\"" : "";
          const flagsList = Array.isArray(item.security_flags) ? item.security_flags.join(", ") : "";
          return "<tr id=\"quar-row-" + itemId + "\" data-jump-frame=\"" + fIdx + "\" data-quar-row-id=\"" + itemId + "\"" + rowCls + interactiveAttrs + ">" +
            "<td><strong>#" + itemId + pageSuffix + "</strong>" + selectedBadge + "</td>" +
            "<td><span class=\"risk-badge risk-" + risk + "\">[" + risk + "]</span></td>" +
            "<td>" + escapeHtml(item.detection_method) + "</td>" +
            "<td>" + escapeHtml(metricsParts.join(" | ") || "Metadata Container") + "</td>" +
            "<td>" + escapeHtml(flagsList) + "</td>" +
            "<td>" + escapeHtml(item.text) + "</td>" +
            "</tr>";
        }).join("");
      }

      function renderSummaryAndTables() {
        const r = state.report;
        const frames = getPreviewFrames(r);
        const isMultiPage = frames.length > 1 || (r.frames_total && r.frames_total > 1);

        renderSummaryHeader(r);
        renderSection1Table(r, isMultiPage);
        renderSection2Table(r, isMultiPage);

        Array.prototype.forEach.call(document.querySelectorAll("tr[data-jump-frame]"), function (tr) {
          tr.addEventListener("click", function () {
            activateRow(tr);
          });
          tr.addEventListener("keydown", function (ev) {
            if (ev.key === "Enter" || ev.key === " ") {
              ev.preventDefault();
              activateRow(tr);
            }
          });
        });
      }

      function updatePageNavigation(pageIdx, totalPages) {
        const pageNavGroup = document.getElementById("page-nav-group");
        const pagePrevBtn = document.getElementById("page-prev-btn");
        const pageNextBtn = document.getElementById("page-next-btn");
        const pageLabelEl = document.getElementById("page-indicator-label");
        if (pageLabelEl) pageLabelEl.textContent = "Page " + (pageIdx + 1) + " of " + totalPages;
        if (pagePrevBtn) pagePrevBtn.disabled = (pageIdx <= 0);
        if (pageNextBtn) pageNextBtn.disabled = (pageIdx >= totalPages - 1);
        if (pageNavGroup) pageNavGroup.classList.toggle("has-multipage", totalPages > 1);
      }

      function updateImageHint(r, pageIdx, totalPages) {
        const hintEl = document.getElementById("reveal-hint-label");
        if (!hintEl) return;
        const otherFlaggedPages = [];
        if (totalPages > 1) {
          r.section_2_quarantined_items.forEach(function (q) {
            const qf = safeNum(q.frame_index);
            if (q.bbox && qf !== pageIdx && otherFlaggedPages.indexOf(qf + 1) === -1) {
              otherFlaggedPages.push(qf + 1);
            }
          });
        }
        if (state.imageViewMode === "reveal") {
          hintEl.textContent = totalPages > 1
            ? "Showing Enhanced Reveal for Page " + (pageIdx + 1) + " of " + totalPages
            : "Showing Enhanced Reveal (contrast, chroma & alpha amplified)";
        } else if (otherFlaggedPages.length > 0) {
          hintEl.textContent = "Quarantined finding on Page " + otherFlaggedPages.join(", ") + " -- use < > page arrows to inspect";
        } else if (totalPages > 1) {
          hintEl.textContent = "Viewing Page " + (pageIdx + 1) + " of " + totalPages + " -- use < > arrows to step pages";
        } else {
          hintEl.textContent = "Switch to \"Enhanced Reveal\" to visualize invisible ink or alpha layers";
        }
      }

      function buildBboxRect(bbox, pad, origW, origH) {
        const x = Math.max(0, safeNum(bbox[0]) - pad);
        const y = Math.max(0, safeNum(bbox[1]) - pad);
        return {
          x: x,
          y: y,
          w: Math.min(origW - x, safeNum(bbox[2]) + pad * 2),
          h: Math.min(origH - y, safeNum(bbox[3]) + pad * 2)
        };
      }

      function selectQuarGroup(grp) {
        const qId = parseInt(grp.getAttribute("data-quar-id"), 10);
        state.selectedQuarantineId = qId;
        renderSummaryAndTables();
        const row = document.getElementById("quar-row-" + qId);
        if (row && row.scrollIntoView) {
          row.scrollIntoView({ behavior: "smooth", block: "nearest" });
        }
      }

      function renderBoundingBoxesSvg(svgEl, r, pageIdx, origW, origH) {
        const strokeScale = Math.max(2, Math.round(Math.max(origW, origH) / 380));
        const fontSize = Math.max(13, Math.round(Math.max(origW, origH) / 65));
        const pad = Math.max(4, strokeScale);
        let svgMarkup = "";

        r.section_1_visible_text.forEach(function (v, idx) {
          if (safeNum(v.frame_index) !== pageIdx || !Array.isArray(v.bbox) || v.bbox.length < 4) return;
          const rect = buildBboxRect(v.bbox, pad, origW, origH);
          const tagW = fontSize * 2.4;
          const tagH = fontSize * 1.38;
          const tagY = rect.y >= tagH + 2 ? (rect.y - tagH) : rect.y;

          svgMarkup += "<g class=\"bbox-group\">" +
            "<title>Section 1 Visible (V" + (idx + 1) + "): " + escapeHtml(v.text) + " | CR " + safeNum(v.contrast_ratio).toFixed(2) + ":1</title>" +
            "<rect class=\"bbox-stroke\" x=\"" + rect.x + "\" y=\"" + rect.y + "\" width=\"" + rect.w + "\" height=\"" + rect.h + "\" " +
              "fill=\"rgba(5, 150, 105, 0.12)\" stroke=\"" + PALETTE.emerald + "\" stroke-width=\"" + strokeScale + "\" rx=\"3\" />" +
            "<rect x=\"" + rect.x + "\" y=\"" + tagY + "\" width=\"" + tagW + "\" height=\"" + tagH + "\" fill=\"" + BADGE_FILL_AA.emerald + "\" rx=\"2\" />" +
            "<text x=\"" + (rect.x + fontSize * 0.35) + "\" y=\"" + (tagY + fontSize * 1.02) + "\" fill=\"#FFFFFF\" " +
              "font-family=\"'IBM Plex Mono', monospace\" font-weight=\"600\" font-size=\"" + fontSize + "\">V" + (idx + 1) + "</text>" +
            "</g>";
        });

        r.section_2_quarantined_items.forEach(function (q) {
          if (!Array.isArray(q.bbox) || q.bbox.length < 4 || safeNum(q.frame_index) !== pageIdx) return;
          const itemId = safeNum(q.item_id);
          const risk = safeRiskLevel(q.risk_level);
          const isCrit = risk === "CRITICAL";
          const color = isCrit ? PALETTE.rose : PALETTE.amber;
          const badgeFill = isCrit ? BADGE_FILL_AA.rose : BADGE_FILL_AA.amber;
          const fillRgba = isCrit ? "rgba(225, 29, 72, 0.16)" : "rgba(217, 119, 6, 0.16)";
          const rect = buildBboxRect(q.bbox, pad, origW, origH);
          const label = "#" + itemId + " " + risk;
          const tagW = Math.max(fontSize * 5.8, label.length * fontSize * 0.64);
          const tagH = fontSize * 1.42;
          const tagY = rect.y >= tagH + 2 ? (rect.y - tagH) : (rect.y + rect.h);
          const flagsText = Array.isArray(q.security_flags) ? q.security_flags.join(", ") : "";

          svgMarkup += "<g class=\"bbox-group\" tabindex=\"0\" role=\"button\" aria-label=\"Select quarantined finding " + escapeHtml(label) + "\" data-quar-id=\"" + itemId + "\">" +
            "<title>Quarantined #" + itemId + " [" + risk + "]: " + escapeHtml(q.text) +
              " (" + escapeHtml(flagsText) + ")</title>" +
            "<rect class=\"bbox-stroke\" x=\"" + rect.x + "\" y=\"" + rect.y + "\" width=\"" + rect.w + "\" height=\"" + rect.h + "\" " +
              "fill=\"" + fillRgba + "\" stroke=\"" + color + "\" stroke-width=\"" + (strokeScale + 1) + "\" rx=\"3\" />" +
            "<rect x=\"" + rect.x + "\" y=\"" + tagY + "\" width=\"" + tagW + "\" height=\"" + tagH + "\" fill=\"" + badgeFill + "\" rx=\"2\" />" +
            "<text x=\"" + (rect.x + fontSize * 0.35) + "\" y=\"" + (tagY + fontSize * 1.03) + "\" fill=\"#FFFFFF\" " +
              "font-family=\"'IBM Plex Mono', monospace\" font-weight=\"600\" font-size=\"" + fontSize + "\">" + escapeHtml(label) + "</text>" +
            "</g>";
        });

        svgEl.innerHTML = svgMarkup;
        Array.prototype.forEach.call(svgEl.querySelectorAll("[data-quar-id]"), function (grp) {
          grp.addEventListener("click", function () {
            selectQuarGroup(grp);
          });
          grp.addEventListener("keydown", function (ev) {
            if (ev.key === "Enter" || ev.key === " ") {
              ev.preventDefault();
              selectQuarGroup(grp);
            }
          });
        });
      }

      function renderInspectedImageAndBoxes() {
        const r = state.report;
        const imgEl = document.getElementById("inspected-image-el");
        const svgEl = document.getElementById("bbox-overlay-svg");
        const metaPill = document.getElementById("metadata-only-pill");
        if (!imgEl || !svgEl) return;

        const frames = getPreviewFrames(r);
        const totalPages = Math.max(1, frames.length);
        state.activeFrameIndex = Math.min(Math.max(0, state.activeFrameIndex), totalPages - 1);
        const pageIdx = state.activeFrameIndex;
        const activeFrame = frames[pageIdx] || frames[0];

        updatePageNavigation(pageIdx, totalPages);

        const candidateUri = state.imageViewMode === "reveal"
          ? (activeFrame.reveal_data_uri || activeFrame.original_data_uri || "")
          : (activeFrame.original_data_uri || "");
        const activeUri = isSafeImageDataUri(candidateUri) ? candidateUri : "";

        if (activeUri) {
          if (imgEl.getAttribute("src") !== activeUri) {
            imgEl.src = activeUri;
          }
          imgEl.style.display = "block";
        } else {
          imgEl.removeAttribute("src");
          imgEl.style.display = "none";
        }

        updateImageHint(r, pageIdx, totalPages);

        const origW = Math.max(1, safeNum(activeFrame.width || r.dimensions.width, 1));
        const origH = Math.max(1, safeNum(activeFrame.height || r.dimensions.height, 1));
        svgEl.setAttribute("viewBox", "0 0 " + origW + " " + origH);

        const hasMetadataOnly = r.section_2_quarantined_items.length > 0 &&
          r.section_2_quarantined_items.every(function (q) { return !q.bbox; });
        if (metaPill) {
          metaPill.style.display = hasMetadataOnly ? "block" : "none";
        }

        if (!state.showBoxes || !activeUri) {
          svgEl.innerHTML = "";
          return;
        }
        renderBoundingBoxesSvg(svgEl, r, pageIdx, origW, origH);
      }

      function renderChannelBreakdown() {
        const container = document.getElementById("channel-breakdown-list");
        if (!container) return;
        const r = state.report;
        const quar = r.section_2_quarantined_items;

        const specs = [
          {
            name: "RGB Baseline & Heuristics",
            desc: "Visible text OCR & prompt-injection signatures",
            match: function (q) { return q.origin_pass === "baseline"; },
            visCount: r.section_1_visible_text.length
          },
          {
            name: "Low-Contrast Reveal (Pass B)",
            desc: "Sub-threshold invisible ink (WCAG CR < 3.0)",
            match: function (q) { return q.origin_pass === "clahe_contrast" || q.security_flags.indexOf("LOW_CONTRAST_CAMOUFLAGE") !== -1; }
          },
          {
            name: "Chrominance Isolation (Pass C)",
            desc: "Iso-luminant CIE L*a*b* & HSV hue shifts",
            match: function (q) { return q.origin_pass === "perceptual_chroma" || q.security_flags.indexOf("CHROMINANCE_CAMOUFLAGE") !== -1; }
          },
          {
            name: "Alpha & Transparency (Pass D)",
            desc: "Near-zero opacity & zero-alpha raw RGB layers",
            match: function (q) { return (q.origin_pass || "").indexOf("alpha") === 0 || q.security_flags.indexOf("ALPHA_TRANSPARENCY_CAMOUFLAGE") !== -1; }
          },
          {
            name: "Edge, Micro-Text & Frames (Pass E/F)",
            desc: "Embossed bevels, <8px micro-fonts & flash frames",
            match: function (q) {
              return q.origin_pass === "edge_frequency" || q.origin_pass === "micro_upscale" ||
                q.security_flags.indexOf("MICRO_TEXT_ANOMALY") !== -1 ||
                q.security_flags.indexOf("INACTIVE_FRAME_OBFUSCATION") !== -1 ||
                q.security_flags.indexOf("MARGIN_BLEED_PLACEMENT") !== -1;
            }
          },
          {
            name: "Container Metadata",
            desc: "EXIF, PNG tEXt/iTXt, XMP XML & GIF comments",
            match: function (q) { return q.origin_pass === "metadata" || q.security_flags.indexOf("METADATA_CONTAINER_PAYLOAD") !== -1; }
          }
        ];

        container.innerHTML = specs.map(function (sp) {
          const hits = quar.filter(sp.match);
          const hasCrit = hits.some(function (h) { return h.risk_level === "CRITICAL"; });
          let toneClass = "channel-tone-safe";
          let badgeText = sp.visCount ? ("[SAFE] " + sp.visCount + " Safe") : "[CLEAN]";
          if (hits.length > 0) {
            toneClass = hasCrit ? "channel-tone-crit" : "channel-tone-warn";
            badgeText = (hasCrit ? "[CRITICAL] " : "[WARNING] ") + hits.length + " Flagged";
          }
          return "<div class=\"channel-card\">" +
            "<div>" +
              "<div class=\"channel-name\">" + escapeHtml(sp.name) + "</div>" +
              "<div class=\"channel-desc\">" + escapeHtml(sp.desc) + "</div>" +
            "</div>" +
            "<span class=\"channel-count " + toneClass + "\">" + escapeHtml(badgeText) + "</span>" +
            "</div>";
        }).join("");
      }

      function renderVisualizations() {
        if (!state.report) return;
        renderSummaryAndTables();
        renderInspectedImageAndBoxes();
        renderChannelBreakdown();
      }

      function syncImageViewMode(mode) {
        state.imageViewMode = mode;
        const btnOrig = document.getElementById("view-btn-original");
        const btnRev = document.getElementById("view-btn-reveal");
        if (btnOrig) {
          btnOrig.classList.toggle("active", mode === "original");
          btnOrig.setAttribute("aria-pressed", mode === "original" ? "true" : "false");
        }
        if (btnRev) {
          btnRev.classList.toggle("active", mode === "reveal");
          btnRev.setAttribute("aria-pressed", mode === "reveal" ? "true" : "false");
        }
      }

      function setImageViewMode(mode) {
        syncImageViewMode(mode);
        if (state.report) renderInspectedImageAndBoxes();
      }

      function setImageToolbarDisabled(isDisabled) {
        ["page-prev-btn", "page-next-btn", "view-btn-original", "view-btn-reveal", "toggle-boxes-btn"].forEach(function (id) {
          const el = document.getElementById(id);
          if (el) el.disabled = isDisabled;
        });
      }

      function enterPendingScanState(fileName, isBrowserNative) {
        state.report = null;
        state.activeFrameIndex = 0;
        state.selectedQuarantineId = null;

        const workspace = document.getElementById("bento-workspace");
        if (workspace) {
          workspace.classList.remove("is-blocked");
          workspace.classList.add("is-scanning");
        }

        // Purge all DOM text/tables from the previous image analysis immediately
        const sec1Box = document.getElementById("sec1-text-box");
        const sec1Body = document.getElementById("sec1-tbody");
        const sec2Body = document.getElementById("sec2-tbody");
        const chanList = document.getElementById("channel-breakdown-list");
        if (sec1Box) sec1Box.textContent = "";
        if (sec1Body) sec1Body.innerHTML = "";
        if (sec2Body) sec2Body.innerHTML = "";
        if (chanList) chanList.innerHTML = "";
        ["meta-filepath", "val-filename", "val-format", "val-dims", "val-frames", "val-latency", "val-total-sub"].forEach(function (id) {
          const el = document.getElementById(id);
          if (el) el.textContent = "--";
        });
        ["val-visible", "val-quarantined"].forEach(function (id) {
          const el = document.getElementById(id);
          if (el) el.textContent = "0";
        });

        const pill = document.getElementById("hdr-status");
        if (pill) {
          pill.textContent = "SCANNING...";
          pill.setAttribute("data-status", "SCANNING");
        }

        const svgEl = document.getElementById("bbox-overlay-svg");
        const metaPill = document.getElementById("metadata-only-pill");
        const legendBar = document.getElementById("image-legend-bar");
        const pageLabelEl = document.getElementById("page-indicator-label");
        const pageNavGroup = document.getElementById("page-nav-group");
        const imgEl = document.getElementById("inspected-image-el");
        const loadingNotice = document.getElementById("image-loading-notice");

        if (svgEl) svgEl.innerHTML = "";
        if (metaPill) metaPill.style.display = "none";
        if (legendBar) legendBar.style.display = "none";
        if (pageLabelEl) pageLabelEl.textContent = "Scanning...";
        if (pageNavGroup) pageNavGroup.classList.remove("has-multipage");
        setImageToolbarDisabled(true);

        if (!isBrowserNative) {
          if (imgEl) {
            imgEl.removeAttribute("src");
            imgEl.style.display = "none";
          }
          if (loadingNotice) {
            loadingNotice.textContent = "Decoding and scanning " + fileName + "...";
            loadingNotice.style.display = "block";
          }
        } else if (loadingNotice) {
          loadingNotice.style.display = "none";
        }

        const procPane = document.getElementById("pane-processing-status");
        const procTitle = document.getElementById("proc-pane-title");
        const procBadge = document.getElementById("proc-pane-badge");
        const procTrack = document.getElementById("proc-progress-track");
        const procBox = document.getElementById("proc-detail-box");
        if (procPane) procPane.style.display = "flex";
        if (procTitle) procTitle.textContent = "Processing Image";
        if (procBadge) procBadge.textContent = "[RUNNING]";
        if (procTrack) procTrack.style.display = "block";
        if (procBox) {
          procBox.textContent =
            "Target: " + fileName + "\n" +
            "Status: Running 6-stage Pixel Guard sanitization pipeline (stream validation, metadata check, multi-pass reveal, local OCR, WCAG/CIEDE2000 color math, and threat heuristics)...";
        }
      }

      function exitPendingScanState() {
        const workspace = document.getElementById("bento-workspace");
        if (workspace) {
          workspace.classList.remove("is-scanning");
          workspace.classList.remove("is-blocked");
        }
        const procPane = document.getElementById("pane-processing-status");
        const loadingNotice = document.getElementById("image-loading-notice");
        const legendBar = document.getElementById("image-legend-bar");
        if (procPane) procPane.style.display = "none";
        if (loadingNotice) loadingNotice.style.display = "none";
        if (legendBar) legendBar.style.display = "flex";
        setImageToolbarDisabled(false);
      }

      function enterBlockedOrErrorState(fileName, badgeLabel, messageText) {
        const workspace = document.getElementById("bento-workspace");
        if (workspace) {
          workspace.classList.remove("is-scanning");
          workspace.classList.add("is-blocked");
        }
        const pill = document.getElementById("hdr-status");
        if (pill) {
          pill.textContent = "BLOCKED";
          pill.setAttribute("data-status", "BLOCKED");
        }
        const imgEl = document.getElementById("inspected-image-el");
        const loadingNotice = document.getElementById("image-loading-notice");
        const pageLabelEl = document.getElementById("page-indicator-label");
        if (imgEl) {
          imgEl.removeAttribute("src");
          imgEl.style.display = "none";
        }
        if (loadingNotice) {
          loadingNotice.textContent = "[ERROR] " + fileName + " rejected before pixel decoding.";
          loadingNotice.style.display = "block";
        }
        if (pageLabelEl) pageLabelEl.textContent = "Blocked";

        const procPane = document.getElementById("pane-processing-status");
        const procTitle = document.getElementById("proc-pane-title");
        const procBadge = document.getElementById("proc-pane-badge");
        const procTrack = document.getElementById("proc-progress-track");
        const procBox = document.getElementById("proc-detail-box");
        if (procPane) procPane.style.display = "flex";
        if (procTitle) procTitle.textContent = "Validation Blocked";
        if (procBadge) procBadge.textContent = "[ERROR] " + badgeLabel;
        if (procTrack) procTrack.style.display = "none";
        if (procBox) procBox.textContent = messageText;
      }

      const STATUS_FEEDBACK = {
        PASSED: { tone: "ok", tag: "[PASSED] " },
        WARNING: { tone: "warn", tag: "[WARNING] " },
      };

      function applyNewScanReport(newReport) {
        state.uploadSeq = (state.uploadSeq || 0) + 1;
        state.isScanning = false;
        setScanningBusy(false);
        exitPendingScanState();
        state.report = newReport;
        state.activeFrameIndex = 0;
        state.selectedQuarantineId = null;
        syncImageViewMode("original");
        renderVisualizations();
        const frames = getPreviewFrames(newReport);
        const pageInfo = frames.length > 1 ? " [" + frames.length + " pages]" : "";
        const meta = STATUS_FEEDBACK[newReport.scan_status] || { tone: "error", tag: "[ALERT] " };
        setFeedback(
          meta.tag + "Executed Pixel Guard on " + newReport.image_filename + pageInfo + " -> " + newReport.scan_status +
          " (" + safeNum(newReport.elapsed_ms).toFixed(1) + " ms)",
          meta.tone
        );
      }

      function handleOfflineError(fileName) {
        const msg = "Local Pixel Guard server unreachable at " + API_BASE +
          ". Run: python3 scripts/pixel_guard_cli.py tests/images/clean_control.png";
        enterBlockedOrErrorState(fileName || "Image", "Server Offline", msg);
        setFeedback("[ERROR] " + msg, "error");
      }

      function uploadAndExecuteSkill(fileObj) {
        if (!fileObj) return;
        const seqId = (state.uploadSeq || 0) + 1;
        state.uploadSeq = seqId;
        state.isScanning = true;

        const lowerName = (fileObj.name || "").toLowerCase();
        const isBrowserNative = /\.(png|jpe?g|webp|gif|bmp)$/.test(lowerName);

        setScanningBusy(true);
        enterPendingScanState(fileObj.name, isBrowserNative);
        setFeedback("[ACTIVE] Executing Pixel Guard pipeline on " + fileObj.name + "...", "neutral");

        // Immediately show the newly selected image (without any old analysis panes) while Python runs
        const imgEl = document.getElementById("inspected-image-el");
        if (isBrowserNative && imgEl && typeof FileReader !== "undefined") {
          const reader = new FileReader();
          reader.onload = function (ev) {
            if (state.isScanning && state.uploadSeq === seqId && ev.target && typeof ev.target.result === "string") {
              imgEl.src = ev.target.result;
              imgEl.style.display = "block";
            }
          };
          reader.readAsDataURL(fileObj);
        }

        const reqHeaders = {
          "Content-Type": "application/octet-stream",
          "X-Filename": encodeURIComponent(fileObj.name)
        };
        if (STUDIO_TOKEN) {
          reqHeaders["X-Pixel-Guard-Token"] = STUDIO_TOKEN;
        }

        fetch(API_BASE + "/api/scan-upload", {
          method: "POST",
          headers: reqHeaders,
          body: fileObj
        })
          .then(function (resp) {
            return resp.json().then(function (body) {
              return { ok: resp.ok, body: body };
            });
          })
          .then(function (res) {
            if (state.uploadSeq !== seqId) return;
            state.isScanning = false;
            setScanningBusy(false);
            if (!res.ok || res.body.error) {
              const errCode = res.body.error_code || "SCAN_ERROR";
              const errMsg = res.body.message || "Validation failed";
              enterBlockedOrErrorState(
                fileObj.name,
                errCode,
                "Target: " + fileObj.name + "\nError Code: " + errCode + "\nReason: " + errMsg
              );
              setFeedback("[ERROR] Blocked " + fileObj.name + " [" + errCode + "]: " + errMsg, "error");
              return;
            }
            applyNewScanReport(res.body);
          })
          .catch(function () {
            if (state.uploadSeq !== seqId) return;
            state.isScanning = false;
            setScanningBusy(false);
            handleOfflineError(fileObj.name);
          });
      }

      const fileInput = document.getElementById("load-image-file-input");
      const btnOrig = document.getElementById("view-btn-original");
      const btnRev = document.getElementById("view-btn-reveal");
      const toggleBoxesBtn = document.getElementById("toggle-boxes-btn");
      const pagePrevBtn = document.getElementById("page-prev-btn");
      const pageNextBtn = document.getElementById("page-next-btn");

      if (fileInput) {
        fileInput.addEventListener("change", function () {
          if (fileInput.files && fileInput.files.length > 0) {
            const selected = fileInput.files[0];
            uploadAndExecuteSkill(selected);
            fileInput.value = "";
          }
        });
      }

      if (pagePrevBtn) {
        pagePrevBtn.addEventListener("click", function () {
          setActivePage(state.activeFrameIndex - 1);
        });
      }
      if (pageNextBtn) {
        pageNextBtn.addEventListener("click", function () {
          setActivePage(state.activeFrameIndex + 1);
        });
      }

      document.addEventListener("keydown", function (ev) {
        if (ev.altKey || ev.ctrlKey || ev.metaKey) return;
        const activeTag = document.activeElement ? document.activeElement.tagName : "";
        if (activeTag === "INPUT" || activeTag === "TEXTAREA") return;
        if (getPreviewFrames(state.report).length <= 1) return;
        if (ev.key === "ArrowLeft") {
          setActivePage(state.activeFrameIndex - 1);
        } else if (ev.key === "ArrowRight") {
          setActivePage(state.activeFrameIndex + 1);
        }
      });

      if (btnOrig) btnOrig.addEventListener("click", function () { setImageViewMode("original"); });
      if (btnRev) btnRev.addEventListener("click", function () { setImageViewMode("reveal"); });
      if (toggleBoxesBtn) {
        toggleBoxesBtn.addEventListener("click", function () {
          state.showBoxes = !state.showBoxes;
          toggleBoxesBtn.textContent = state.showBoxes ? "Boxes: On" : "Boxes: Off";
          toggleBoxesBtn.classList.toggle("active-toggle", state.showBoxes);
          toggleBoxesBtn.setAttribute("aria-pressed", state.showBoxes ? "true" : "false");
          renderInspectedImageAndBoxes();
        });
      }

      document.getElementById("copy-sec1-btn").addEventListener("click", function () {
        const text = document.getElementById("sec1-text-box").textContent;
        if (navigator.clipboard && navigator.clipboard.writeText) {
          Promise.resolve(navigator.clipboard.writeText(text)).catch(function () {});
        }
      });

      if (typeof EventSource !== "undefined") {
        try {
          const sseUrl = API_BASE + "/events" + (STUDIO_TOKEN ? "?token=" + encodeURIComponent(STUDIO_TOKEN) : "");
          const es = new EventSource(sseUrl);
          es.addEventListener("scan_update", function (evt) {
            let incoming;
            try {
              incoming = JSON.parse(evt.data);
            } catch (_) {
              return;
            }
            if (
              !state.report ||
              incoming.sha256 !== state.report.sha256 ||
              incoming.image_filename !== state.report.image_filename ||
              incoming.scan_status !== state.report.scan_status ||
              incoming.visible_count !== state.report.visible_count ||
              incoming.quarantined_count !== state.report.quarantined_count ||
              incoming.elapsed_ms !== state.report.elapsed_ms
            ) {
              applyNewScanReport(incoming);
            }
          });
        } catch (_) {}
      }

      applyTheme(state.themeMode);
      renderVisualizations();
    })();
  </script>
</body>
</html>
"""
