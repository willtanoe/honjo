# DESIGN.md — Honjo Operational Console (Refined Dark + Light)

## 1. Visual Direction & Benchmark
- **Benchmark:** Linear, Vercel Dashboard, Tailscale Admin Console, Cloudflare Zero Trust.
- **Character:** Calm, crisp, precision-engineered console. High signal-to-noise without wireframe box-in-box layouts.
- **Core rules:**
  - Neutral zinc surfaces (never saturated navy).
  - Open canvas: use whitespace and soft surface stepping instead of four-sided borders; tables and lists use horizontal hairlines only.
  - Primary actions use crisp monochrome contrast. Reserve color for status, severity, and active states.
  - Default theme is dark; light mode is opt-in and stored only as a UI preference.

## 2. Color Tokens — Dark (Default)
```css
:root {
  --bg-canvas: #09090b;
  --bg-sidebar: #0c0c0f;
  --bg-surface: #121215;
  --bg-elevated: #18181b;
  --bg-hover: rgba(255, 255, 255, 0.04);
  --bg-active: rgba(255, 255, 255, 0.07);
  --bg-code: #0a0a0c;

  --border-subtle: rgba(255, 255, 255, 0.07);
  --border-default: rgba(255, 255, 255, 0.11);
  --border-focus: rgba(255, 255, 255, 0.28);

  --text-primary: #f4f4f5;
  --text-secondary: #a1a1aa;
  --text-muted: #71717a;

  --btn-primary-bg: #f4f4f5;
  --btn-primary-text: #09090b;
  --btn-primary-hover: #e4e4e7;

  --status-critical: #f87171;
  --status-critical-bg: rgba(248, 113, 113, 0.10);
  --status-critical-border: rgba(248, 113, 113, 0.25);
  --status-high: #fb923c;
  --status-high-bg: rgba(251, 146, 60, 0.10);
  --status-high-border: rgba(251, 146, 60, 0.25);
  --status-warning: #facc15;
  --status-warning-bg: rgba(250, 204, 21, 0.10);
  --status-warning-border: rgba(250, 204, 21, 0.25);
  --status-success: #4ade80;
  --status-success-bg: rgba(74, 222, 128, 0.10);
  --status-success-border: rgba(74, 222, 128, 0.22);
  --status-info: #60a5fa;
  --status-info-bg: rgba(96, 165, 250, 0.10);
  --status-info-border: rgba(96, 165, 250, 0.22);
  --bg-glass: rgba(9, 9, 11, 0.72);
}
```

## 3. Color Tokens — Light Mode
Applied through `[data-theme="light"]` on `<html>`. `:root` sets `color-scheme: dark` and `[data-theme="light"]` sets `color-scheme: light` so native selects, options, and scrollbars match the active theme. Preference key: `honjo-theme` (`dark` | `light`) in `localStorage`; never store tokens or passwords in `localStorage` or `sessionStorage`.
```css
[data-theme="light"] {
  --bg-canvas: #fafafa;
  --bg-sidebar: #f4f4f5;
  --bg-surface: #ffffff;
  --bg-elevated: #ffffff;
  --bg-hover: rgba(9, 9, 11, 0.04);
  --bg-active: rgba(9, 9, 11, 0.07);
  --bg-code: #f4f4f5;

  --border-subtle: rgba(9, 9, 11, 0.08);
  --border-default: rgba(9, 9, 11, 0.13);
  --border-focus: rgba(9, 9, 11, 0.35);

  --text-primary: #09090b;
  --text-secondary: #52525b;
  --text-muted: #71717a;

  --btn-primary-bg: #09090b;
  --btn-primary-text: #fafafa;
  --btn-primary-hover: #27272a;

  --status-critical: #991b1b;
  --status-critical-bg: rgba(185, 28, 28, 0.08);
  --status-critical-border: rgba(185, 28, 28, 0.22);
  --status-high: #c2410c;
  --status-high-bg: rgba(194, 65, 12, 0.08);
  --status-high-border: rgba(194, 65, 12, 0.22);
  --status-warning: #713f12;
  --status-warning-bg: rgba(133, 77, 14, 0.10);
  --status-warning-border: rgba(133, 77, 14, 0.22);
  --status-success: #166534;
  --status-success-bg: rgba(21, 128, 61, 0.10);
  --status-success-border: rgba(21, 128, 61, 0.22);
  --status-info: #1d4ed8;
  --status-info-bg: rgba(29, 78, 216, 0.10);
  --status-info-border: rgba(29, 78, 216, 0.22);
  --bg-glass: rgba(250, 250, 250, 0.82);
}
```
Status pills (`SYNCED`, `DRIFT`, `NEW`, `ORPHAN`, severities) use darker text and subtle tinted backgrounds in light mode so contrast stays readable.

## 4. Shape, Elevation & Motion
- Panels, modals, drawers: 14px–16px radius.
- Cards, chat bubbles, report attachment cards: 12px–16px.
- Floating chat composer: 16px–18px.
- Regular buttons, inputs, selects: 10px.
- Badges, counters, chips, language toggle pills, small action buttons: `9999px` pill.
- Soft depth: `backdrop-filter: blur(12px)` on sticky topbar, drawer, modal, login card, and floating composer. Soft shadow on floating surfaces.
- Motion: `180ms cubic-bezier(0.16, 1, 0.3, 1)` for hover rows, tab switches, drawer/modal transitions.
- Icons: thin stroke (1.5px, Lucide-style) next to tab labels, upload buttons, attachment cards, and empty states.

## 5. Typography
- UI font: `Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif` with antialiasing.
- Mono font: `"JetBrains Mono", "Geist Mono", ui-monospace, SFMono-Regular, Menlo, monospace` with `tabular-nums` for IDs, SNs, IPs, digests.
- View title 15px–18px / 600; section labels 11px / 500 / uppercase / 0.06em; body and controls 13px; code 12px.

## 6. Layout Architecture (5-Tab Shell)
### Unauthenticated: Standalone Login Page
No topbar, tabs, or dashboard content rendered. Full-canvas centered card (`max-width: 380px`, 16px radius) with Honjo wordmark, subtitle, username/password form, password visibility toggle, white contrast `Sign in` button, inline error message, and a thin theme toggle in the top-right corner. After login, transition into the app shell. Sign out lives at the right of the topbar and returns to the login page.

### Authenticated Topbar (52px, sticky, glass blur)
- Left: minimal logo mark + `Honjo`.
- Center/left: underline navigation tabs (5 tabs, no stretched boxes):
  1. `Health` (default landing)
  2. `Inbox` (with tiny pending count)
  3. `Chat`
  4. `Laptri`
  5. `Assets`
- Right: online status pill (`X/Y Online`, plus `Degraded`/`Offline` pills when present), pending ACC pill, theme toggle (sun/moon), account pill, `Sign out`.

### Health (Phase 8)
Fleet summary pills (`Online`, `Degraded`, `Offline`, `Open Alerts`), `Live · 30s` polling indicator + manual refresh (polling pauses on hidden tab or sign-out), an Open Alerts strip (severity dot, webhost, summary, first seen, `Investigate`), and a `Webhosts Health` table (one row per webhost): status dot + node/uptime/sites, load `m1 / m5 / m15`, memory bar + `%` (+ swap), disk bar + `%` + `used / total GB`, inode bar + `%` (amber >=85%, red >=95%), compact service chips (priority `failed -> inactive -> unknown -> active`, max 3 visible with a `+N · Details` pill), relative `Last seen` with local tooltip, and `Inspect` action to Chat. The `Details` pill opens a right-side slide-over `Services` drawer (sticky header with webhost/status/`X active · Y down · Z unknown`/last seen, search + `All`/`Down`/`Active`/`Unknown` filter pills, scrollable full service list sorted by priority with state dots, `Global PHP` tags, badges and muted detail text, plus sticky footer `Close` + `Inspect in Chat`). Empty state when no services or no filter match. Topbar shows `X/Y Online` plus `Degraded`/`Offline` pills when present.

### Inbox
Master-detail split pane. Left rail 340px with status/severity filters (default status `pending_acc`) and queue rows. Right canvas with finding detail, untrusted evidence code block, compatibility check, execution plan, and Reject / ACC & Sign actions. Empty state text changes dynamically with the selected filter.

### Chat (Webhost-First Diagnostics)
Centered workspace (`max-width: 820px`). No general/Laptri toggle. Primary selector locks a **webhost** (`node_id`) populated from inventory (displaying site count and global PHP runtimes); secondary optional selector chooses `All sites (webhost-wide)` or one focus domain owned by that webhost. Locked view shows a compact scope pill with node, global PHP, and site count so global blast radius is obvious. Webhost-wide mode allows host-level `check_persistence` only; focus mode keeps strict docroot/vhost containment. Read-only diagnostic prompts and empty states only. Composer is a floating pill-like glass container with integrated send button.

### Laptri (Quarterly Reports Only)
Dedicated report workspace using a general chat session behind the scenes (Hub-side read-only; zero Agent jobs). Left: conversation panel with period quick-prompt chips (`Q4 2026`, `Q3 2026`, `Last 30 days`), composer, and `.xlsx` attachment cards. Right: `Generated Reports` panel listing persisted report artifacts with period, local timestamp, size, and direct `Download .xlsx` buttons so files remain available after reload.

### Assets (iTop Export)
Unified compact toolbar: primary `Upload Baseline`, secondary `Auto-Fill Metadata`, and one `Export CSV` dropdown containing `Servers`, `Services`, `Domains`, `Delta (New + Drift)`, and `Full Merged`. Baseline strip shows active file, human-readable local upload time, row count, sync count pills, and `Asset Type` label with `white-space: nowrap`. Main table is one row per webhost with six compact columns: `WEBHOST` (node id + asset name/codename subtitle), `BRAND / MODEL` (+ muted serial), `SPECS` (`CPU · RAM` + `Disk`), `STACK & PHP` (web server + host-global PHP badges + DB services), `SITES` (clickable `N sites` pill), and `ACTIONS`. It must not list long comma-separated domain strings in the table. Clicking `SITES` or `Edit` opens a right-side slide-over drawer (420px) split into three sections: `System & Global PHP` (read-only hardware, serial, disk, IP, services, global PHP badges with the note "PHP runtime applies globally to all N sites on this webhost"), `Hosted Sites (N)` with a quick filter/search and scrollable domain+docroot list, and `Asset Metadata` editable form. Light and dark themes must remain consistent.

## 7. Component & State Rules
- Always enforce `[hidden] { display: none !important; }`.
- Error banner renders only with non-empty text, includes Retry and dismiss.
- Style all selects, scrollbars, focus rings, and custom upload dropzone; never show raw browser file inputs.
- Empty states: icon + concise title + muted subtitle, with no floating table headers.
- Copy is concise English across tabs, empty states, buttons, toasts, modal actions, and sign-out. Prompt examples may remain in Indonesian, e.g. `"buatkan laptri Q4 2026"`.
- Strict prohibitions: no neon glows, no rainbow gradients, no nested border-soup, no phase numbers in UI chrome.
