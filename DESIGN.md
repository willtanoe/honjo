# DESIGN.md — Honjo Operational Console (Refined Dark)

## 1. Visual Direction & Benchmark
- **Benchmark:** Linear, Vercel Dashboard, Tailscale Admin Console, Cloudflare Zero Trust.
- **Character:** Calm, crisp, precision-engineered dark console. High signal-to-noise without looking like a raw HTML wireframe.
- **Core Shifts from Raw Utilitarian:**
  - Use **neutral obsidian/zinc surfaces** (NOT saturated navy blue).
  - Separate hierarchy through **subtle surface stepping & whitespace**, NOT heavy 1px boxes around everything ("zero border-soup").
  - Primary actions use **crisp high-contrast monochrome** (`#fafafa` bg / `#09090b` text) — reserve color strictly for status, severity, and active states.

---

## 2. Color Tokens (Neutral Zinc + Hairlines)
```css
:root {
  /* Surfaces (Neutral Zinc) */
  --bg-canvas: #09090b;          /* Outer shell / window background */
  --bg-sidebar: #0c0c0f;         /* Left rail / queue list */
  --bg-surface: #121215;         /* Cards, drawers, active panels */
  --bg-elevated: #18181b;        /* Inputs, popovers, dropdowns, modals */
  --bg-hover: rgba(255, 255, 255, 0.04);
  --bg-active: rgba(255, 255, 255, 0.07);
  --bg-code: #0a0a0c;            /* Logs, JSON, snippets */

  /* Hairline Borders (low-opacity white, never harsh grey) */
  --border-subtle: rgba(255, 255, 255, 0.07);
  --border-default: rgba(255, 255, 255, 0.11);
  --border-focus: rgba(255, 255, 255, 0.28);

  /* Text Hierarchy */
  --text-primary: #f4f4f5;       /* Titles, primary metrics, active labels */
  --text-secondary: #a1a1aa;     /* Body, table cells, descriptions */
  --text-muted: #71717a;         /* Placeholders, timestamps, section labels */

  /* Primary Monochrome Button */
  --btn-primary-bg: #f4f4f5;
  --btn-primary-text: #09090b;
  --btn-primary-hover: #e4e4e7;

  /* Status & Severity (Restrained, crisp dots & subtle tinted pills) */
  --status-critical: #f87171;
  --status-critical-bg: rgba(248, 113, 113, 0.10);
  --status-critical-border: rgba(248, 113, 113, 0.25);

  --status-high: #fb923c;
  --status-high-bg: rgba(251, 146, 60, 0.10);

  --status-warning: #facc15;
  --status-warning-bg: rgba(250, 204, 21, 0.10);
  --status-warning-border: rgba(250, 204, 21, 0.25);

  --status-success: #4ade80;
  --status-success-bg: rgba(74, 222, 128, 0.10);
  --status-success-border: rgba(74, 222, 128, 0.22);

  --status-info: #60a5fa;
  --status-info-bg: rgba(96, 165, 250, 0.10);
}

3. Shape, Elevation & Spacing
Border Radius:

Panels, modals, drawers: 10px

Inputs, buttons, cards, badges: 6px

Status dots & counters: 9999px (pill)

Elevation: Use subtle 1px solid var(--border-subtle) + ultra-soft box-shadow: 0 8px 30px rgba(0,0,0,0.45) on modals, drawers, and dropdowns only.

Spacing: Generous internal padding (16px–24px inside views, 12px–16px inside cards). Keep line widths constrained (max-width: 1280px centered for table/settings views, or clean split-pane filling viewport without cramped edges).

4. Typography
UI Font: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif (with -webkit-font-smoothing: antialiased and font-feature-settings: "cv02", "cv03", "cv04", "cv11").

Mono Font: "JetBrains Mono", "Geist Mono", ui-monospace, SFMono-Regular, Menlo, monospace (font-variant-numeric: tabular-nums).

Scale & Weight:

Brand / View Title: 15px–18px, weight 600, letter-spacing -0.02em.

Section Labels: 11px, weight 500, uppercase, letter-spacing 0.06em, --text-muted.

Body / UI Controls: 13px, line-height 1.5.

Code / Paths / Digests / SN / IPs: 12px, --font-mono, overflow-wrap: anywhere.

5. Layout Architecture (Clean Shell + Real Views)
Single Slim Topbar (height: 52px, bottom border var(--border-subtle)):

Left: Minimal logo mark + Honjo (NO phase badges like PHASE 5 CONSOLE).

Center/Left-inline: Clean underline navigation tabs (NOT full-width boxes):

Inbox (ACC) (with tiny count badge)

Chat & Laptri

Assets (iTop)

Right: Minimal status pill (● 2 Online) + compact Disconnect / Token icon button.

Auth Gate (Unauthenticated): DO NOT permanently stuff a token input inside the header. If not connected/missing token, show a clean centered card overlay (Enter Admin Token + Connect) over the dimmed canvas.

View 1 — Inbox (ACC) (Master-Detail Split-Pane):

Left Rail (340px, border-right hairline): compact search/filter bar (status & severity pills) + scrollable finding rows with hover surface shift, 6px severity dot, domain mono title, muted node + TTL. Selected row uses --bg-active (no harsh outer border).

Right Canvas (flex: 1, comfortable 24px–32px padding): Finding header, clean key-value metadata grid, collapsible evidence snippet (--bg-code), compatibility badge, execution plan summary, and bottom-right action bar (Reject ghost/outline + ACC & Sign crisp white primary button triggering confirmation modal).

View 2 — Chat & Laptri (Full-Focus Workspace):

Centered conversational container (max-width: 820px), scope selector pill bar at top (General / Laptri toggle vs Lock Domain selector), clean user/assistant bubbles, collapsible monospace tool-call rows, and sleek .xlsx attachment card (file icon, monospace filename, sheet tags, size, download button).

Composer anchored cleanly at bottom with rounded --bg-elevated container and integrated send button inside.

View 3 — Assets (iTop) (Clean Data Table + Slide-Over Drawer):

Single unified header toolbar: Title + stat summary chips (Synced, Drift, New, Orphan) + one Export CSV dropdown/segmented menu (Servers, Services, Domains, Delta, Full Merged) + Upload Baseline button (opens styled dashed dropzone modal — NO raw browser <input type="file">).

Clean borderless-sided table (horizontal 1px row hairlines only, generous row height 44px, monospace SN/IP/Node ID, hover highlight, crisp status pill + inline diff expander).

Clicking Edit on a row opens a right-side slide-over drawer (width: 420px) for Asset Name, Codename, Organization, Location, Serial Override, and Notes — never dump the form permanently beneath the table.

6. Hard Component & State Rules
Always enforce [hidden] { display: none !important; } so banners, modals, and inactive views never leak into the DOM layout.

Error Banner: Render ONLY when a real non-empty error message exists, slim single-line toast/bar with close button + Retry.

Native Form Styling: Style <select> with custom chevron & dark surface; replace raw <input type="file"> with a custom clickable dashed upload button/dropzone.

Empty States: Centered icon + 1 concise title + 1 muted subtitle + 1 relevant action button (no floating raw table headers over blank space).

Transitions: Subtle 120–160ms ease for hover, focus, active tab underline, and drawer open/close.

Strict Prohibitions: NO neon glows, NO loud rainbow gradients, NO nested heavy borders, NO raw white native buttons, NO phase numbers in UI chrome.
