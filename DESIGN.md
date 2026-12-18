# DESIGN.md — Honjo Operational Console

## 1. Design Philosophy & Aesthetic Direction
- **Style:** Utilitarian Security & Operations Console (High-density, scannable, zero-fluff).
- **Profiles:** `ENERGY 1` (calm, focused) / `RHYTHM 1` (tight, structured grid) / `MOTION 1` (minimal, functional transitions only).
- **Theme:** Dark-mode first (reduces eye strain during long incident response sessions).
- **Core Principle:** Evidence before action. Every destructive or state-changing action (ACC) must be visually anchored to its verified evidence, compatibility status, `precondition_digest`, and `expires_at` (TTL).

---

## 2. Color System (Semantic Tokens Only)
Do not invent arbitrary hex codes. Use CSS custom properties strictly mapped to semantic roles:

```css
:root {
  /* Surfaces */
  --bg-canvas: #0b0e14;        /* App background */
  --bg-surface: #11161f;       /* Panels, cards, split-pane */
  --bg-surface-hover: #171e2b; /* List item hover */
  --bg-code: #080a0f;          /* Logs, file snippets, JSON payloads */

  /* Borders */
  --border-subtle: #1f2937;    /* Dividers, panel edges */
  --border-strong: #374151;    /* Active inputs, selected cards */

  /* Text */
  --text-primary: #e5e7eb;     /* Main headings, primary values */
  --text-secondary: #9ca3af;   /* Metadata, timestamps, labels */
  --text-muted: #6b7280;       /* Disabled states, secondary hints */

  /* Semantic Status & Severity */
  --status-critical: #ef4444;  /* Critical severity, Reject, Aborted/Drift */
  --status-high: #f97316;      /* High severity, Warnings */
  --status-medium: #eab308;    /* Pending ACC, Compatibility caution */
  --status-safe: #22c55e;      /* Verified, Compatible, Healthy node */
  --status-info: #3b82f6;      /* Active selection, Read-only tool calls */

  /* Subtle Status Backgrounds (12% opacity) */
  --bg-critical-subtle: rgba(239, 68, 68, 0.12);
  --bg-medium-subtle: rgba(234, 179, 8, 0.12);
  --bg-safe-subtle: rgba(34, 197, 94, 0.12);
  --bg-info-subtle: rgba(59, 130, 246, 0.12);
}
3. Typography
UI & Prose (--font-sans): Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif

Technical Data (--font-mono): "JetBrains Mono", "Fira Code", ui-monospace, SFMono-Regular, Menlo, monospace

Mandatory Monospace Usage:

File paths (/home/tenant/public_html/...)

Domain names & node_id

precondition_digest (SHA-256) & Ed25519 signatures

expires_at (TTL countdowns & ISO timestamps)

Raw logs, file snippets, and ExecutionBundle JSON diffs

Scale:

Page/Topbar Title: 14px (600 weight)

Section Headers: 12px uppercase, 0.05em letter-spacing, --text-secondary

Body / Chat: 13px, line-height 1.5

Code / Logs / Digests: 12px, line-height 1.45, overflow-wrap: anywhere

4. Layout & Spacing Grid
Base Unit: 4px grid (8px, 12px, 16px, 24px).

Top Bar (height: 48px, fixed):

Left: App title (Honjo) + Environment badge.

Right: Active Node count (e.g., 3/3 Nodes Online), Pending ACC counter badge.

Main Workspace (Desktop >= 1024px — Split-Pane):

Left Pane (width: 340px fixed, scrollable):

Filter bar: Status (pending_acc, approved, verified, all) & Severity (critical, high, medium).

Compact ACC Queue List: Each item shows severity dot, domain + node_id (mono), short finding summary, and TTL remaining.

Selected item has 2px solid var(--status-info) left border and --bg-surface-hover.

Right Pane (flex: 1, split vertically or tabbed into 2 clear zones):

Zone A — Finding & Gate ACC Detail:

Header: Finding title, node_id, domain, status badge, TTL countdown.

Evidence & Compatibility block: Monospace snippet + explicit compatibility verdict (PASSED / CONFLICT / RESTART REQUIRED).

Execution Plan Card: Action enum (quarantine_file, patch_pkg, reload_svc), exact target_path, and precondition_digest.

Action Bar: Reject (secondary/outline) and ACC & Sign (primary, triggers confirmation).

Zone B — Ad-Hoc Scoped Chat Panel:

Context banner showing locked scope (e.g., Scope: web-a.com on node-01 | Read-Only Tools Active | 0/8 calls).

Message stream distinguishing User, Assistant, and collapsible ReadOnlyTool call/result cards (mono).

Input box at bottom with Enter to send, Shift+Enter for newline.

Responsive (< 1024px): Stack panes vertically with clear tab toggle between Queue, Detail, and Chat.

5. Critical Interaction Patterns & Safety Guards
ACC Confirmation Guard (Anti-Misclick):

Clicking ACC & Sign MUST NOT immediately sign the bundle.

Open a compact inline confirmation bar or modal displaying:

action_type + target_path

node_id

precondition_digest (first 16 chars + copy button)

expires_at

Require explicit click on Confirm & Sign (Ed25519) to execute.

Expired / Drift State:

If now > expires_at, disable ACC & Sign button immediately and display an EXPIRED — Re-scan Required badge.

Required UI States:

Empty State: Clear, concise operational message (e.g., "No pending ACC jobs. All nodes nominal.").

Loading State: Subtle inline text or 1px linear progress bar (no spinning full-screen overlays).

Error State: High-contrast --bg-critical-subtle banner with exact error message and retry button.

Keyboard Accessibility:

Visible 2px solid var(--status-info) focus ring on all interactive elements (:focus-visible).

Escape closes the ACC confirmation modal.

6. Strict Anti-Patterns (PROHIBITED)
NO decorative gradients, glow effects, glassmorphism (backdrop-filter: blur), or drop shadows.

NO marketing copy, hero sections, illustrations, or emoji clutter in operational headers.

NO bounce, spring, or slide-in animations (transition max 120ms ease for hover/focus only).

NO auto-executing actions from chat responses; chat can only propose a revised plan card that still requires the ACC & Sign flow.
