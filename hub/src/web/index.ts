import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const WEB_DIR = dirname(fileURLToPath(import.meta.url));
const STYLES_CSS = readFileSync(resolve(WEB_DIR, "styles.css"), "utf8");
const APP_JS = readFileSync(resolve(WEB_DIR, "app.js"), "utf8");

const FAVICON_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" width="32" height="32">
  <rect x="1" y="1" width="30" height="30" rx="8" fill="#0b0f14"/>
  <rect x="1" y="1" width="30" height="30" rx="8" fill="#10b981" fill-opacity="0.12" stroke="#10b981" stroke-opacity="0.35" stroke-width="1"/>
  <g transform="translate(5.2 5.2) scale(0.9)" fill="none" stroke="#34d399" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">
    <path d="M12 3l7 4v5c0 4.2-2.8 7.5-7 9-4.2-1.5-7-4.8-7-9V7l7-4z"/>
    <path d="M9.5 12.5l1.8 1.8 3.4-3.6"/>
  </g>
</svg>
`;

export function getConsoleStylesCss(): string {
  return STYLES_CSS;
}

export function getConsoleAppJs(): string {
  return APP_JS;
}

export function getConsoleFaviconSvg(): string {
  return FAVICON_SVG;
}

export function renderOperationalConsoleHtml(cspNonce?: string): string {
  const nonceAttr = cspNonce ? ` nonce="${cspNonce.replace(/[^a-zA-Z0-9+/=]/g, "")}"` : "";
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Honjo</title>
  <link rel="icon" type="image/svg+xml" href="/favicon.svg">
  <link rel="stylesheet" href="/styles.css">
  <script${nonceAttr}>
    try {
      var honjoTheme = localStorage.getItem("honjo-theme");
      if (honjoTheme === "light" || honjoTheme === "dark") {
        document.documentElement.setAttribute("data-theme", honjoTheme);
      }
    } catch (e) {}
  </script>
</head>
<body>
  <section id="login-page" class="login-page" aria-labelledby="login-title">
    <div class="login-artwork-pane" aria-hidden="true">
      <div class="login-artwork-brand">
        <span class="login-artwork-mark">
          <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l7 4v5c0 4.2-2.8 7.5-7 9-4.2-1.5-7-4.8-7-9V7l7-4z"/><path d="M9.5 12.5l1.8 1.8 3.4-3.6"/></svg>
        </span>
        <span class="login-artwork-name">Honjo</span>
      </div>

      <div class="login-mesh-wrap">
        <svg class="login-mesh-svg" viewBox="0 0 560 400" fill="none" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Zero-Trust mTLS mesh connecting four webhost nodes to the central Honjo Hub">
          <defs>
            <pattern id="mesh-dots" width="24" height="24" patternUnits="userSpaceOnUse">
              <circle cx="1" cy="1" r="0.9" fill="rgba(148,163,184,0.16)"/>
            </pattern>
            <radialGradient id="core-aura" cx="50%" cy="50%" r="50%">
              <stop offset="0%" stop-color="#10b981" stop-opacity="0.22"/>
              <stop offset="70%" stop-color="#10b981" stop-opacity="0.04"/>
              <stop offset="100%" stop-color="#10b981" stop-opacity="0"/>
            </radialGradient>
          </defs>

          <rect x="0" y="0" width="560" height="400" fill="url(#mesh-dots)"/>
          <circle cx="280" cy="196" r="118" fill="url(#core-aura)"/>
          <circle cx="280" cy="196" r="88" stroke="rgba(148,163,184,0.14)" stroke-width="1" stroke-dasharray="3 5"/>
          <circle cx="280" cy="196" r="154" stroke="rgba(148,163,184,0.09)" stroke-width="1"/>

          <path class="mesh-link" d="M116 98 C 178 98, 198 168, 240 184" stroke="rgba(16,185,129,0.55)" stroke-width="1.5" stroke-dasharray="5 5"/>
          <path class="mesh-link mesh-link-delay-1" d="M444 98 C 382 98, 362 168, 320 184" stroke="rgba(16,185,129,0.55)" stroke-width="1.5" stroke-dasharray="5 5"/>
          <path class="mesh-link mesh-link-delay-2" d="M116 296 C 178 296, 198 224, 240 208" stroke="rgba(16,185,129,0.55)" stroke-width="1.5" stroke-dasharray="5 5"/>
          <path class="mesh-link mesh-link-delay-3" d="M444 296 C 382 296, 362 224, 320 208" stroke="rgba(16,185,129,0.55)" stroke-width="1.5" stroke-dasharray="5 5"/>

          <g class="mesh-badge">
            <rect x="148" y="106" width="66" height="18" rx="4" fill="#0f172a" stroke="#243041"/>
            <text x="181" y="118.5" text-anchor="middle" fill="#cbd5e1" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="8.5" letter-spacing="0.04em">mTLS 1.3</text>
          </g>
          <g class="mesh-badge">
            <rect x="334" y="106" width="88" height="18" rx="4" fill="#0f172a" stroke="#243041"/>
            <text x="378" y="118.5" text-anchor="middle" fill="#cbd5e1" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="8.5" letter-spacing="0.04em">NODE JUNCTION</text>
          </g>
          <g class="mesh-badge">
            <rect x="140" y="268" width="76" height="18" rx="4" fill="#0f172a" stroke="#243041"/>
            <text x="178" y="280.5" text-anchor="middle" fill="#cbd5e1" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="8.5" letter-spacing="0.04em">ZERO-TRUST</text>
          </g>
          <g class="mesh-badge">
            <rect x="342" y="268" width="70" height="18" rx="4" fill="#0f172a" stroke="#243041"/>
            <text x="377" y="280.5" text-anchor="middle" fill="#34d399" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="8.5" letter-spacing="0.04em">HEALTH OK</text>
          </g>

          <g class="mesh-core">
            <circle class="mesh-core-pulse" cx="280" cy="196" r="46" stroke="#10b981" stroke-width="1.2" opacity="0.5"/>
            <polygon points="280,142 326,169 326,223 280,250 234,223 234,169" fill="#0f172a" stroke="#10b981" stroke-width="1.6"/>
            <polygon points="280,153 316,174 316,218 280,239 244,218 244,174" fill="#131c28" stroke="rgba(16,185,129,0.45)" stroke-width="1"/>
            <path d="M270 183h4.5v9.5h11V183h4.5v26h-4.5v-11h-11v11H270z" fill="#f8fafc"/>
            <text x="280" y="268" text-anchor="middle" fill="#94a3b8" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="9.5" font-weight="600" letter-spacing="0.14em">HONJO HUB</text>
          </g>

          <g class="mesh-node">
            <rect x="44" y="72" width="76" height="52" rx="8" fill="#111827" stroke="#334155" stroke-width="1.2"/>
            <rect x="56" y="85" width="38" height="4" rx="2" fill="#475569"/>
            <rect x="56" y="95" width="26" height="4" rx="2" fill="#334155"/>
            <circle cx="106" cy="87" r="3" fill="#10b981"/>
            <text x="56" y="114" fill="#cbd5e1" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="8.5">webhost-01</text>
          </g>
          <g class="mesh-node">
            <rect x="440" y="72" width="76" height="52" rx="8" fill="#111827" stroke="#334155" stroke-width="1.2"/>
            <rect x="452" y="85" width="38" height="4" rx="2" fill="#475569"/>
            <rect x="452" y="95" width="26" height="4" rx="2" fill="#334155"/>
            <circle cx="502" cy="87" r="3" fill="#10b981"/>
            <text x="452" y="114" fill="#cbd5e1" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="8.5">webhost-02</text>
          </g>
          <g class="mesh-node">
            <rect x="44" y="270" width="76" height="52" rx="8" fill="#111827" stroke="#334155" stroke-width="1.2"/>
            <rect x="56" y="283" width="38" height="4" rx="2" fill="#475569"/>
            <rect x="56" y="293" width="26" height="4" rx="2" fill="#334155"/>
            <circle cx="106" cy="285" r="3" fill="#10b981"/>
            <text x="56" y="312" fill="#cbd5e1" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="8.5">webhost-03</text>
          </g>
          <g class="mesh-node">
            <rect x="440" y="270" width="76" height="52" rx="8" fill="#111827" stroke="#334155" stroke-width="1.2"/>
            <rect x="452" y="283" width="38" height="4" rx="2" fill="#475569"/>
            <rect x="452" y="293" width="26" height="4" rx="2" fill="#334155"/>
            <circle cx="502" cy="285" r="3" fill="#10b981"/>
            <text x="452" y="312" fill="#cbd5e1" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="8.5">webhost-04</text>
          </g>
        </svg>
      </div>

      <div class="login-artwork-copy">
        <div class="login-artwork-kicker mono">HONJO</div>
        <h2 class="login-artwork-headline">Hub of Orchestrated Node Junction &amp; Operations</h2>
        <p class="login-artwork-sub">Zero-trust mTLS control plane, read-only diagnostics, and scoped webhost operations.</p>
      </div>
    </div>

    <div class="login-form-pane">
      <div class="login-card">
      <div class="login-brand">
        <span class="logo-mark" aria-hidden="true">
          <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l7 4v5c0 4.2-2.8 7.5-7 9-4.2-1.5-7-4.8-7-9V7l7-4z"/><path d="M9.5 12.5l1.8 1.8 3.4-3.6"/></svg>
        </span>
        <div>
          <h1 id="login-title" class="login-wordmark">Honjo</h1>
          <p class="login-subtitle">Hub of Orchestrated Node Junction &amp; Operations</p>
        </div>
      </div>
      <button id="btn-theme-login" type="button" class="icon-btn theme-toggle-login" aria-label="Toggle theme" title="Toggle light/dark theme">
        <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2"/><path d="M12 20v2"/><path d="M4.9 4.9l1.4 1.4"/><path d="M17.7 17.7l1.4 1.4"/><path d="M2 12h2"/><path d="M20 12h2"/><path d="M4.9 19.1l1.4-1.4"/><path d="M17.7 6.3l1.4-1.4"/></svg>
      </button>
      <form id="login-form" method="post" class="login-form" novalidate>
        <div class="form-field">
          <label class="field-label" for="login-username">Username</label>
          <input id="login-username" class="input-control" type="text" name="username" autocomplete="username" placeholder="admin" required>
        </div>
        <div class="form-field">
          <label class="field-label" for="login-password">Password</label>
          <div class="password-field">
            <input id="login-password" class="input-control" type="password" name="password" autocomplete="current-password" placeholder="Password" required>
            <button id="btn-toggle-password" type="button" class="icon-btn icon-btn-sm" aria-label="Show password" aria-pressed="false">
              <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2 12s3.6-6 10-6 10 6 10 6-3.6 6-10 6-10-6-10-6z"/><circle cx="12" cy="12" r="2.5"/></svg>
            </button>
          </div>
        </div>
        <p id="login-error" class="login-error" role="alert" hidden></p>
        <button id="btn-login-submit" type="submit" class="btn btn-primary login-submit">Sign in</button>
      </form>
      </div>
    </div>
  </section>

  <div id="app-shell" hidden>
  <a class="skip-link" href="#main-workspace">Skip to main workspace</a>

  <header class="topbar">
    <div class="topbar-left">
      <a id="brand-home-link" href="/overview" class="topbar-brand-link" aria-label="Honjo Overview">
        <span class="logo-mark" aria-hidden="true">
          <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l7 4v5c0 4.2-2.8 7.5-7 9-4.2-1.5-7-4.8-7-9V7l7-4z"/><path d="M9.5 12.5l1.8 1.8 3.4-3.6"/></svg>
        </span>
        <h1 class="app-title">Honjo</h1>
      </a>
    </div>

    <nav class="nav-tabs" role="tablist" aria-label="Primary views">
      <button id="tab-overview" type="button" role="tab" data-tab="overview" aria-selected="true" aria-controls="view-overview" tabindex="0" class="nav-tab">
        <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/></svg>
        <span>Overview</span>
      </button>
      <button id="tab-health" type="button" role="tab" data-tab="health" aria-selected="false" aria-controls="view-health" tabindex="-1" class="nav-tab">
        <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 12h4l2.5-6 4 12 2.5-6h5"/></svg>
        <span>Health</span>
      </button>
      <button id="tab-inbox" type="button" role="tab" aria-selected="false" aria-controls="view-inbox" tabindex="-1" class="nav-tab">
        <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 6h16v12H4z"/><path d="M4 8l8 5 8-5"/></svg>
        <span>Inbox</span>
        <span id="tab-inbox-count" class="nav-count mono">0</span>
      </button>
      <button id="tab-chat" type="button" role="tab" aria-selected="false" aria-controls="view-chat" tabindex="-1" class="nav-tab">
        <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12a8 8 0 0 1-8 8H6l-3 2V12a8 8 0 0 1 8-8h2a8 8 0 0 1 8 8z"/></svg>
        <span>Chat</span>
      </button>
      <button id="tab-laptri" type="button" role="tab" aria-selected="false" aria-controls="view-laptri" tabindex="-1" class="nav-tab">
        <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5"/><path d="M9 13h6"/><path d="M9 17h4"/></svg>
        <span>Laptri</span>
      </button>
      <button id="tab-assets" type="button" role="tab" aria-selected="false" aria-controls="view-assets" tabindex="-1" class="nav-tab">
        <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 7l8-4 8 4-8 4-8-4z"/><path d="M4 12l8 4 8-4"/><path d="M4 17l8 4 8-4"/></svg>
        <span>Assets</span>
      </button>
      <button id="tab-website" type="button" role="tab" aria-selected="false" aria-controls="view-website" tabindex="-1" class="nav-tab">
        <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M3 12h18"/><path d="M12 3a14 14 0 0 1 0 18"/><path d="M12 3a14 14 0 0 0 0 18"/></svg>
        <span>Website</span>
      </button>
      <button id="tab-users" type="button" role="tab" aria-selected="false" aria-controls="view-users" tabindex="-1" class="nav-tab" hidden>
        <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="9" cy="8" r="3"/><path d="M3 20c1.2-3 3.4-4.5 6-4.5s4.8 1.5 6 4.5"/><circle cx="17" cy="9" r="2.2"/><path d="M15.5 16c1.9.3 3.6 1.6 4.5 4"/></svg>
        <span>Users</span>
      </button>
    </nav>

    <div class="topbar-right">
      <span id="nodes-online-badge" class="status-pill mono"><span class="status-dot status-dot-online" aria-hidden="true"></span><span id="nodes-online-text">0 Online</span></span>
      <span id="nodes-degraded-badge" class="status-pill status-pill-warn mono" hidden><span id="nodes-degraded-text">0 Degraded</span></span>
      <span id="nodes-offline-badge" class="status-pill status-pill-danger mono" hidden><span id="nodes-offline-text">0 Offline</span></span>
      <span id="pending-acc-badge" class="status-pill status-pill-warn mono">0 Pending ACC</span>
      <button id="btn-theme-toggle" type="button" class="icon-btn" aria-label="Toggle theme" title="Toggle light/dark theme">
        <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2"/><path d="M12 20v2"/><path d="M4.9 4.9l1.4 1.4"/><path d="M17.7 17.7l1.4 1.4"/><path d="M2 12h2"/><path d="M20 12h2"/><path d="M4.9 19.1l1.4-1.4"/><path d="M17.7 6.3l1.4-1.4"/></svg>
      </button>
      <span id="account-chip" class="status-pill mono">
        <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="8" r="3.5"/><path d="M5 20c1.5-3.5 4-5 7-5s5.5 1.5 7 5"/></svg>
        <span id="account-username">admin</span>
      </span>
      <button id="btn-signout" type="button" class="btn btn-ghost btn-sm" aria-label="Sign out">
        <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10 4H6a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h4"/><path d="M15 16l4-4-4-4"/><path d="M19 12H9"/></svg>
        <span>Sign out</span>
      </button>
    </div>
  </header>

  <div id="loading-wrap" class="loading-wrap" hidden aria-live="polite">
    <div class="loading-bar"></div>
    <div id="loading-text" class="loading-status"></div>
  </div>

  <div id="error-banner" class="error-banner" role="alert" hidden>
    <span class="error-dot" aria-hidden="true">!</span>
    <span id="error-text" class="error-text"></span>
    <div class="error-actions">
      <button id="btn-retry" type="button" class="btn btn-ghost btn-sm">Retry</button>
      <button id="btn-error-dismiss" type="button" class="icon-btn icon-btn-sm" aria-label="Dismiss error">
        <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" aria-hidden="true"><path d="M6 6l12 12"/><path d="M18 6L6 18"/></svg>
      </button>
    </div>
  </div>

  <main id="main-workspace" class="main-shell">
    <section id="view-overview" class="view view-overview" aria-labelledby="heading-overview">
      <div class="overview-shell">
        <div class="health-head">
          <div>
            <h2 id="heading-overview" class="view-title">Overview</h2>
            <p class="view-sub">Action-oriented summary across webhosts, pending approvals, alerts, and websites</p>
          </div>
          <div class="health-head-actions">
            <span id="overview-updated-at" class="view-sub mono"></span>
            <button id="btn-overview-refresh" type="button" class="icon-btn" aria-label="Refresh overview" title="Refresh overview">
              <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 11a8 8 0 1 0-2.3 5.7"/><path d="M20 4v7h-7"/></svg>
            </button>
          </div>
        </div>

        <div id="overview-kpi-grid" class="overview-kpi-grid" aria-live="polite"></div>

        <div class="overview-main-grid">
          <section class="overview-panel" aria-labelledby="overview-attention-title">
            <div class="overview-panel-head">
              <div>
                <div class="section-label">Priority Queue</div>
                <h3 id="overview-attention-title" class="overview-panel-title">Needs Attention</h3>
              </div>
              <span id="overview-attention-count" class="pill mono">0</span>
            </div>
            <div id="overview-attention-list" class="attention-list"></div>
          </section>

          <section class="overview-panel" aria-labelledby="overview-fleet-title">
            <div class="overview-panel-head">
              <div>
                <div class="section-label">Infrastructure</div>
                <h3 id="overview-fleet-title" class="overview-panel-title">Fleet Matrix</h3>
              </div>
              <span id="overview-fleet-count" class="pill mono">0</span>
            </div>
            <div id="overview-fleet-list" class="fleet-matrix-list"></div>
          </section>
        </div>
      </div>
    </section>

    <section id="view-health" class="view view-health" aria-labelledby="heading-health" hidden>
      <div class="health-shell">
        <div class="health-head">
          <div>
            <h2 id="heading-health" class="view-title">Health</h2>
            <p class="view-sub">Operational health, 3-tier heartbeats, and live alerting per webhost</p>
          </div>
          <div class="health-head-actions">
            <button id="btn-health-update-all" type="button" class="btn btn-ghost btn-sm" hidden>Update All</button>
            <button id="btn-health-add-webhost" type="button" class="btn btn-primary btn-sm">+ Add Webhost</button>
            <span id="health-live-pill" class="pill mono"><span class="status-dot status-dot-online" aria-hidden="true"></span>Live · 30s</span>
            <button id="btn-health-refresh" type="button" class="icon-btn" aria-label="Refresh health" title="Refresh health">
              <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 11a8 8 0 1 0-2.3 5.7"/><path d="M20 4v7h-7"/></svg>
            </button>
          </div>
        </div>
        <div class="health-summary-row">
          <span class="pill badge-safe mono"><span id="health-summary-online">0</span> Online</span>
          <span class="pill badge-drift mono"><span id="health-summary-degraded">0</span> Degraded</span>
          <span class="pill badge-critical mono"><span id="health-summary-offline">0</span> Offline</span>
          <span class="pill badge-orphan mono"><span id="health-summary-alerts">0</span> Open Alerts</span>
        </div>
        <div id="health-alerts-strip" class="health-alerts-strip" hidden>
          <div class="section-label">Open Alerts</div>
          <ul id="health-alerts-list" class="health-alerts-list"></ul>
        </div>
        <div id="health-empty" class="empty-state" hidden>
          <span class="empty-icon" aria-hidden="true">
            <svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M3 12h4l2.5-6 4 12 2.5-6h5"/></svg>
          </span>
          <div class="empty-title">No webhost health data yet</div>
          <div class="empty-sub">Heartbeats from enrolled Agents will populate this view.</div>
        </div>
        <div id="health-table-wrap" class="table-scroll">
          <table class="data-table health-table" aria-describedby="heading-health">
            <thead>
              <tr>
                <th scope="col">WEBHOST</th>
                <th scope="col">LOAD</th>
                <th scope="col">MEMORY</th>
                <th scope="col">DISK</th>
                <th scope="col">INODE</th>
                <th scope="col">SERVICES</th>
                <th scope="col">LAST SEEN</th>
                <th scope="col">ACTIONS</th>
              </tr>
            </thead>
            <tbody id="health-table-body"></tbody>
          </table>
        </div>
      </div>

      <div id="health-services-drawer" class="drawer-backdrop" hidden>
        <aside class="drawer-panel health-services-panel" role="dialog" aria-modal="true" aria-labelledby="services-drawer-title">
          <div class="drawer-head">
            <div>
              <div class="section-label">Webhost Services</div>
              <div class="services-drawer-title-row">
                <h3 id="services-drawer-title" class="drawer-title mono"><span id="services-drawer-node"></span></h3>
                <span id="services-drawer-status" class="pill mono"></span>
              </div>
              <div id="services-drawer-summary" class="drawer-sub mono"></div>
              <div id="services-drawer-seen" class="drawer-sub"></div>
            </div>
            <button id="btn-services-close" type="button" class="icon-btn" aria-label="Close services drawer">
              <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" aria-hidden="true"><path d="M6 6l12 12"/><path d="M18 6L6 18"/></svg>
            </button>
          </div>
          <div class="services-drawer-body">
            <div class="services-filter-bar">
              <input id="services-filter-input" class="input-control input-sm" type="search" placeholder="Search service name" aria-label="Search services">
              <div class="services-filter-pills" role="group" aria-label="Filter services by state">
                <button id="services-filter-all" type="button" class="pill filter-pill" data-services-filter="all" aria-pressed="true">All</button>
                <button id="services-filter-down" type="button" class="pill filter-pill" data-services-filter="down" aria-pressed="false">Down</button>
                <button id="services-filter-active" type="button" class="pill filter-pill" data-services-filter="active" aria-pressed="false">Active</button>
                <button id="services-filter-unknown" type="button" class="pill filter-pill" data-services-filter="unknown" aria-pressed="false">Unknown</button>
              </div>
            </div>
            <div id="services-storage-summary" class="services-storage-summary" hidden></div>
            <div id="services-impact-note" class="services-impact-note" hidden></div>
            <ul id="services-drawer-list" class="services-drawer-list"></ul>
          </div>
          <div class="drawer-footer">
            <button id="btn-services-footer-close" type="button" class="btn btn-ghost">Close</button>
            <button id="btn-services-inspect" type="button" class="btn btn-primary">Inspect in Chat</button>
          </div>
        </aside>
      </div>
    </section>

    <section id="view-inbox" class="view view-inbox" aria-labelledby="heading-inbox" hidden>
      <aside class="queue-rail" aria-label="ACC Queue">
        <div class="rail-head">
          <h2 id="heading-inbox" class="view-title">Inbox</h2>
          <p class="view-sub">Human approval gate for remediation bundles</p>
          <div class="filter-row">
            <select id="filter-status" class="select-control" aria-label="Filter by status">
              <option value="pending_acc" selected>pending_acc</option>
              <option value="approved">approved</option>
              <option value="verified">verified</option>
              <option value="all">all</option>
            </select>
            <select id="filter-severity" class="select-control" aria-label="Filter by severity">
              <option value="all">all severities</option>
              <option value="critical">critical</option>
              <option value="high">high</option>
              <option value="medium">medium</option>
            </select>
          </div>
        </div>

        <div id="queue-empty" class="empty-state">
          <span class="empty-icon" aria-hidden="true">
            <svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M4 6h16v12H4z"/><path d="M4 8l8 5 8-5"/></svg>
          </span>
          <div id="queue-empty-title" class="empty-title">No pending ACC jobs</div>
          <div id="queue-empty-sub" class="empty-sub">All nodes nominal. Lock a domain in Chat or run triage to create a finding.</div>
        </div>
        <ul id="queue-list" class="queue-list"></ul>
      </aside>

      <section class="detail-canvas" aria-labelledby="heading-detail">
        <div id="detail-empty" class="empty-state empty-state-lg">
          <span class="empty-icon" aria-hidden="true">
            <svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l7 4v5c0 4.2-2.8 7.5-7 9-4.2-1.5-7-4.8-7-9V7l7-4z"/><path d="M12 8v5"/><path d="M12 16h.01"/></svg>
          </span>
          <div class="empty-title">Select a finding to review</div>
          <div class="empty-sub">Inspect evidence, compatibility status, precondition digest, and Ed25519 signing controls.</div>
        </div>

        <div id="detail-content" class="detail-content" hidden>
          <div class="detail-top">
            <div>
              <h2 id="detail-title" class="detail-title"></h2>
              <div class="detail-meta mono">
                Node <span id="detail-node"></span>
                <span class="dot-sep"></span>
                Domain <span id="detail-domain"></span>
                <span class="dot-sep"></span>
                <span id="detail-status"></span>
              </div>
            </div>
            <span id="detail-ttl" class="pill pill-warning mono"></span>
          </div>

          <div class="detail-grid">
            <div class="info-card">
              <div class="section-label">Compatibility Check</div>
              <div><span id="detail-compat-verdict" class="pill mono"></span></div>
              <p id="detail-compat-notes" class="muted"></p>
            </div>
            <div class="info-card">
              <div class="section-label">Execution Plan</div>
              <dl class="kv">
                <div><dt>Action</dt><dd class="mono"><strong id="plan-action"></strong></dd></div>
                <div><dt>Target</dt><dd class="mono" id="plan-target"></dd></div>
                <div><dt>Precondition SHA-256</dt><dd class="mono" id="plan-digest"></dd></div>
                <div><dt>Expires At</dt><dd class="mono" id="plan-expires"></dd></div>
                <div><dt>Signature</dt><dd class="mono" id="plan-signature"></dd></div>
              </dl>
            </div>
          </div>

          <div class="evidence-section">
            <div class="section-label">Untrusted Node Evidence</div>
            <pre id="detail-evidence" class="code-block"></pre>
          </div>

          <div id="execution-result-wrap" class="result-card" hidden>
            <div class="section-label">Execution &amp; Post-Check Verification</div>
            <div class="result-grid mono">
              <div>Status <strong id="execution-result-status"></strong></div>
              <div>Rollback <span id="execution-result-rollback"></span></div>
              <div>Observed SHA-256 <span id="execution-result-digest"></span></div>
              <div>Completed <span id="execution-result-completed"></span></div>
            </div>
            <pre id="execution-result-detail" class="code-block"></pre>
          </div>

          <div class="detail-actions">
            <button id="btn-reject" type="button" class="btn btn-ghost">Reject</button>
            <button id="btn-open-acc" type="button" class="btn btn-primary">ACC &amp; Sign</button>
          </div>
        </div>
      </section>

      <div id="acc-confirm-guard" class="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="confirm-heading" hidden>
        <div class="modal-card">
          <div class="modal-head">
            <div>
              <div class="section-label">Confirm</div>
              <h3 id="confirm-heading" class="modal-title">Confirm Ed25519 Bundle Signing</h3>
            </div>
          </div>
          <p class="modal-sub">Press Escape to cancel. This signs the ExecutionBundle with TTL and precondition digest.</p>
          <div class="confirm-rows mono">
            <div><span class="muted">Plan</span> <span id="confirm-action-target"></span></div>
            <div><span class="muted">Node</span> <span id="confirm-node"></span> <span class="dot-sep"></span> <span class="muted">Expires</span> <span id="confirm-expires"></span></div>
            <div><span class="muted">Digest Prefix</span> <span id="confirm-digest-short"></span></div>
          </div>
          <div class="modal-actions">
            <button id="btn-copy-digest" type="button" class="btn btn-ghost btn-sm">Copy Full SHA-256</button>
            <span class="flex-spacer"></span>
            <button id="btn-cancel-acc" type="button" class="btn btn-ghost">Cancel</button>
            <button id="btn-confirm-sign" type="button" class="btn btn-primary">Confirm &amp; Sign (Ed25519)</button>
          </div>
        </div>
      </div>
    </section>

    <section id="view-website" class="view view-health" hidden aria-labelledby="heading-website">
      <div class="health-shell">
        <div class="health-head">
          <div>
            <h2 id="heading-website" class="view-title">Website</h2>
            <p class="view-sub">Discovered domains, PHP runtimes, SSL status, Dual-DNS visibility, and domain uptime across webhosts.</p>
          </div>
          <div class="health-head-actions">
            <button id="btn-website-refresh" type="button" class="btn btn-ghost btn-sm">Refresh</button>
          </div>
        </div>

        <div class="website-toolbar">
          <div class="segmented" role="group" aria-label="Filter website visibility">
            <button id="website-filter-all" type="button" class="seg-btn" aria-pressed="true">All (0)</button>
            <button id="website-filter-public" type="button" class="seg-btn" aria-pressed="false">Public (0)</button>
            <button id="website-filter-internal" type="button" class="seg-btn" aria-pressed="false">Internal (0)</button>
            <button id="website-filter-unpointed" type="button" class="seg-btn" aria-pressed="false">Unpointed (0)</button>
            <button id="website-filter-error" type="button" class="seg-btn" aria-pressed="false">Error (0)</button>
          </div>
          <div class="website-filter-controls">
            <select id="website-filter-webhost" class="select-control mono" aria-label="Filter by webhost">
              <option value="">All Webhosts</option>
            </select>
            <select id="website-filter-php" class="select-control mono" aria-label="Filter by PHP version">
              <option value="">All PHP</option>
            </select>
            <input id="website-filter-search" type="search" class="input-control" placeholder="Search domain or docroot..." aria-label="Search websites">
          </div>
        </div>

        <div class="table-wrap">
          <table class="data-table website-table">
            <colgroup>
              <col style="width:34%">
              <col style="width:18%">
              <col style="width:11%">
              <col style="width:9%">
              <col style="width:18%">
              <col style="width:10%">
            </colgroup>
            <thead>
              <tr>
                <th>WEBSITE</th>
                <th>WEBHOST</th>
                <th>PHP</th>
                <th>SSL</th>
                <th>UPTIME</th>
                <th class="col-actions-right">ACTIONS</th>
              </tr>
            </thead>
            <tbody id="website-tbody"></tbody>
          </table>
        </div>
      </div>

      <div id="website-probe-drawer" class="drawer-backdrop" hidden>
        <aside class="drawer-panel" role="dialog" aria-modal="true" aria-labelledby="website-probe-drawer-title">
          <div class="drawer-head">
            <div>
              <div class="section-label">Domain Uptime &amp; Diagnostics</div>
              <h3 id="website-probe-drawer-title" class="drawer-title mono">-</h3>
              <div id="website-probe-drawer-sub" class="drawer-sub mono"></div>
            </div>
            <button id="btn-website-probe-close" type="button" class="icon-btn" aria-label="Close probe drawer">
              <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" aria-hidden="true"><path d="M6 6l12 12"/><path d="M18 6L6 18"/></svg>
            </button>
          </div>
          <div class="drawer-body">
            <section class="drawer-section" aria-labelledby="website-probe-prtg-heading">
              <h4 id="website-probe-prtg-heading" class="section-label">Uptime Monitoring</h4>
              <dl id="probe-drawer-uptime-dl" class="kv drawer-kv"></dl>
            </section>
            <section class="drawer-section" aria-labelledby="website-probe-meta-heading">
              <h4 id="website-probe-meta-heading" class="section-label">DNS &amp; Vhost Details</h4>
              <dl class="kv drawer-kv">
                <div><dt>Docroot</dt><dd id="probe-drawer-docroot" class="mono drawer-docroot">-</dd></div>
                <div><dt>DNS Visibility</dt><dd id="probe-drawer-dns-status" class="mono">-</dd></div>
                <div><dt>Public IP (Edge)</dt><dd id="probe-drawer-public-ip" class="mono">-</dd></div>
                <div><dt>Internal IP (Origin)</dt><dd id="probe-drawer-internal-ip" class="mono">-</dd></div>
                <div><dt>Runtime &amp; SSL</dt><dd id="probe-drawer-runtime-ssl" class="mono">-</dd></div>
                <div><dt>App Stack</dt><dd id="probe-drawer-stack" class="mono">-</dd></div>
              </dl>
            </section>
          </div>
          <div class="drawer-footer">
            <button id="btn-website-probe-footer-close" type="button" class="btn btn-ghost">Close</button>
          </div>
        </aside>
      </div>
    </section>

    <section id="view-users" class="view view-health" hidden aria-labelledby="heading-users">
      <div class="health-shell">
        <div class="health-head">
          <div>
            <h2 id="heading-users" class="view-title">Users</h2>
            <p class="view-sub">Manage admin, operator, and viewer accounts with webhost or website scope</p>
          </div>
          <div class="health-head-actions">
            <button id="btn-users-new" type="button" class="btn btn-primary btn-sm">+ New User</button>
          </div>
        </div>

        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>USERNAME</th>
                <th>ROLE</th>
                <th>SCOPE</th>
                <th>STATUS</th>
                <th>LAST LOGIN</th>
                <th>ACTIONS</th>
              </tr>
            </thead>
            <tbody id="users-tbody"></tbody>
          </table>
        </div>
      </div>

      <div id="user-modal" class="drawer-backdrop" hidden>
        <div class="drawer-panel" role="dialog" aria-modal="true" aria-labelledby="user-modal-title">
          <div class="drawer-head">
            <h3 id="user-modal-title" class="view-title">New User</h3>
            <button id="btn-user-close" type="button" class="icon-btn" aria-label="Close user modal">
              <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M6 6l12 12"/><path d="M18 6L6 18"/></svg>
            </button>
          </div>
          <form id="user-form" class="drawer-body">
            <label class="field-label" for="user-username">Username</label>
            <input id="user-username" type="text" class="input-control mono" placeholder="e.g. ops-team or pic-site" required>

            <label class="field-label" for="user-password">Password <span id="user-password-hint" class="cell-sub">(min 8 chars)</span></label>
            <input id="user-password" type="password" class="input-control" placeholder="••••••••">

            <label class="field-label" for="user-role">Role</label>
            <select id="user-role" class="select-control">
              <option value="viewer">viewer (Website + Chat only)</option>
              <option value="content">content (Tim Konten - Website, Chat &amp; Site ACC)</option>
              <option value="operator">operator (Ops, no Users/Updates)</option>
              <option value="admin">admin (Full access)</option>
            </select>

            <label class="field-label" style="display:flex;align-items:center;gap:8px;cursor:pointer;">
              <input id="user-all-access" type="checkbox">
              <span>All Webhosts / All Websites</span>
            </label>

            <label class="field-label" for="user-nodes">Allowed Webhosts (comma-separated node IDs)</label>
            <input id="user-nodes" type="text" class="input-control mono" placeholder="webhost-01, webhost-02">

            <label class="field-label" for="user-domains">Allowed Websites (comma-separated domains)</label>
            <input id="user-domains" type="text" class="input-control mono" placeholder="site-a.example.test, site-b.example.test">

            <label class="field-label" style="display:flex;align-items:center;gap:8px;cursor:pointer;">
              <input id="user-active" type="checkbox" checked>
              <span>Active account</span>
            </label>

            <div id="user-modal-error" class="login-error" role="alert" hidden></div>

            <div class="drawer-actions">
              <button id="btn-user-cancel" type="button" class="btn btn-ghost btn-sm">Cancel</button>
              <button type="submit" class="btn btn-primary btn-sm">Save User</button>
            </div>
          </form>
        </div>
      </div>
    </section>

    <section id="view-chat" class="view view-chat-split" hidden aria-labelledby="heading-chat">
      <div class="chat-layout">
        <aside id="chat-sidebar" class="chat-sidebar" aria-label="Chat history">
          <div class="rail-head">
            <h2 id="heading-chat" class="view-title">Chat</h2>
            <p class="view-sub">Read-only webhost-first diagnostics with optional site focus</p>
          </div>
          <div class="chat-sidebar-head">
            <button id="btn-chat-new" type="button" class="btn btn-primary btn-sm chat-new-btn">+ New Chat</button>
            <button id="btn-chat-sidebar-toggle" type="button" class="btn btn-ghost btn-sm chat-sidebar-toggle" aria-label="Toggle chat history">History</button>
          </div>
          <div id="chat-history-list" class="chat-history-list" role="list"></div>
        </aside>
        <div class="chat-shell">
          <div class="chat-toolbar">
            <form id="scope-form" class="scope-form">
              <select id="chat-node-select" class="select-control mono" aria-label="Webhost to lock">
                <option value="">Select a webhost</option>
              </select>
              <select id="chat-domain-input" class="select-control mono" aria-label="Optional focus domain">
                <option value="">All sites (webhost-wide)</option>
              </select>
              <button type="submit" class="btn btn-primary btn-sm">Lock Webhost</button>
              <button id="btn-chat-unlock" type="button" class="btn btn-ghost btn-sm" hidden>Unlock</button>
            </form>
            <div id="chat-scope-meta" class="chat-scope-meta mono" aria-live="polite" hidden>
              <span id="chat-scope-docroot" class="chat-scope-docroot" hidden></span>
              <span id="chat-scope-calls" class="chat-scope-calls"></span>
            </div>
          </div>
          <div id="chat-stream" class="chat-stream" aria-live="polite"></div>

          <form id="chat-form" class="chat-composer">
            <textarea id="chat-message-input" class="composer-input" placeholder="Ask about global PHP, services, persistence, or a focused site..." aria-label="Chat message" disabled></textarea>
            <button id="btn-chat-send" type="submit" class="send-btn" aria-label="Send message" disabled>
              <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 12l16-8-6 16-2.5-6.5L4 12z"/></svg>
            </button>
          </form>
        </div>
      </div>
    </section>

    <section id="view-laptri" class="view view-laptri-split" hidden aria-labelledby="heading-laptri">
      <div class="laptri-layout">
        <aside class="generated-reports laptri-sidebar" aria-labelledby="heading-generated-reports">
          <div class="generated-head">
            <h3 id="heading-generated-reports" class="section-label">Generated Reports</h3>
            <button id="btn-refresh-reports" type="button" class="icon-btn icon-btn-sm" aria-label="Refresh reports" title="Refresh reports">
              <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 11a8 8 0 1 0-2.3 5.7"/><path d="M20 4v7h-7"/></svg>
            </button>
          </div>
          <div class="laptri-reports-scroll">
            <div id="reports-empty" class="empty-state empty-state-sm">
              <span class="empty-icon" aria-hidden="true">
                <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5"/></svg>
              </span>
              <div class="empty-title">No reports yet</div>
              <div class="empty-sub">Generated Laptri files will appear here.</div>
            </div>
            <ul id="reports-list" class="reports-list"></ul>
          </div>
        </aside>

        <div class="chat-shell laptri-chat">
          <div class="laptri-workspace-head">
            <div>
              <h2 id="heading-laptri" class="view-title">Laptri</h2>
              <p class="view-sub">Quarterly reports generated as downloadable Excel workbooks</p>
            </div>
            <span id="laptri-scope-banner" class="pill badge-safe mono laptri-status-pill" aria-live="polite">Session ready</span>
          </div>

          <div id="laptri-stream" class="chat-stream laptri-stream" aria-live="polite"></div>

          <div class="laptri-composer-dock">
            <div class="prompt-chips" aria-label="Quick report prompts">
              <button type="button" class="pill prompt-chip" data-prompt="buatkan laptri Q4 2026">Q4 2026</button>
              <button type="button" class="pill prompt-chip" data-prompt="buatkan laptri Q3 2026">Q3 2026</button>
              <button type="button" class="pill prompt-chip" data-prompt="buatkan laptri last 30 days">Last 30 days</button>
            </div>
            <form id="laptri-form" class="chat-composer">
              <textarea id="laptri-message-input" class="composer-input" placeholder='Ask for a report, e.g. "buatkan laptri Q4 2026"' aria-label="Report request" disabled></textarea>
              <button id="btn-laptri-send" type="submit" class="send-btn" aria-label="Generate report" disabled>
                <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 12l16-8-6 16-2.5-6.5L4 12z"/></svg>
              </button>
            </form>
          </div>
        </div>
      </div>
    </section>

    <section id="view-assets" class="view view-assets" hidden aria-labelledby="heading-assets">
      <div class="assets-shell">
        <div class="assets-head">
          <div>
            <h2 id="heading-assets" class="view-title">Assets</h2>
            <p class="view-sub">CMDB inventory, baseline reconciliation, and CSV handoff</p>
          </div>
          <div class="assets-toolbar">
            <button id="btn-assets-add-webhost" type="button" class="btn btn-ghost btn-sm">+ Add Webhost</button>
            <button id="btn-baseline-autofill" type="button" class="btn btn-ghost btn-sm">Auto-Fill Metadata</button>
            <div class="export-menu">
              <button id="btn-export-menu" type="button" class="btn btn-ghost btn-sm" aria-haspopup="menu" aria-expanded="false">
                Export CSV
                <svg viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6 9l6 6 6-6"/></svg>
              </button>
              <div id="export-dropdown" class="dropdown-menu" role="menu" hidden>
                <button id="btn-export-servers" type="button" class="dropdown-item" role="menuitem">Servers</button>
                <button id="btn-export-services" type="button" class="dropdown-item" role="menuitem">Services</button>
                <button id="btn-export-domains" type="button" class="dropdown-item" role="menuitem">Domains</button>
                <button id="btn-export-delta" type="button" class="dropdown-item" role="menuitem">Delta (New + Drift)</button>
                <button id="btn-export-full" type="button" class="dropdown-item" role="menuitem">Full Merged</button>
              </div>
            </div>
            <button id="btn-baseline-upload" type="button" class="btn btn-primary btn-sm">
              <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 16V4"/><path d="M7 9l5-5 5 5"/><path d="M4 20h16"/></svg>
              Upload Baseline
            </button>
          </div>
        </div>

        <div class="baseline-strip">
          <div class="section-label" id="heading-baseline">iTop Baseline &amp; Sync Status</div>
          <div class="baseline-controls">
            <label class="field-label" for="baseline-type">Asset Type</label>
            <select id="baseline-type" class="select-control">
              <option value="servers">servers</option>
              <option value="services">services</option>
              <option value="domains">domains</option>
            </select>
          </div>
          <div id="baseline-summary" class="badge-row" aria-live="polite"></div>
        </div>
        <div id="baseline-info" class="baseline-info mono">No baseline uploaded for servers yet.</div>

        <div id="diff-table-wrap" class="table-scroll" hidden>
          <table class="data-table" aria-describedby="heading-baseline">
            <thead>
              <tr>
                <th scope="col">Status</th>
                <th scope="col">Name</th>
                <th scope="col">Serial</th>
                <th scope="col">Host / IP</th>
                <th scope="col">Diff (old -&gt; new)</th>
              </tr>
            </thead>
            <tbody id="diff-table-body"></tbody>
          </table>
        </div>

        <div id="assets-empty" class="empty-state" hidden>
          <span class="empty-icon" aria-hidden="true">
            <svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M4 7l8-4 8 4-8 4-8-4z"/><path d="M4 12l8 4 8-4"/><path d="M4 17l8 4 8-4"/></svg>
          </span>
          <div class="empty-title">No nodes reported yet</div>
          <div class="empty-sub">Connect an Agent and sync telemetry to populate assets.</div>
        </div>

        <div id="assets-table-wrap" class="table-scroll">
          <table class="data-table asset-webhost-table" aria-describedby="heading-assets">
            <thead>
              <tr>
                <th scope="col">WEBHOST</th>
                <th scope="col">BRAND / MODEL</th>
                <th scope="col">SPECS</th>
                <th scope="col">STACK &amp; PHP</th>
                <th scope="col">SITES</th>
                <th scope="col">ACTIONS</th>
              </tr>
            </thead>
            <tbody id="asset-table-body"></tbody>
          </table>
        </div>
      </div>

      <div id="asset-drawer" class="drawer-backdrop" hidden>
        <aside class="drawer-panel" role="dialog" aria-modal="true" aria-labelledby="asset-drawer-title">
          <div class="drawer-head">
            <div>
              <div class="section-label">Webhost Details</div>
              <h3 id="asset-drawer-title" class="drawer-title mono"><span id="asset-edit-node"></span></h3>
              <div id="asset-drawer-sub" class="drawer-sub mono"></div>
            </div>
            <button id="btn-asset-close" type="button" class="icon-btn" aria-label="Close drawer">
              <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" aria-hidden="true"><path d="M6 6l12 12"/><path d="M18 6L6 18"/></svg>
            </button>
          </div>
          <form id="asset-edit-form" class="asset-edit-form drawer-form">
          <div class="drawer-body">
          <section class="drawer-section" aria-labelledby="drawer-system-heading">
            <h4 id="drawer-system-heading" class="section-label">System &amp; Global PHP</h4>
            <dl class="kv drawer-kv">
              <div><dt>Hardware</dt><dd id="drawer-hardware" class="mono"></dd></div>
              <div><dt>Serial</dt><dd id="drawer-serial" class="mono"></dd></div>
              <div><dt>Disk</dt><dd id="drawer-disk" class="mono"></dd></div>
              <div><dt>Management IP</dt><dd id="drawer-ip" class="mono"></dd></div>
              <div><dt>Services</dt><dd id="drawer-services" class="mono"></dd></div>
              <div><dt>Global PHP</dt><dd id="drawer-php" class="php-badges"></dd></div>
            </dl>
            <p id="drawer-php-note" class="drawer-note"></p>
          </section>
          <section class="drawer-section" aria-labelledby="drawer-sites-heading">
            <div class="drawer-section-head">
              <h4 id="drawer-sites-heading" class="section-label">Hosted Sites (<span id="hosted-sites-count">0</span>)</h4>
              <input id="hosted-sites-filter" class="input-control input-sm" type="search" placeholder="Filter domains or docroot" aria-label="Filter hosted sites">
            </div>
            <ul id="hosted-sites-list" class="hosted-sites-list"></ul>
          </section>
          <section class="drawer-section" aria-labelledby="drawer-metadata-heading">
            <h4 id="drawer-metadata-heading" class="section-label">Asset Metadata</h4>
            <div class="form-field">
              <label class="field-label" for="asset-field-name">Asset Name</label>
              <input id="asset-field-name" class="input-control mono" type="text" maxlength="256">
            </div>
            <div class="form-field">
              <label class="field-label" for="asset-field-codename">Codename</label>
              <input id="asset-field-codename" class="input-control mono" type="text" maxlength="256">
            </div>
            <div class="form-field">
              <label class="field-label" for="asset-field-organization">Organization</label>
              <input id="asset-field-organization" class="input-control mono" type="text" maxlength="256">
            </div>
            <div class="form-field">
              <label class="field-label" for="asset-field-location">Location</label>
              <input id="asset-field-location" class="input-control mono" type="text" maxlength="256">
            </div>
            <div class="form-field">
              <label class="field-label" for="asset-field-environment">Environment</label>
              <input id="asset-field-environment" class="input-control mono" type="text" maxlength="256" placeholder="production">
            </div>
            <div class="form-field">
              <label class="field-label" for="asset-field-serial">Serial Override</label>
              <input id="asset-field-serial" class="input-control mono" type="text" maxlength="256" placeholder="Leave empty to use detected serial">
            </div>
            <div class="form-field">
              <label class="field-label" for="asset-field-notes">Notes</label>
              <textarea id="asset-field-notes" class="textarea-control" maxlength="256"></textarea>
            </div>
          </section>
          </div>
          <div class="drawer-footer">
            <button id="btn-asset-cancel" type="button" class="btn btn-ghost">Cancel</button>
            <button id="btn-asset-save" type="submit" class="btn btn-primary">Save Changes</button>
          </div>
          </form>
        </aside>
      </div>

      <div id="upload-modal" class="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="upload-modal-title" hidden>
        <div class="modal-card">
          <div class="modal-head">
            <div>
              <div class="section-label">Baseline Import</div>
              <h3 id="upload-modal-title" class="modal-title">Upload iTop Baseline CSV</h3>
            </div>
            <button id="btn-upload-close" type="button" class="icon-btn" aria-label="Close upload dialog">
              <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" aria-hidden="true"><path d="M6 6l12 12"/><path d="M18 6L6 18"/></svg>
            </button>
          </div>
          <p class="modal-sub">Strict RFC 4180 CSV, maximum 5 MB. Extra columns from the old iTop export are preserved on merged export.</p>
          <input id="baseline-file" type="file" accept=".csv,text/csv" hidden>
          <button id="btn-choose-baseline" type="button" class="dropzone">
            <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 16V4"/><path d="M7 9l5-5 5 5"/><path d="M4 20h16"/></svg>
            <span id="baseline-file-label">Choose a CSV file or drop it here</span>
          </button>
          <div class="modal-actions">
            <button id="btn-upload-cancel" type="button" class="btn btn-ghost">Cancel</button>
            <button id="btn-upload-confirm" type="button" class="btn btn-primary">Upload Baseline CSV</button>
          </div>
        </div>
      </div>
    </section>
  </main>

  <div id="enroll-drawer" class="drawer-backdrop" hidden>
    <aside class="drawer-panel" role="dialog" aria-modal="true" aria-labelledby="enroll-drawer-title">
      <div class="drawer-head">
        <div>
          <div class="section-label">Zero-Trust Enrollment</div>
          <h3 id="enroll-drawer-title" class="drawer-title">Add Webhost</h3>
        </div>
        <button id="btn-enroll-close" type="button" class="icon-btn" aria-label="Close enrollment drawer">
          <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" aria-hidden="true"><path d="M6 6l12 12"/><path d="M18 6L6 18"/></svg>
        </button>
      </div>
      <div class="drawer-body enroll-drawer-body">
        <div id="enroll-mirror-card" class="enroll-mirror-card">
          <div class="enroll-mirror-head">
            <span class="section-label">Agent Binary Mirror</span>
            <span id="enroll-mirror-badge" class="pill badge-drift mono">Checking…</span>
          </div>
          <div id="enroll-mirror-detail" class="enroll-history-meta mono">Checking HONJO_RELEASES_DIR…</div>
          <div class="enroll-mirror-actions">
            <button id="btn-sync-release" type="button" class="btn btn-ghost btn-sm">Sync Latest Release</button>
            <span id="enroll-sync-status" class="enroll-history-meta" role="status"></span>
          </div>
        </div>
        <p class="drawer-note">
          Generate a single-use install command. The target server creates its own private key locally and exchanges only a CSR for a signed mTLS certificate bound to this Node ID.
        </p>
        <form id="enroll-form" class="enroll-form">
          <div class="enroll-field">
            <label class="field-label" for="enroll-node-id">Node ID</label>
            <input id="enroll-node-id" type="text" class="text-input mono" placeholder="webhost-04" required pattern="[a-zA-Z0-9._-]{1,64}" autocomplete="off">
          </div>
          <div class="enroll-field">
            <label class="field-label" for="enroll-services">Monitored Services (Optional)</label>
            <input id="enroll-services" type="text" class="text-input mono" placeholder="Auto-detect installed webhost services (or e.g. auto,custom-app)" autocomplete="off">
            <span class="enroll-history-meta">Leave blank to auto-detect installed web servers, lsphp*/php-fpm, databases, mail, and security daemons.</span>
          </div>
          <div class="enroll-field">
            <label class="field-label" for="enroll-ttl">Token TTL</label>
            <select id="enroll-ttl" class="select-control">
              <option value="15" selected>15 minutes</option>
              <option value="60">1 hour</option>
            </select>
          </div>
          <button id="btn-enroll-generate" type="submit" class="btn btn-primary">Generate Install Command</button>
        </form>

        <div id="enroll-result" class="enroll-result" hidden>
          <div class="enroll-result-head">
            <span class="section-label">One-Line Install Command</span>
            <span id="enroll-result-ttl" class="pill badge-safe mono"></span>
          </div>
          <pre id="enroll-command-box" class="enroll-command-box mono"></pre>
          <div class="enroll-result-actions">
            <button id="btn-enroll-copy" type="button" class="btn btn-ghost btn-sm">Copy Command</button>
            <span id="enroll-copy-status" class="enroll-copy-status" role="status"></span>
          </div>
        </div>

        <div class="enroll-history">
          <div class="section-label">Recent Enrollment Tokens</div>
          <ul id="enroll-history-list" class="enroll-history-list"></ul>
          <p id="enroll-history-empty" class="enroll-history-empty">No enrollment tokens generated yet.</p>
        </div>
      </div>
      <div class="drawer-footer">
        <button id="btn-enroll-footer-close" type="button" class="btn btn-ghost">Close</button>
      </div>
    </aside>
  </div>

  </div>

  <div id="confirm-dialog" class="modal-backdrop confirm-dialog-backdrop" role="dialog" aria-modal="true" aria-labelledby="confirm-dialog-title" aria-describedby="confirm-dialog-message" hidden>
    <div class="modal-card confirm-dialog-card">
      <div class="modal-head">
        <div>
          <div id="confirm-dialog-eyebrow" class="section-label">Confirmation</div>
          <h3 id="confirm-dialog-title" class="modal-title">Confirm Action</h3>
        </div>
        <button id="btn-confirm-dialog-close" type="button" class="icon-btn" aria-label="Close confirmation dialog">
          <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" aria-hidden="true"><path d="M6 6l12 12"/><path d="M18 6L6 18"/></svg>
        </button>
      </div>
      <div id="confirm-dialog-subject-wrap" class="confirm-dialog-subject-wrap" hidden>
        <span id="confirm-dialog-subject" class="confirm-dialog-subject mono"></span>
      </div>
      <p id="confirm-dialog-message" class="confirm-dialog-message"></p>
      <div class="modal-actions confirm-dialog-actions">
        <button id="btn-confirm-dialog-cancel" type="button" class="btn btn-ghost">Cancel</button>
        <button id="btn-confirm-dialog-confirm" type="button" class="btn btn-danger-solid">Confirm</button>
      </div>
    </div>
  </div>

  <script src="/app.js" defer></script>
</body>
</html>`;
}

export function renderPublicStatusHtml(cspNonce?: string): string {
  const nonceAttr = cspNonce ? ` nonce="${cspNonce.replace(/[^a-zA-Z0-9+/=]/g, "")}"` : "";
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Honjo Status</title>
  <link rel="icon" type="image/svg+xml" href="/favicon.svg">
  <link rel="stylesheet" href="/styles.css">
  <script${nonceAttr}>
    try {
      var honjoTheme = localStorage.getItem("honjo-theme");
      if (honjoTheme === "light" || honjoTheme === "dark") {
        document.documentElement.setAttribute("data-theme", honjoTheme);
      }
    } catch (e) {}
  </script>
</head>
<body data-page="public-status">
  <div id="public-status-page" class="status-shell">
    <header class="status-topbar">
      <div class="status-topbar-inner">
        <div class="status-brand">
          <span class="status-brand-mark" aria-hidden="true">
            <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l7 4v5c0 4.2-2.8 7.5-7 9-4.2-1.5-7-4.8-7-9V7l7-4z"/><path d="M9.5 12.5l1.8 1.8 3.4-3.6"/></svg>
          </span>
          <div>
            <h1 class="status-brand-title">Honjo Status</h1>
            <p class="status-brand-subtitle">Live availability &amp; response latency</p>
          </div>
        </div>
        <div class="status-topbar-actions">
          <span id="status-refresh-meta" class="status-refresh-meta mono">Auto-refresh 60s</span>
          <button id="btn-status-theme" type="button" class="btn btn-ghost btn-sm" aria-label="Toggle color theme">Theme</button>
          <button id="btn-status-refresh" type="button" class="btn btn-ghost btn-sm">Refresh</button>
        </div>
      </div>
    </header>

    <main class="status-main">
      <section id="status-banner" class="status-banner status-banner-operational" aria-live="polite">
        <div class="status-banner-left">
          <span id="status-banner-dot" class="status-banner-dot" aria-hidden="true"></span>
          <div>
            <h2 id="status-banner-title" class="status-banner-title">Loading status...</h2>
            <p id="status-banner-sub" class="status-banner-sub">Checking webhosts and public websites.</p>
          </div>
        </div>
        <div id="status-banner-updated" class="status-banner-updated mono">-</div>
      </section>

      <section class="status-kpi-row" aria-label="Status summary">
        <div class="status-kpi-card">
          <span class="status-kpi-label">Webhosts</span>
          <strong id="status-kpi-webhosts" class="status-kpi-value mono">-</strong>
        </div>
        <div class="status-kpi-card">
          <span class="status-kpi-label">Public Websites</span>
          <strong id="status-kpi-websites" class="status-kpi-value mono">-</strong>
        </div>
        <div class="status-kpi-card">
          <span class="status-kpi-label">Average Uptime</span>
          <strong id="status-kpi-uptime" class="status-kpi-value mono">-</strong>
        </div>
        <div class="status-kpi-card">
          <span class="status-kpi-label">Active Issues</span>
          <strong id="status-kpi-issues" class="status-kpi-value mono">-</strong>
        </div>
      </section>

      <section class="status-controls">
        <div class="status-filter-tabs" role="tablist" aria-label="Monitor filter">
          <button type="button" class="status-tab is-active" data-status-filter="all" role="tab" aria-selected="true">All</button>
          <button type="button" class="status-tab" data-status-filter="webhosts" role="tab" aria-selected="false">Webhosts</button>
          <button type="button" class="status-tab" data-status-filter="websites" role="tab" aria-selected="false">Websites</button>
          <button type="button" class="status-tab" data-status-filter="issues" role="tab" aria-selected="false">Issues</button>
        </div>
        <input id="status-search" type="search" class="status-search-input" placeholder="Search domain or webhost..." aria-label="Search monitors">
      </section>

      <div id="status-error" class="status-error" role="alert" hidden></div>

      <section id="status-webhosts-section" class="status-group">
        <div class="status-group-head">
          <h3 class="status-group-title">Webhosts</h3>
          <span id="status-webhosts-count" class="status-group-count mono">0</span>
        </div>
        <div id="status-webhosts-list" class="status-monitor-list"></div>
      </section>

      <section id="status-websites-section" class="status-group">
        <div class="status-group-head">
          <h3 class="status-group-title">Public Websites</h3>
          <span id="status-websites-count" class="status-group-count mono">0</span>
        </div>
        <div id="status-websites-list" class="status-monitor-list"></div>
      </section>

      <p id="status-empty" class="status-empty" hidden>No monitors match the current filter.</p>
    </main>

    <footer class="status-footer">
      <span>Honjo Status Page</span>
      <span class="mono">48-tick heartbeat history · Auto-refresh every 60s</span>
    </footer>
  </div>

  <script src="/app.js" defer></script>
</body>
</html>`;
}
