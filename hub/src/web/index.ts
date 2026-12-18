import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const WEB_DIR = dirname(fileURLToPath(import.meta.url));
const STYLES_CSS = readFileSync(resolve(WEB_DIR, "styles.css"), "utf8");
const APP_JS = readFileSync(resolve(WEB_DIR, "app.js"), "utf8");

export function getConsoleStylesCss(): string {
  return STYLES_CSS;
}

export function getConsoleAppJs(): string {
  return APP_JS;
}

export function renderOperationalConsoleHtml(): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Honjo Operational Console</title>
  <link rel="stylesheet" href="/styles.css">
</head>
<body>
  <a class="skip-link" href="#main-workspace">Skip to main workspace</a>

  <header class="topbar">
    <div class="topbar-left">
      <h1 class="app-title">Honjo</h1>
      <span class="badge mono">PHASE 5 CONSOLE</span>
    </div>

    <div class="topbar-right">
      <form id="auth-form" class="auth-bar">
        <label class="field-label" for="admin-token-input">Admin Token</label>
        <input
          id="admin-token-input"
          class="input-control mono"
          type="password"
          autocomplete="off"
          placeholder="Bearer token"
          required
        >
        <button type="submit" class="btn">Connect &amp; Sync</button>
      </form>
      <span id="nodes-online-badge" class="badge badge-safe mono">0/0 Nodes Online</span>
      <span id="pending-acc-badge" class="badge badge-medium mono">0 Pending ACC</span>
    </div>
  </header>

  <div id="loading-wrap" hidden aria-live="polite">
    <div class="loading-bar"></div>
    <div id="loading-text" class="loading-status">Loading ACC queue...</div>
  </div>

  <div id="error-banner" class="error-banner" role="alert" hidden>
    <span id="error-text"></span>
    <button id="btn-retry" type="button" class="btn btn-danger">Retry</button>
  </div>

  <nav class="mobile-tabs" aria-label="Workspace panels">
    <button id="tab-queue" type="button" role="tab" aria-selected="true" class="tab-btn">Queue</button>
    <button id="tab-detail" type="button" role="tab" aria-selected="false" class="tab-btn">Gate ACC</button>
    <button id="tab-chat" type="button" role="tab" aria-selected="false" class="tab-btn">Scoped Chat</button>
    <button id="tab-assets" type="button" role="tab" aria-selected="false" class="tab-btn">Assets (iTop Export)</button>
  </nav>

  <main id="main-workspace" class="workspace">
    <section id="pane-queue" class="left-pane" aria-labelledby="heading-queue">
      <h2 id="heading-queue" class="section-header">ACC Queue</h2>

      <div class="filter-grid">
        <div class="filter-field">
          <label class="field-label" for="filter-status">Status</label>
          <select id="filter-status" class="select-control">
            <option value="pending_acc">pending_acc</option>
            <option value="approved">approved</option>
            <option value="verified">verified</option>
            <option value="all">all</option>
          </select>
        </div>

        <div class="filter-field">
          <label class="field-label" for="filter-severity">Severity</label>
          <select id="filter-severity" class="select-control">
            <option value="all">all</option>
            <option value="critical">critical</option>
            <option value="high">high</option>
            <option value="medium">medium</option>
          </select>
        </div>
      </div>

      <div id="queue-empty" class="empty-box">
        No pending ACC jobs. All nodes nominal. Connect with your Admin Token or lock a domain in Scoped Chat to investigate.
      </div>
      <ul id="queue-list" class="queue-list"></ul>
    </section>

    <div class="right-pane">
      <section id="zone-detail" class="zone-panel pane-hidden-mobile" aria-labelledby="heading-detail">
        <h2 id="heading-detail" class="section-header">Finding &amp; Gate ACC Detail</h2>

        <div id="detail-empty" class="empty-box">
          Select a finding from the ACC Queue to inspect evidence, compatibility status, precondition digest, and Ed25519 signing controls.
        </div>

        <div id="detail-content" hidden>
          <div class="detail-header">
            <div>
              <h3 id="detail-title" class="detail-title"></h3>
              <div class="mono">
                Node: <span id="detail-node"></span> | Domain: <span id="detail-domain"></span> | Status: <span id="detail-status"></span>
              </div>
            </div>
            <span id="detail-ttl" class="badge badge-medium mono"></span>
          </div>

          <div class="meta-grid">
            <div class="meta-box">
              <div class="section-header">Compatibility Check</div>
              <div><span id="detail-compat-verdict" class="badge mono"></span></div>
              <p id="detail-compat-notes"></p>
            </div>

            <div class="meta-box">
              <div class="section-header">Execution Plan Card</div>
              <div class="mono">Action: <strong id="plan-action"></strong></div>
              <div class="mono">Target: <span id="plan-target"></span></div>
              <div class="mono">Precondition SHA-256: <span id="plan-digest"></span></div>
              <div class="mono">Expires At: <span id="plan-expires"></span></div>
              <div class="mono">Ed25519 Signature: <span id="plan-signature"></span></div>
            </div>
          </div>

          <div>
            <div class="section-header">Untrusted Node Evidence</div>
            <pre id="detail-evidence" class="code-block"></pre>
          </div>

          <div id="execution-result-wrap" hidden>
            <div class="section-header">Execution &amp; Post-Check Verification</div>
            <div class="meta-box">
              <div class="mono">Status: <strong id="execution-result-status"></strong> | Rollback Performed: <span id="execution-result-rollback"></span></div>
              <div class="mono">Observed Precondition SHA-256: <span id="execution-result-digest"></span></div>
              <div class="mono">Completed At: <span id="execution-result-completed"></span></div>
            </div>
            <pre id="execution-result-detail" class="code-block"></pre>
          </div>

          <div class="action-bar">
            <button id="btn-reject" type="button" class="btn btn-danger">Reject</button>
            <button id="btn-open-acc" type="button" class="btn btn-primary">ACC &amp; Sign</button>
          </div>

          <div id="acc-confirm-guard" class="confirm-guard" role="dialog" aria-labelledby="confirm-heading" hidden>
            <div id="confirm-heading" class="section-header">Confirm Ed25519 Bundle Signing (Press Escape to cancel)</div>
            <div class="confirm-row mono">Plan: <span id="confirm-action-target"></span></div>
            <div class="confirm-row mono">Node: <span id="confirm-node"></span> | Expires: <span id="confirm-expires"></span></div>
            <div class="confirm-row mono">
              Digest Prefix: <span id="confirm-digest-short"></span>
              <button id="btn-copy-digest" type="button" class="btn">Copy Full SHA-256</button>
            </div>
            <div class="action-bar">
              <button id="btn-cancel-acc" type="button" class="btn">Cancel</button>
              <button id="btn-confirm-sign" type="button" class="btn btn-primary">Confirm &amp; Sign (Ed25519)</button>
            </div>
          </div>
        </div>
      </section>

      <section id="zone-chat" class="zone-panel pane-hidden-mobile" aria-labelledby="heading-chat">
        <h2 id="heading-chat" class="section-header">Ad-Hoc Scoped Chat (Read-Only Diagnostics)</h2>

        <form id="scope-form" class="scope-form">
          <div class="scope-field">
            <label class="field-label" for="chat-domain-input">Investigated Domain (auto-resolves node_id &amp; docroot)</label>
            <input
              id="chat-domain-input"
              class="input-control mono"
              type="text"
              placeholder="tenant-a.example.com"
            >
          </div>
          <div class="action-bar">
            <button type="submit" class="btn">Lock Scope</button>
            <button id="btn-general-chat" type="button" class="btn">General Chat (Laptri)</button>
          </div>
        </form>

        <div id="chat-scope-banner" class="scope-banner mono" aria-live="polite"></div>

        <div id="chat-stream" class="chat-stream" aria-live="polite"></div>

        <form id="chat-form" class="chat-compose">
          <label class="field-label" for="chat-message-input">Investigation Prompt (Enter to send, Shift+Enter for newline)</label>
          <textarea
            id="chat-message-input"
            class="textarea-control"
            placeholder="Inspect recent modified PHP files or tail vhost error log..."
            disabled
          ></textarea>
          <div class="action-bar">
            <button id="btn-chat-send" type="submit" class="btn btn-primary" disabled>Send Read-Only Query</button>
          </div>
        </form>
      </section>
    </div>

    <section id="zone-assets" class="zone-panel assets-panel pane-hidden" aria-labelledby="heading-assets">
      <h2 id="heading-assets" class="section-header">Assets (iTop Export)</h2>

      <div class="action-bar">
        <button id="btn-export-servers" type="button" class="btn">Export CSV: Servers</button>
        <button id="btn-export-services" type="button" class="btn">Export CSV: Services</button>
        <button id="btn-export-domains" type="button" class="btn">Export CSV: Domains</button>
      </div>

      <div class="baseline-panel" aria-labelledby="heading-baseline">
        <h3 id="heading-baseline" class="section-header">iTop Baseline &amp; Sync Status</h3>
        <div class="filter-grid">
          <div class="filter-field">
            <label class="field-label" for="baseline-type">Asset Type</label>
            <select id="baseline-type" class="select-control">
              <option value="servers">servers</option>
              <option value="services">services</option>
              <option value="domains">domains</option>
            </select>
          </div>
          <div class="filter-field">
            <label class="field-label" for="baseline-file">Upload iTop Baseline CSV (max 5 MB)</label>
            <input id="baseline-file" class="input-control" type="file" accept=".csv,text/csv">
          </div>
        </div>
        <div class="action-bar">
          <button id="btn-baseline-upload" type="button" class="btn">Upload Baseline CSV</button>
          <button id="btn-baseline-autofill" type="button" class="btn">Auto-Fill Metadata from Baseline</button>
          <button id="btn-export-delta" type="button" class="btn btn-primary">Export Delta CSV (New + Drift)</button>
          <button id="btn-export-full" type="button" class="btn">Export Full Merged CSV</button>
        </div>
        <div id="baseline-info" class="meta-box mono">No baseline uploaded for servers yet.</div>
        <div id="baseline-summary" class="badge-row" aria-live="polite"></div>
        <div class="table-scroll">
          <table class="asset-table" aria-describedby="heading-baseline">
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
      </div>

      <div id="assets-empty" class="empty-box" hidden>
        No nodes reported yet. Connect an Agent and sync telemetry to populate assets.
      </div>

      <div class="table-scroll">
        <table class="asset-table" aria-describedby="heading-assets">
          <thead>
            <tr>
              <th scope="col">Node ID</th>
              <th scope="col">Asset Name</th>
              <th scope="col">Codename</th>
              <th scope="col">Brand/Model</th>
              <th scope="col">SN</th>
              <th scope="col">Services</th>
              <th scope="col">Domains</th>
              <th scope="col">Actions</th>
            </tr>
          </thead>
          <tbody id="asset-table-body"></tbody>
        </table>
      </div>

      <form id="asset-edit-form" class="asset-edit-form" hidden>
        <h3 class="section-header">Edit Asset Metadata: <span id="asset-edit-node" class="mono"></span></h3>
        <div class="filter-field">
          <label class="field-label" for="asset-field-name">Asset Name</label>
          <input id="asset-field-name" class="input-control mono" type="text" maxlength="256">
        </div>
        <div class="filter-field">
          <label class="field-label" for="asset-field-codename">Codename</label>
          <input id="asset-field-codename" class="input-control mono" type="text" maxlength="256">
        </div>
        <div class="filter-field">
          <label class="field-label" for="asset-field-organization">Organization</label>
          <input id="asset-field-organization" class="input-control mono" type="text" maxlength="256">
        </div>
        <div class="filter-field">
          <label class="field-label" for="asset-field-location">Location</label>
          <input id="asset-field-location" class="input-control mono" type="text" maxlength="256">
        </div>
        <div class="filter-field">
          <label class="field-label" for="asset-field-environment">Environment</label>
          <input id="asset-field-environment" class="input-control mono" type="text" maxlength="256" placeholder="production">
        </div>
        <div class="filter-field">
          <label class="field-label" for="asset-field-serial">Serial Override</label>
          <input id="asset-field-serial" class="input-control mono" type="text" maxlength="256">
        </div>
        <div class="filter-field asset-notes-field">
          <label class="field-label" for="asset-field-notes">Notes</label>
          <textarea id="asset-field-notes" class="textarea-control" maxlength="256"></textarea>
        </div>
        <div class="action-bar">
          <button id="btn-asset-save" type="submit" class="btn btn-primary">Save Metadata</button>
          <button id="btn-asset-cancel" type="button" class="btn">Cancel</button>
        </div>
      </form>
    </section>
  </main>

  <script src="/app.js" defer></script>
</body>
</html>`;
}
