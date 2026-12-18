(() => {
  const state = {
    authenticated: false,
    username: "",
    jobs: [],
    selectedJobId: null,
    confirmingJobId: null,
    activeTab: "inbox",
    chatSession: null,
    chatMode: "general",
    lastTurnCallsCount: 0,
    loading: false,
    error: null,
    assets: [],
    editingNodeId: null,
    diffData: null,
    baselineFile: null,
  };

  const el = (id) => document.getElementById(id);

  const ICONS = {
    inbox: '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 6h16v12H4z"/><path d="M4 8l8 5 8-5"/></svg>',
    chat: '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12a8 8 0 0 1-8 8H6l-3 2V12a8 8 0 0 1 8-8h2a8 8 0 0 1 8 8z"/></svg>',
    assets: '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 7l8-4 8 4-8 4-8-4z"/><path d="M4 12l8 4 8-4"/><path d="M4 17l8 4 8-4"/></svg>',
    file: '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5"/><path d="M9 13h6"/><path d="M9 17h4"/></svg>',
    emptyInbox: '<svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 6h16v12H4z"/><path d="M4 8l8 5 8-5"/></svg>',
    emptyShield: '<svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3l7 4v5c0 4.2-2.8 7.5-7 9-4.2-1.5-7-4.8-7-9V7l7-4z"/><path d="M12 8v5"/><path d="M12 16h.01"/></svg>',
    emptyChat: '<svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12a8 8 0 0 1-8 8H6l-3 2V12a8 8 0 0 1 8-8h2a8 8 0 0 1 8 8z"/></svg>',
    emptyAssets: '<svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 7l8-4 8 4-8 4-8-4z"/><path d="M4 12l8 4 8-4"/><path d="M4 17l8 4 8-4"/></svg>',
  };

  function setLoading(isLoading, label) {
    state.loading = isLoading;
    const wrap = el("loading-wrap");
    const txt = el("loading-text");
    if (wrap && txt) {
      wrap.hidden = !isLoading;
      txt.textContent = isLoading ? (label || "Syncing Hub state...") : "";
    }
  }

  function setError(message) {
    const text = message && String(message).trim().length > 0 ? String(message) : null;
    if (text === "unauthorized_admin") {
      return;
    }
    state.error = text;
    const banner = el("error-banner");
    const msgEl = el("error-text");
    if (banner && msgEl) {
      banner.hidden = !text;
      msgEl.textContent = text || "";
    }
  }

  function setLoginError(message) {
    const err = el("login-error");
    if (!err) {
      return;
    }
    err.hidden = !message;
    err.textContent = message || "";
  }

  function showLoginPage(message) {
    state.authenticated = false;
    state.username = "";
    const loginPage = el("login-page");
    const appShell = el("app-shell");
    if (loginPage) {
      loginPage.hidden = false;
    }
    if (appShell) {
      appShell.hidden = true;
    }
    setError(null);
    setLoginError(message || "");
    const passwordInput = el("login-password");
    if (passwordInput) {
      passwordInput.value = "";
    }
    const userInput = el("login-username");
    if (userInput && userInput.value.trim().length === 0) {
      userInput.value = "admin";
    }
    setTimeout(() => {
      const focusTarget = userInput && userInput.value.trim().length === 0 ? userInput : el("login-password");
      if (focusTarget) {
        focusTarget.focus();
      }
    }, 0);
  }

  function clearSessionState() {
    state.jobs = [];
    state.selectedJobId = null;
    state.confirmingJobId = null;
    state.chatSession = null;
    state.lastTurnCallsCount = 0;
    state.assets = [];
    state.diffData = null;
    state.editingNodeId = null;
    state.baselineFile = null;
  }

  function showAppShell(username) {
    state.authenticated = true;
    state.username = username || "admin";
    const loginPage = el("login-page");
    const appShell = el("app-shell");
    if (loginPage) {
      loginPage.hidden = true;
    }
    if (appShell) {
      appShell.hidden = false;
    }
    const usernameEl = el("account-username");
    if (usernameEl) {
      usernameEl.textContent = state.username;
    }
    setLoginError("");
    setError(null);
  }

  function handleUnauthorized() {
    clearSessionState();
    showLoginPage("Session expired. Please sign in again.");
  }

  async function apiCall(path, options = {}) {
    const headers = {
      ...(options.body !== undefined ? { "content-type": "application/json" } : {}),
      ...(options.headers || {}),
    };
    const resp = await fetch(path, {
      credentials: "same-origin",
      ...options,
      headers,
    });
    const payload = await resp.json().catch(() => ({}));
    if (resp.status === 401) {
      handleUnauthorized();
      throw new Error("unauthorized_admin");
    }
    if (!resp.ok) {
      throw new Error(payload.message || payload.error || `HTTP ${resp.status}`);
    }
    return payload;
  }

  async function authenticatedFetch(path, options = {}) {
    const resp = await fetch(path, {
      credentials: "same-origin",
      ...options,
    });
    if (resp.status === 401) {
      handleUnauthorized();
      throw new Error("unauthorized_admin");
    }
    return resp;
  }

  function formatRemainingTtl(expiresIso) {
    const diffMs = Date.parse(expiresIso) - Date.now();
    if (Number.isNaN(diffMs) || diffMs <= 0) {
      return { expired: true, text: "EXPIRED" };
    }
    const totalSecs = Math.floor(diffMs / 1000);
    const mins = Math.floor(totalSecs / 60);
    const secs = totalSecs % 60;
    return { expired: false, text: `TTL ${mins}m ${secs}s` };
  }

  function switchTab(tabName) {
    state.activeTab = tabName;
    const tabs = ["inbox", "chat", "assets"];
    for (const name of tabs) {
      const btn = el(`tab-${name}`);
      if (btn) {
        btn.setAttribute("aria-selected", String(name === tabName));
      }
    }
    const viewInbox = el("view-inbox");
    const viewChat = el("view-chat");
    const viewAssets = el("view-assets");
    if (viewInbox) {
      viewInbox.hidden = tabName !== "inbox";
    }
    if (viewChat) {
      viewChat.hidden = tabName !== "chat";
    }
    if (viewAssets) {
      viewAssets.hidden = tabName !== "assets";
    }
    if (tabName === "assets" && state.authenticated) {
      void loadAssets();
      void loadDiff();
    }
  }

  function setChatMode(mode) {
    state.chatMode = mode;
    const generalBtn = el("btn-general-chat");
    const scopedBtn = el("btn-scoped-mode");
    const scopeForm = el("scope-form");
    if (generalBtn) {
      generalBtn.setAttribute("aria-pressed", String(mode === "general"));
    }
    if (scopedBtn) {
      scopedBtn.setAttribute("aria-pressed", String(mode === "scoped"));
    }
    if (scopeForm) {
      scopeForm.hidden = mode !== "scoped";
    }
  }

  // ---------- Chat ----------
  function renderChat() {
    const banner = el("chat-scope-banner");
    const stream = el("chat-stream");
    const msgInput = el("chat-message-input");
    const sendBtn = el("btn-chat-send");
    if (!banner || !stream || !msgInput || !sendBtn) {
      return;
    }

    msgInput.disabled = false;
    sendBtn.disabled = false;

    if (!state.chatSession) {
      banner.textContent =
        state.chatMode === "general"
          ? "General / Laptri mode: ask for a quarterly report or general question. Server diagnostics are disabled."
          : "Lock a domain scope above to run read-only server diagnostics.";
      stream.textContent = "";
      const empty = document.createElement("div");
      empty.className = "empty-state";
      const icon = document.createElement("span");
      icon.className = "empty-icon";
      icon.innerHTML = ICONS.emptyChat;
      const title = document.createElement("div");
      title.className = "empty-title";
      title.textContent = state.chatMode === "general" ? "Start a conversation" : "No domain locked";
      const sub = document.createElement("div");
      sub.className = "empty-sub";
      sub.textContent =
        state.chatMode === "general"
          ? 'Send a message to begin general chat. Try "buatkan laptri Q4 2026" to generate an Excel report.'
          : "Enter a domain from inventory above and click Lock Scope to begin read-only diagnostics.";
      empty.append(icon, title, sub);
      stream.appendChild(empty);
      return;
    }

    const s = state.chatSession;
    const isGeneral = s.mode === "general" || !s.domain;
    banner.textContent = isGeneral
      ? "General session active. Laptri generation is enabled; read-only diagnostics require a locked domain."
      : `Scope: ${s.domain} on ${s.node_id} (${s.scoped_docroot}) | Read-only tools active | ${state.lastTurnCallsCount}/${s.max_calls_per_turn} calls`;

    stream.textContent = "";
    if (!s.messages || s.messages.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      const icon = document.createElement("span");
      icon.className = "empty-icon";
      icon.innerHTML = ICONS.emptyChat;
      const title = document.createElement("div");
      title.className = "empty-title";
      title.textContent = isGeneral ? "General chat ready" : `Scope locked to ${s.domain}`;
      const sub = document.createElement("div");
      sub.className = "empty-sub";
      sub.textContent = isGeneral
        ? 'Ask "buatkan laptri Q4 2026" to generate a downloadable Excel report.'
        : "Ask to inspect snippets, recent modified files, or vhost error logs.";
      empty.append(icon, title, sub);
      stream.appendChild(empty);
      return;
    }

    for (const msg of s.messages) {
      const card = document.createElement("div");
      const roleClass =
        msg.role === "user"
          ? "chat-msg-user"
          : msg.role === "tool_result"
            ? "chat-msg-tool"
            : "chat-msg-assistant";
      card.className = `chat-msg ${roleClass}`;

      const role = document.createElement("div");
      role.className = "chat-msg-role";
      role.textContent = msg.role === "tool_result" ? "TOOL RESULT" : msg.role.toUpperCase();
      card.appendChild(role);

      const body = document.createElement("div");
      body.className = "chat-msg-body";
      body.textContent = msg.content;
      card.appendChild(body);

      if (Array.isArray(msg.tool_calls) && msg.tool_calls.length > 0) {
        for (const tc of msg.tool_calls) {
          const details = document.createElement("details");
          details.className = "tool-card";
          const sum = document.createElement("summary");
          sum.textContent = `ReadOnlyTool queued: ${tc.tool} (${String(tc.job_id).slice(0, 8)})`;
          const pre = document.createElement("pre");
          pre.className = "code-block";
          pre.textContent = JSON.stringify(tc.args, null, 2);
          details.appendChild(sum);
          details.appendChild(pre);
          card.appendChild(details);
        }
      }

      const artifact = msg.report_artifact;
      if (artifact) {
        const box = document.createElement("div");
        box.className = "report-attachment";

        const head = document.createElement("div");
        head.className = "report-attachment-head";
        const icon = document.createElement("span");
        icon.className = "report-attachment-icon";
        icon.innerHTML = ICONS.file;
        const info = document.createElement("div");
        const title = document.createElement("div");
        title.className = "report-attachment-title";
        title.textContent = artifact.filename;
        const meta = document.createElement("div");
        meta.className = "report-attachment-meta";
        const bytes = Number(artifact.byte_size || 0);
        const sizeLabel = bytes >= 1024 ? `${(bytes / 1024).toFixed(1)} KB` : `${bytes} B`;
        meta.textContent = `Periode ${String(artifact.period_start || "").slice(0, 10)} s/d ${String(artifact.period_end || "").slice(0, 10)} | ${sizeLabel}`;
        info.append(title, meta);
        head.append(icon, info);
        box.appendChild(head);

        const sheetList = Array.isArray(artifact.sheets) ? artifact.sheets : [];
        if (sheetList.length > 0) {
          const sheets = document.createElement("div");
          sheets.className = "report-sheets";
          for (const sheet of sheetList) {
            const tag = document.createElement("span");
            tag.className = "pill mono";
            tag.textContent = sheet;
            sheets.appendChild(tag);
          }
          box.appendChild(sheets);
        }

        const actions = document.createElement("div");
        actions.className = "report-attachment-actions";
        const downloadBtn = document.createElement("button");
        downloadBtn.type = "button";
        downloadBtn.className = "btn btn-primary btn-sm";
        downloadBtn.textContent = "Download .xlsx";
        downloadBtn.addEventListener("click", () => {
          void downloadReportArtifact(artifact.id, artifact.filename);
        });
        actions.appendChild(downloadBtn);
        box.appendChild(actions);
        card.appendChild(box);
      }

      stream.appendChild(card);
    }
    stream.scrollTop = stream.scrollHeight;
  }

  async function lockDomainScope(ev) {
    ev.preventDefault();
    const domain = el("chat-domain-input").value.trim();
    if (!domain) {
      setError("Enter a domain name from inventory to lock investigation scope.");
      return;
    }
    setError(null);
    setLoading(true, `Resolving ${domain} in domains_inventory...`);
    try {
      const data = await apiCall("/api/admin/chat/sessions", {
        method: "POST",
        body: JSON.stringify({ domain }),
      });
      state.chatSession = data.session;
      state.lastTurnCallsCount = 0;
      renderChat();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to lock domain scope");
    } finally {
      setLoading(false);
    }
  }

  async function startGeneralChat() {
    setError(null);
    setLoading(true, "Starting general chat session...");
    try {
      const data = await apiCall("/api/admin/chat/sessions", {
        method: "POST",
        body: JSON.stringify({}),
      });
      state.chatSession = data.session;
      state.lastTurnCallsCount = 0;
      setChatMode("general");
      renderChat();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to start general chat");
    } finally {
      setLoading(false);
    }
  }

  async function downloadReportArtifact(reportId, filename) {
    try {
      const resp = await authenticatedFetch(
        `/api/admin/reports/${encodeURIComponent(reportId)}/download`,
      );
      if (!resp.ok) {
        const payload = await resp.json().catch(() => ({}));
        throw new Error(payload.message || payload.error || `HTTP ${resp.status}`);
      }
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = filename || "laptri.xlsx";
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Report download failed");
    }
  }

  async function sendChatMessage(ev) {
    if (ev) {
      ev.preventDefault();
    }
    const input = el("chat-message-input");
    const text = input.value.trim();
    if (!text) {
      return;
    }
    if (!state.chatSession) {
      await startGeneralChat();
      if (!state.chatSession) {
        return;
      }
    }
    setError(null);
    setLoading(true, "Running chat turn...");
    try {
      const data = await apiCall(
        `/api/admin/chat/sessions/${encodeURIComponent(state.chatSession.id)}/messages`,
        {
          method: "POST",
          body: JSON.stringify({ message: text }),
        },
      );
      input.value = "";
      state.chatSession = data.session;
      state.lastTurnCallsCount = (data.queued_diagnostics || []).length;
      renderChat();
      if (data.draft_acc_job) {
        await loadJobs();
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Chat turn failed");
    } finally {
      setLoading(false);
    }
  }

  // ---------- Inbox (ACC) ----------
  function renderQueue() {
    const list = el("queue-list");
    const empty = el("queue-empty");
    if (!list || !empty) {
      return;
    }
    list.textContent = "";

    if (state.jobs.length === 0) {
      empty.hidden = false;
      return;
    }
    empty.hidden = true;

    for (const job of state.jobs) {
      const li = document.createElement("li");
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "queue-item-btn";
      btn.setAttribute("aria-current", String(job.id === state.selectedJobId));

      const top = document.createElement("div");
      top.className = "queue-item-top";

      const leftInfo = document.createElement("span");
      leftInfo.className = "queue-item-meta mono";
      const dot = document.createElement("span");
      dot.className = `sev-dot sev-${job.severity || "info"}`;
      dot.setAttribute("aria-hidden", "true");
      leftInfo.appendChild(dot);
      leftInfo.append(`${job.domain || "host-scope"} / ${job.node_id}`);

      const ttl = formatRemainingTtl(job.expires_at);
      const ttlSpan = document.createElement("span");
      ttlSpan.className = "queue-item-ttl mono";
      ttlSpan.textContent = ttl.text;

      top.appendChild(leftInfo);
      top.appendChild(ttlSpan);

      const summary = document.createElement("div");
      summary.className = "queue-item-summary";
      summary.textContent = job.summary;

      const bottom = document.createElement("div");
      bottom.className = "queue-item-meta mono";
      const sev = document.createElement("span");
      sev.className = `pill badge-${job.severity === "critical" ? "critical" : job.severity === "high" ? "high" : "medium"}`;
      sev.textContent = (job.severity || "info").toUpperCase();
      const status = document.createElement("span");
      status.className = "muted";
      status.textContent = `${job.status} / ${job.acc_decision}`;
      bottom.append(sev, status);

      btn.append(top, summary, bottom);
      btn.addEventListener("click", () => {
        state.selectedJobId = job.id;
        state.confirmingJobId = null;
        renderQueue();
        renderDetail();
      });

      li.appendChild(btn);
      list.appendChild(li);
    }
  }

  function formatTargetSummary(job) {
    const p = job.action_params || {};
    if (p.target_path) {
      return p.target_path;
    }
    if (Array.isArray(p.package_names)) {
      return p.package_names.join(", ");
    }
    if (p.service_name) {
      return p.service_name;
    }
    if (p.vault_job_id) {
      return `vault:${p.vault_job_id}`;
    }
    return "n/a";
  }

  function renderDetail() {
    const emptyEl = el("detail-empty");
    const contentEl = el("detail-content");
    if (!emptyEl || !contentEl) {
      return;
    }

    const job = state.jobs.find((j) => j.id === state.selectedJobId) || null;
    if (!job) {
      emptyEl.hidden = false;
      contentEl.hidden = true;
      return;
    }

    emptyEl.hidden = true;
    contentEl.hidden = false;

    el("detail-title").textContent = job.summary;
    el("detail-node").textContent = job.node_id;
    el("detail-domain").textContent = job.domain || "node-level";
    el("detail-status").textContent = `${job.status} (${job.acc_decision})`;

    const ttl = formatRemainingTtl(job.expires_at);
    const ttlBadge = el("detail-ttl");
    ttlBadge.textContent = ttl.text;
    ttlBadge.className = ttl.expired ? "pill badge-critical mono" : "pill pill-warning mono";

    const compatBadge = el("detail-compat-verdict");
    compatBadge.textContent = job.compatibility_verdict;
    compatBadge.className =
      job.compatibility_verdict === "PASSED"
        ? "pill badge-safe mono"
        : job.compatibility_verdict === "CONFLICT"
          ? "pill badge-critical mono"
          : "pill pill-warning mono";

    el("detail-compat-notes").textContent = job.compatibility_notes;

    const evidenceLines = (job.evidence || []).map(
      (ev) => `[${ev.source}] ${ev.path}\n${ev.snippet}`,
    );
    el("detail-evidence").textContent =
      evidenceLines.length > 0 ? evidenceLines.join("\n\n") : "No raw snippet attached.";

    el("plan-action").textContent = job.action_type;
    el("plan-target").textContent = formatTargetSummary(job);
    el("plan-digest").textContent = job.precondition_digest;
    el("plan-expires").textContent = job.expires_at;
    el("plan-signature").textContent = job.signature || "Unsigned (awaiting human ACC)";

    const execResult = job.execution_result;
    const execWrap = el("execution-result-wrap");
    if (execResult) {
      execWrap.hidden = false;
      el("execution-result-status").textContent = execResult.status;
      el("execution-result-rollback").textContent = String(execResult.rollback_performed);
      el("execution-result-digest").textContent = execResult.precondition_digest_observed;
      el("execution-result-completed").textContent = execResult.completed_at;
      const postCheck = execResult.post_check;
      const postLines = [
        `Detail: ${execResult.detail}`,
        postCheck
          ? `Post-Check: http_status=${postCheck.http_status} service_active=${postCheck.service_active} detail=${postCheck.detail}`
          : "Post-Check: none",
      ];
      el("execution-result-detail").textContent = postLines.join("\n");
    } else {
      execWrap.hidden = true;
    }

    const canAct = job.status === "pending_acc" && job.acc_decision === "pending";
    const accBtn = el("btn-open-acc");
    const rejectBtn = el("btn-reject");
    accBtn.disabled = !canAct || ttl.expired;
    rejectBtn.disabled = !canAct;

    const confirmModal = el("acc-confirm-guard");
    const showConfirm = canAct && !ttl.expired && state.confirmingJobId === job.id;
    confirmModal.hidden = !showConfirm;
    if (showConfirm) {
      el("confirm-action-target").textContent = `${job.action_type} -> ${formatTargetSummary(job)}`;
      el("confirm-node").textContent = job.node_id;
      el("confirm-digest-short").textContent = job.precondition_digest.slice(0, 16);
      el("confirm-expires").textContent = job.expires_at;
    }
  }

  async function loadJobs() {
    if (!state.authenticated) {
      return;
    }
    setError(null);
    setLoading(true, "Loading ACC queue...");
    try {
      const statusVal = el("filter-status").value;
      const sevVal = el("filter-severity").value;
      const qs = new URLSearchParams({ status: statusVal, severity: sevVal });
      const data = await apiCall(`/api/admin/acc/jobs?${qs.toString()}`);

      el("nodes-online-text").textContent = `${data.fleet.online_nodes}/${data.fleet.total_nodes} Online`;
      el("pending-acc-badge").textContent = `${data.fleet.pending_acc_count} Pending ACC`;
      const countBadge = el("tab-inbox-count");
      if (countBadge) {
        countBadge.textContent = String(data.fleet.pending_acc_count);
      }

      state.jobs = data.jobs || [];
      if (
        state.jobs.length > 0 &&
        !state.jobs.some((j) => j.id === state.selectedJobId)
      ) {
        state.selectedJobId = state.jobs[0].id;
      }
      renderQueue();
      renderDetail();
    } catch (err) {
      if (err instanceof Error && err.message === "unauthorized_admin") {
        throw err;
      }
      setError(err instanceof Error ? err.message : "Failed to load ACC queue");
    } finally {
      setLoading(false);
    }
  }

  async function confirmSignJob() {
    const job = state.jobs.find((j) => j.id === state.selectedJobId);
    if (!job) {
      return;
    }
    setError(null);
    setLoading(true, "Signing ExecutionBundle with Ed25519...");
    try {
      await apiCall(`/api/admin/acc/jobs/${encodeURIComponent(job.id)}/approve`, {
        method: "POST",
        body: JSON.stringify({ confirm: true }),
      });
      state.confirmingJobId = null;
      await loadJobs();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to sign job");
      setLoading(false);
    }
  }

  async function rejectSelectedJob() {
    const job = state.jobs.find((j) => j.id === state.selectedJobId);
    if (!job) {
      return;
    }
    setError(null);
    setLoading(true, "Rejecting pending job...");
    try {
      await apiCall(`/api/admin/acc/jobs/${encodeURIComponent(job.id)}/reject`, {
        method: "POST",
        body: JSON.stringify({ reason: "Rejected via Honjo Operational Console" }),
      });
      state.confirmingJobId = null;
      await loadJobs();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to reject job");
      setLoading(false);
    }
  }

  // ---------- Assets (iTop) ----------
  async function loadDiff() {
    if (!state.authenticated) {
      return;
    }
    const type = el("baseline-type").value || "servers";
    try {
      const data = await apiCall(`/api/admin/itop/diff?type=${encodeURIComponent(type)}`);
      state.diffData = data;
      renderDiff();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load iTop diff");
    }
  }

  function renderDiff() {
    const info = el("baseline-info");
    const summary = el("baseline-summary");
    const body = el("diff-table-body");
    const wrap = el("diff-table-wrap");
    if (!info || !summary || !body || !wrap) {
      return;
    }
    summary.textContent = "";
    body.textContent = "";
    const data = state.diffData;
    if (!data || !data.baseline) {
      info.textContent = `No baseline uploaded for ${el("baseline-type").value || "servers"} yet.`;
      wrap.hidden = true;
      return;
    }
    const baseline = data.baseline;
    info.textContent = `Active baseline: ${baseline.filename} / uploaded ${baseline.created_at} by ${baseline.uploaded_by} / ${baseline.row_count} rows`;
    const counts = data.summary || { synced: 0, drift: 0, new: 0, orphan: 0 };
    for (const key of ["synced", "drift", "new", "orphan"]) {
      const span = document.createElement("span");
      span.className = `pill badge-${key} mono`;
      span.textContent = `${key.toUpperCase()} ${counts[key] || 0}`;
      summary.appendChild(span);
    }
    const items = data.items || [];
    wrap.hidden = items.length === 0;
    for (const item of items) {
      const tr = document.createElement("tr");
      const statusTd = document.createElement("td");
      const badge = document.createElement("span");
      badge.className = `pill badge-${item.status.toLowerCase()} mono`;
      badge.textContent = item.status;
      statusTd.appendChild(badge);
      tr.appendChild(statusTd);

      const nameTd = document.createElement("td");
      nameTd.className = "mono";
      nameTd.textContent = item.name || item.node_id || "";
      tr.appendChild(nameTd);

      const serialTd = document.createElement("td");
      serialTd.className = "mono";
      serialTd.textContent = item.serial_number || "";
      tr.appendChild(serialTd);

      const hostTd = document.createElement("td");
      hostTd.className = "mono";
      hostTd.textContent = [item.hostname, item.management_ip].filter(Boolean).join(" / ");
      tr.appendChild(hostTd);

      const diffTd = document.createElement("td");
      diffTd.className = "mono diff-lines";
      diffTd.textContent = (item.diffs || [])
        .map((d) => `${d.field}: ${d.baseline_value} -> ${d.live_value}`)
        .join("\n");
      tr.appendChild(diffTd);

      body.appendChild(tr);
    }
  }

  function openUploadModal() {
    state.baselineFile = null;
    const input = el("baseline-file");
    if (input) {
      input.value = "";
    }
    const label = el("baseline-file-label");
    if (label) {
      label.textContent = "Choose a CSV file or drop it here";
    }
    const modal = el("upload-modal");
    if (modal) {
      modal.hidden = false;
    }
  }

  function closeUploadModal() {
    const modal = el("upload-modal");
    if (modal) {
      modal.hidden = true;
    }
  }

  function selectBaselineFile(file) {
    state.baselineFile = file || null;
    const label = el("baseline-file-label");
    if (label) {
      label.textContent = file
        ? `${file.name} (${(file.size / 1024).toFixed(1)} KB)`
        : "Choose a CSV file or drop it here";
    }
  }

  async function uploadBaseline() {
    const type = el("baseline-type").value || "servers";
    const file = state.baselineFile;
    if (!file) {
      setError("Choose an iTop baseline CSV file first.");
      return;
    }
    if (file.size > 5 * 1024 * 1024) {
      setError("Baseline CSV exceeds the 5 MB limit.");
      return;
    }
    try {
      setLoading(true, "Uploading iTop baseline...");
      const text = await file.text();
      await apiCall(
        `/api/admin/itop/baseline?type=${encodeURIComponent(type)}&filename=${encodeURIComponent(file.name)}`,
        {
          method: "POST",
          headers: { "content-type": "text/csv" },
          body: text,
        },
      );
      closeUploadModal();
      await loadDiff();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Baseline upload failed");
    } finally {
      setLoading(false);
    }
  }

  async function autofillMetadata() {
    const type = el("baseline-type").value || "servers";
    try {
      setLoading(true, "Auto-filling metadata from baseline...");
      await apiCall(`/api/admin/itop/baseline/autofill?type=${encodeURIComponent(type)}`, {
        method: "POST",
        body: JSON.stringify({}),
      });
      await loadAssets();
      await loadDiff();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Auto-fill failed");
    } finally {
      setLoading(false);
    }
  }

  async function exportCsv(type, mode) {
    try {
      setLoading(true, `Exporting ${type} CSV...`);
      const query = mode
        ? `?type=${encodeURIComponent(type)}&mode=${encodeURIComponent(mode)}`
        : `?type=${encodeURIComponent(type)}`;
      const resp = await authenticatedFetch(`/api/admin/itop/export${query}`);
      if (!resp.ok) {
        const payload = await resp.json().catch(() => ({}));
        throw new Error(payload.message || payload.error || `HTTP ${resp.status}`);
      }
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `honjo-itop-${type}${mode === "delta" ? "-delta" : ""}.csv`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err instanceof Error ? err.message : "CSV export failed");
    } finally {
      setLoading(false);
    }
  }

  async function loadAssets() {
    if (!state.authenticated) {
      return;
    }
    try {
      const data = await apiCall("/api/admin/itop/assets");
      state.assets = data.assets || [];
      renderAssets();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load assets");
    }
  }

  function renderAssets() {
    const body = el("asset-table-body");
    const empty = el("assets-empty");
    const tableWrap = el("assets-table-wrap");
    if (!body || !empty || !tableWrap) {
      return;
    }
    body.textContent = "";
    if (state.assets.length === 0) {
      empty.hidden = false;
      tableWrap.hidden = true;
      return;
    }
    empty.hidden = true;
    tableWrap.hidden = false;

    for (const asset of state.assets) {
      const tr = document.createElement("tr");
      const hw = asset.hardware || {};
      const profile = asset.profile || {};
      const cells = [
        { value: asset.node_id, mono: true },
        { value: profile.asset_name || "", mono: false },
        { value: profile.codename || "", mono: true },
        { value: [hw.brand, hw.model].filter(Boolean).join(" / "), mono: false },
        { value: profile.serial_override || hw.serial_number || "", mono: true },
        { value: (asset.active_services || []).join(", "), mono: true },
        { value: (asset.domains || []).map((d) => d.domain).join(", "), mono: true },
      ];
      for (const cell of cells) {
        const td = document.createElement("td");
        if (cell.mono) {
          td.className = "mono";
        }
        td.textContent = cell.value;
        tr.appendChild(td);
      }
      const actionTd = document.createElement("td");
      const editBtn = document.createElement("button");
      editBtn.type = "button";
      editBtn.className = "btn btn-ghost btn-sm";
      editBtn.textContent = "Edit";
      editBtn.addEventListener("click", () => openAssetEditor(asset.node_id));
      actionTd.appendChild(editBtn);
      tr.appendChild(actionTd);
      body.appendChild(tr);
    }
  }

  function openAssetEditor(nodeId) {
    const asset = state.assets.find((item) => item.node_id === nodeId);
    if (!asset) {
      return;
    }
    const profile = asset.profile || {};
    state.editingNodeId = nodeId;
    el("asset-edit-node").textContent = nodeId;
    el("asset-field-name").value = profile.asset_name || "";
    el("asset-field-codename").value = profile.codename || "";
    el("asset-field-organization").value = profile.organization || "";
    el("asset-field-location").value = profile.location || "";
    el("asset-field-environment").value = profile.environment || "";
    el("asset-field-serial").value = profile.serial_override || "";
    el("asset-field-notes").value = profile.notes || "";
    const drawer = el("asset-drawer");
    if (drawer) {
      drawer.hidden = false;
    }
  }

  function closeAssetEditor() {
    state.editingNodeId = null;
    const drawer = el("asset-drawer");
    if (drawer) {
      drawer.hidden = true;
    }
  }

  async function saveAssetMetadata(ev) {
    ev.preventDefault();
    const nodeId = state.editingNodeId;
    if (!nodeId) {
      return;
    }
    const payload = {
      asset_name: el("asset-field-name").value.trim() || null,
      codename: el("asset-field-codename").value.trim() || null,
      organization: el("asset-field-organization").value.trim() || null,
      location: el("asset-field-location").value.trim() || null,
      environment: el("asset-field-environment").value.trim() || null,
      serial_override: el("asset-field-serial").value.trim() || null,
      notes: el("asset-field-notes").value.trim() || null,
    };
    try {
      setLoading(true, "Saving asset metadata...");
      await apiCall(`/api/admin/itop/assets/${encodeURIComponent(nodeId)}`, {
        method: "PATCH",
        body: JSON.stringify(payload),
      });
      closeAssetEditor();
      await loadAssets();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to save asset metadata");
    } finally {
      setLoading(false);
    }
  }

  // ---------- Auth / session ----------
  function setLoginBusy(busy) {
    const button = el("btn-login-submit");
    if (button) {
      button.disabled = busy;
      button.textContent = busy ? "Signing in..." : "Sign in";
    }
  }

  async function checkSession() {
    const loginPage = el("login-page");
    const appShell = el("app-shell");
    if (loginPage) {
      loginPage.hidden = true;
    }
    if (appShell) {
      appShell.hidden = true;
    }
    try {
      const resp = await fetch("/api/admin/auth/me", { credentials: "same-origin" });
      if (!resp.ok) {
        showLoginPage("");
        return;
      }
      const payload = await resp.json().catch(() => ({}));
      if (!payload.authenticated) {
        showLoginPage("");
        return;
      }
      showAppShell(payload.username);
      await enterApp();
    } catch {
      showLoginPage("");
    }
  }

  async function enterApp() {
    await loadJobs();
    if (state.activeTab === "assets") {
      await loadAssets();
      await loadDiff();
    }
  }

  async function submitLogin(ev) {
    if (ev) {
      ev.preventDefault();
    }
    const username = el("login-username").value.trim();
    const password = el("login-password").value;
    if (!username || !password) {
      setLoginError("Enter your username and password.");
      return;
    }
    setLoginError("");
    setLoginBusy(true);
    try {
      const resp = await fetch("/api/admin/auth/login", {
        method: "POST",
        credentials: "same-origin",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ username, password }),
      });
      const payload = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        setLoginError(payload.message || "Invalid username or password.");
        return;
      }
      el("login-password").value = "";
      showAppShell(payload.username || username);
      await enterApp();
    } catch {
      setLoginError("Unable to reach the Hub. Try again.");
    } finally {
      setLoginBusy(false);
    }
  }

  async function signOut() {
    try {
      await fetch("/api/admin/auth/logout", {
        method: "POST",
        credentials: "same-origin",
      });
    } catch {
      // best-effort logout
    }
    clearSessionState();
    showLoginPage("");
  }

  function togglePasswordVisibility() {
    const input = el("login-password");
    const button = el("btn-toggle-password");
    if (!input || !button) {
      return;
    }
    const showing = input.type === "text";
    input.type = showing ? "password" : "text";
    button.setAttribute("aria-pressed", String(!showing));
    button.setAttribute("aria-label", showing ? "Show password" : "Hide password");
  }

  window.addEventListener("DOMContentLoaded", () => {
    el("login-form").addEventListener("submit", (ev) => {
      void submitLogin(ev);
    });
    el("btn-toggle-password").addEventListener("click", togglePasswordVisibility);
    el("btn-signout").addEventListener("click", () => void signOut());
    el("btn-retry").addEventListener("click", () => {
      void loadJobs().catch(() => {});
    });
    el("btn-error-dismiss").addEventListener("click", () => setError(null));

    el("filter-status").addEventListener("change", () => {
      if (state.authenticated) {
        void loadJobs().catch(() => {});
      }
    });
    el("filter-severity").addEventListener("change", () => {
      if (state.authenticated) {
        void loadJobs().catch(() => {});
      }
    });

    el("btn-open-acc").addEventListener("click", () => {
      state.confirmingJobId = state.selectedJobId;
      renderDetail();
      el("btn-confirm-sign").focus();
    });

    el("btn-cancel-acc").addEventListener("click", () => {
      state.confirmingJobId = null;
      renderDetail();
      el("btn-open-acc").focus();
    });

    el("btn-confirm-sign").addEventListener("click", () => {
      void confirmSignJob();
    });

    el("btn-copy-digest").addEventListener("click", () => {
      const job = state.jobs.find((j) => j.id === state.selectedJobId);
      if (job && navigator.clipboard) {
        void navigator.clipboard.writeText(job.precondition_digest);
      }
    });

    el("btn-reject").addEventListener("click", () => {
      void rejectSelectedJob();
    });

    el("scope-form").addEventListener("submit", (ev) => {
      void lockDomainScope(ev);
    });

    el("btn-scoped-mode").addEventListener("click", () => setChatMode("scoped"));
    el("btn-general-chat").addEventListener("click", () => {
      setChatMode("general");
      void startGeneralChat();
    });

    el("chat-form").addEventListener("submit", (ev) => {
      void sendChatMessage(ev);
    });

    el("chat-message-input").addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" && !ev.shiftKey) {
        ev.preventDefault();
        void sendChatMessage(null);
      }
    });

    for (const tab of ["inbox", "chat", "assets"]) {
      el(`tab-${tab}`).addEventListener("click", () => switchTab(tab));
    }

    el("btn-export-servers").addEventListener("click", () => void exportCsv("servers"));
    el("btn-export-services").addEventListener("click", () => void exportCsv("services"));
    el("btn-export-domains").addEventListener("click", () => void exportCsv("domains"));
    el("btn-export-delta").addEventListener("click", () => {
      void exportCsv(el("baseline-type").value || "servers", "delta");
    });
    el("btn-export-full").addEventListener("click", () => {
      void exportCsv(el("baseline-type").value || "servers", "full");
    });

    el("btn-baseline-autofill").addEventListener("click", () => void autofillMetadata());
    el("baseline-type").addEventListener("change", () => void loadDiff());

    el("btn-baseline-upload").addEventListener("click", () => openUploadModal());
    el("btn-upload-close").addEventListener("click", () => closeUploadModal());
    el("btn-upload-cancel").addEventListener("click", () => closeUploadModal());
    el("btn-upload-confirm").addEventListener("click", () => void uploadBaseline());
    el("btn-choose-baseline").addEventListener("click", () => {
      const input = el("baseline-file");
      if (input) {
        input.click();
      }
    });
    el("baseline-file").addEventListener("change", (ev) => {
      const files = ev.target.files;
      selectBaselineFile(files && files[0] ? files[0] : null);
    });
    const dropzone = el("btn-choose-baseline");
    dropzone.addEventListener("dragover", (ev) => {
      ev.preventDefault();
    });
    dropzone.addEventListener("drop", (ev) => {
      ev.preventDefault();
      const files = ev.dataTransfer && ev.dataTransfer.files;
      selectBaselineFile(files && files[0] ? files[0] : null);
    });

    el("asset-edit-form").addEventListener("submit", (ev) => {
      void saveAssetMetadata(ev);
    });
    el("btn-asset-cancel").addEventListener("click", () => closeAssetEditor());
    el("btn-asset-close").addEventListener("click", () => closeAssetEditor());

    document.addEventListener("keydown", (ev) => {
      if (ev.key !== "Escape") {
        return;
      }
      if (state.confirmingJobId !== null) {
        state.confirmingJobId = null;
        renderDetail();
        el("btn-open-acc").focus();
        return;
      }
      const uploadModal = el("upload-modal");
      if (uploadModal && !uploadModal.hidden) {
        closeUploadModal();
        return;
      }
      const drawer = el("asset-drawer");
      if (drawer && !drawer.hidden) {
        closeAssetEditor();
      }
    });

    setChatMode("general");
    renderChat();
    void checkSession();
  });
})();
