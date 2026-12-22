(() => {
  const state = {
    authenticated: false,
    username: "",
    jobs: [],
    selectedJobId: null,
    confirmingJobId: null,
    activeTab: "health",
    chatSession: null,
    chatSessions: [],
    chatSending: false,
    pendingChatUserMessage: null,
    pendingRouteSessionId: null,
    laptriSession: null,
    reports: [],
    domains: [],
    lastTurnCallsCount: 0,
    loading: false,
    error: null,
    assets: [],
    editingNodeId: null,
    diffData: null,
    baselineFile: null,
    healthData: null,
    healthPollTimer: null,
    chatPollTimer: null,
    servicesDrawer: null,
    websites: [],
    websiteSummary: { total: 0, live: 0, inactive: 0 },
    websiteWebhosts: [],
    websitePhpRuntimes: [],
    websiteFilterStatus: "all",
    websiteFilterWebhost: "",
    websiteFilterPhp: "",
    websiteFilterSearch: "",
    currentUser: { username: "", role: null, all_access: false },
    users: [],
    editingUserId: null,
  };

  const el = (id) => document.getElementById(id);
  const DASH = "\u2014";

  const ICONS = {
    inbox: '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 6h16v12H4z"/><path d="M4 8l8 5 8-5"/></svg>',
    chat: '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12a8 8 0 0 1-8 8H6l-3 2V12a8 8 0 0 1 8-8h2a8 8 0 0 1 8 8z"/></svg>',
    assets: '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 7l8-4 8 4-8 4-8-4z"/><path d="M4 12l8 4 8-4"/><path d="M4 17l8 4 8-4"/></svg>',
    file: '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5"/><path d="M9 13h6"/><path d="M9 17h4"/></svg>',
    emptyInbox: '<svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 6h16v12H4z"/><path d="M4 8l8 5 8-5"/></svg>',
    emptyShield: '<svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3l7 4v5c0 4.2-2.8 7.5-7 9-4.2-1.5-7-4.8-7-9V7l7-4z"/><path d="M12 8v5"/><path d="M12 16h.01"/></svg>',
    emptyChat: '<svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12a8 8 0 0 1-8 8H6l-3 2V12a8 8 0 0 1 8-8h2a8 8 0 0 1 8 8z"/></svg>',
    emptyAssets: '<svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 7l8-4 8 4-8 4-8-4z"/><path d="M4 12l8 4 8-4"/><path d="M4 17l8 4 8-4"/></svg>',
    sun: '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2"/><path d="M12 20v2"/><path d="M4.9 4.9l1.4 1.4"/><path d="M17.7 17.7l1.4 1.4"/><path d="M2 12h2"/><path d="M20 12h2"/><path d="M4.9 19.1l1.4-1.4"/><path d="M17.7 6.3l1.4-1.4"/></svg>',
    moon: '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 14.5A8.5 8.5 0 0 1 9.5 4a8.5 8.5 0 1 0 10.5 10.5z"/></svg>',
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

  const TAB_TITLES = {
    overview: "Overview",
    health: "Health",
    inbox: "Inbox",
    chat: "Chat",
    laptri: "Laptri",
    assets: "Assets",
    website: "Website",
    users: "Users",
  };

  function updateDocumentTitle(tabName) {
    if (!state.authenticated) {
      document.title = "Sign In · Honjo";
      return;
    }
    const label = TAB_TITLES[tabName] || "";
    document.title = label ? `${label} · Honjo` : "Honjo";
  }

  function showLoginPage(message) {
    state.authenticated = false;
    state.username = "";
    document.title = "Sign In · Honjo";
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
    state.laptriSession = null;
    state.reports = [];
    state.domains = [];
    state.lastTurnCallsCount = 0;
    state.assets = [];
    state.diffData = null;
    state.editingNodeId = null;
    state.baselineFile = null;
    state.healthData = null;
    state.servicesDrawer = null;
    stopHealthPolling();
  }

  function showAppShell(username) {
    state.authenticated = true;
    state.username = username || "admin";
    updateDocumentTitle(state.activeTab || "health");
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
    const rawText = await resp.text().catch(() => "");
    let payload = {};
    if (rawText) {
      try {
        payload = JSON.parse(rawText);
      } catch {
        payload = { message: rawText.slice(0, 300) };
      }
    }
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

  function formatPeriodRange(startValue, endValue) {
    const start = String(startValue || "").slice(0, 10);
    const end = String(endValue || "").slice(0, 10);
    const startDate = start ? new Date(`${start}T00:00:00Z`) : null;
    const endDate = end ? new Date(`${end}T00:00:00Z`) : null;
    if (!startDate || !endDate || Number.isNaN(startDate.getTime()) || Number.isNaN(endDate.getTime())) {
      return `${start} to ${end}`;
    }
    const fmt = new Intl.DateTimeFormat("en-GB", {
      day: "numeric",
      month: "short",
      timeZone: "UTC",
    });
    const fmtYear = new Intl.DateTimeFormat("en-GB", {
      day: "numeric",
      month: "short",
      year: "numeric",
      timeZone: "UTC",
    });
    const sameYear = startDate.getUTCFullYear() === endDate.getUTCFullYear();
    const left = sameYear ? fmt.format(startDate) : fmtYear.format(startDate);
    return `${left} \u2013 ${fmtYear.format(endDate)}`;
  }

  function formatJobStatus(job) {
    if (!job) {
      return "";
    }
    const status = String(job.status || "");
    const decision = String(job.acc_decision || "");
    if (!decision || decision === status || (status === "pending_acc" && decision === "pending")) {
      return status;
    }
    return `${status} / ${decision}`;
  }

  function formatSpecs(hw) {
    const cpuRam = [
      hw.cpu_cores ? `${hw.cpu_cores} vCPU` : DASH,
      hw.ram_total_mb ? `${Math.round(hw.ram_total_mb / 1024)} GB RAM` : DASH,
    ].join(" \u00b7 ");
    let diskLine = `${DASH} Disk`;
    if (hw.disk_total_gb) {
      const used = hw.disk_used_gb != null ? hw.disk_used_gb : null;
      const pct = used != null ? Math.round((used / hw.disk_total_gb) * 100) : null;
      diskLine = `${used != null ? used : DASH} / ${hw.disk_total_gb} GB Disk${pct != null ? ` (${pct}%)` : ""}`;
    }
    return { cpuRam, diskLine };
  }

  function formatLocalTimestamp(value) {
    if (!value) {
      return "unknown";
    }
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) {
      return String(value);
    }
    return new Intl.DateTimeFormat("en-GB", {
      day: "2-digit",
      month: "short",
      year: "numeric",
      hour: "2-digit",
      minute: "2-digit",
      hour12: false,
    }).format(date);
  }

  function getTheme() {
    try {
      return localStorage.getItem("honjo-theme") === "light" ? "light" : "dark";
    } catch {
      return "dark";
    }
  }

  function applyTheme(theme) {
    const next = theme === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    try {
      localStorage.setItem("honjo-theme", next);
    } catch {
      // Theme preference is best-effort; never store credentials.
    }
    updateThemeButtons(next);
  }

  function updateThemeButtons(theme) {
    const label = theme === "light" ? "Switch to dark theme" : "Switch to light theme";
    for (const id of ["btn-theme-toggle", "btn-theme-login"]) {
      const button = el(id);
      if (!button) {
        continue;
      }
      button.innerHTML = theme === "light" ? ICONS.moon : ICONS.sun;
      button.setAttribute("aria-label", label);
      button.setAttribute("title", label);
    }
  }

  function initTheme() {
    const theme = getTheme();
    document.documentElement.setAttribute("data-theme", theme);
    updateThemeButtons(theme);
  }

  function toggleTheme() {
    applyTheme(document.documentElement.getAttribute("data-theme") === "light" ? "dark" : "light");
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

  const VALID_TABS = new Set(["overview", "health", "inbox", "chat", "laptri", "assets", "website", "users"]);

  function buildRoutePath(tabName, sessionId) {
    return tabName === "chat" && sessionId
      ? `/chat/${encodeURIComponent(sessionId)}`
      : `/${tabName}`;
  }

  function safeDecodeSegment(raw) {
    try {
      return decodeURIComponent(raw);
    } catch {
      return null;
    }
  }

  function parseHashRoute() {
    const rawHash = String(window.location.hash || "").replace(/^#\/?/, "");
    if (rawHash) {
      const parts = rawHash.split("/").filter(Boolean);
      const tab = parts[0] && VALID_TABS.has(parts[0]) ? parts[0] : "overview";
      const decodedSession = tab === "chat" && parts[1] ? safeDecodeSegment(parts[1]) : null;
      if (tab === "chat" && parts[1] && decodedSession === null) {
        return { tab: "overview", sessionId: null, fromLegacyHash: true };
      }
      return { tab, sessionId: decodedSession, fromLegacyHash: true };
    }
    const rawPath = String(window.location.pathname || "/").replace(/^\/+|\/+$/g, "");
    if (!rawPath) {
      return { tab: "overview", sessionId: null, fromLegacyHash: false };
    }
    const parts = rawPath.split("/").filter(Boolean);
    const tab = parts[0] && VALID_TABS.has(parts[0]) ? parts[0] : "overview";
    const decodedSession = tab === "chat" && parts[1] ? safeDecodeSegment(parts[1]) : null;
    if (tab === "chat" && parts[1] && decodedSession === null) {
      return { tab: "overview", sessionId: null, fromLegacyHash: false };
    }
    return { tab, sessionId: decodedSession, fromLegacyHash: false };
  }

  function updateHash(tabName, sessionId, opts) {
    const target = buildRoutePath(tabName, sessionId);
    const current = window.location.pathname;
    if (
      current === target &&
      !window.location.search &&
      !window.location.hash
    ) {
      return;
    }
    const stateObj = { tab: tabName, sessionId: sessionId || null };
    if (opts && opts.replace) {
      window.history.replaceState(stateObj, "", target);
    } else {
      window.history.pushState(stateObj, "", target);
    }
  }

  function switchTab(tabName, opts) {
    const role = state.currentUser && state.currentUser.role ? state.currentUser.role : null;
    const requestedTab = VALID_TABS.has(tabName) ? tabName : "overview";
    let safeTab = requestedTab;
    let redirected = false;
    if (!role) {
      safeTab = "website";
      redirected = true;
    } else if (role === "viewer" && safeTab !== "overview" && safeTab !== "website" && safeTab !== "chat") {
      safeTab = "overview";
      redirected = true;
    } else if (
      role === "content" &&
      safeTab !== "website" &&
      safeTab !== "chat" &&
      safeTab !== "inbox"
    ) {
      safeTab = "website";
      redirected = true;
    } else if (role !== "admin" && safeTab === "users") {
      safeTab = "overview";
      redirected = true;
    }
    const updateHashFlag = !opts || opts.updateHash !== false || redirected;
    state.activeTab = safeTab;
    if (updateHashFlag) {
      const sid = safeTab === "chat" && state.chatSession ? state.chatSession.id : null;
      updateHash(safeTab, sid, redirected ? { replace: true } : undefined);
    }
    if (state.authenticated) {
      updateDocumentTitle(safeTab);
    }
    for (const name of ["overview", "health", "inbox", "chat", "laptri", "assets", "website", "users"]) {
      const btn = el(`tab-${name}`);
      if (btn) {
        const active = name === safeTab;
        btn.setAttribute("aria-selected", String(active));
        btn.setAttribute("tabindex", active ? "0" : "-1");
      }
    }
    for (const name of ["overview", "health", "inbox", "chat", "laptri", "assets", "website", "users"]) {
      const view = el(`view-${name}`);
      if (view) {
        view.hidden = name !== safeTab;
      }
    }
    if (safeTab === "overview" && state.authenticated) {
      void loadOverview();
    }
    if (safeTab === "health" && state.authenticated && !isViewerOrContent()) {
      void loadHealth();
    } else {
      stopHealthPolling();
    }
    if (safeTab === "assets" && state.authenticated && !isViewerOrContent()) {
      void loadAssets();
      void loadDiff();
    }
    if (safeTab === "website" && state.authenticated) {
      void loadWebsites();
    }
    if (safeTab === "users" && state.authenticated && role === "admin") {
      void loadUsers();
    }
    if (safeTab === "laptri" && state.authenticated && !isViewerOrContent()) {
      renderLaptri();
      void loadReports();
    }
    if (safeTab === "chat") {
      if (state.authenticated) {
        void loadChatSessions();
      }
      renderChat();
    } else {
      stopChatPolling();
    }
  }

  function stopChatPolling() {
    if (state.chatPollTimer) {
      window.clearInterval(state.chatPollTimer);
      state.chatPollTimer = null;
    }
  }

  function maybeStartChatPolling() {
    const s = state.chatSession;
    const msgs = s && Array.isArray(s.messages) ? s.messages : [];
    const last = msgs.length > 0 ? msgs[msgs.length - 1] : null;
    const hasPendingTool =
      state.activeTab === "chat" &&
      s &&
      last &&
      last.role === "assistant" &&
      Array.isArray(last.tool_calls) &&
      last.tool_calls.length > 0 &&
      !msgs.slice(msgs.indexOf(last) + 1).some((m) => m.role === "tool_result");
    if (!hasPendingTool) {
      stopChatPolling();
      return;
    }
    if (state.chatPollTimer) {
      return;
    }
    const targetId = s.id;
    state.chatPollTimer = window.setInterval(async () => {
      if (!state.authenticated || state.activeTab !== "chat" || !state.chatSession || state.chatSession.id !== targetId) {
        stopChatPolling();
        return;
      }
      try {
        const data = await apiCall(`/api/admin/chat/sessions/${encodeURIComponent(targetId)}`);
        state.chatSession = data.session;
        renderChat();
        maybeStartChatPolling();
      } catch {
        stopChatPolling();
      }
    }, 2000);
  }

  async function loadWebsites(opts) {
    if (!state.authenticated) {
      return;
    }
    const refresh = Boolean(opts && opts.refresh);
    const viewEl = el("view-website");
    const refreshBtn = el("btn-website-refresh");
    if (viewEl) {
      viewEl.classList.add("is-loading");
    }
    if (refreshBtn && refresh) {
      refreshBtn.disabled = true;
      refreshBtn.textContent = "Probing...";
    }
    try {
      const endpoint = refresh ? "/api/admin/websites?refresh=1" : "/api/admin/websites";
      const data = await apiCall(endpoint);
      const safeData = data && typeof data === "object" ? data : null;
      const rawList = Array.isArray(data)
        ? data
        : safeData
          ? safeData.websites ?? safeData.domains ?? safeData.items ?? []
          : [];
      state.websites = Array.isArray(rawList) ? rawList : [];
      if (!["all", "public", "internal", "unpointed", "error"].includes(state.websiteFilterStatus)) {
        state.websiteFilterStatus = "all";
      }
      state.websiteSummary = (safeData && !Array.isArray(data) && safeData.summary) || {
        total: state.websites.length,
        live: 0,
        inactive: 0,
        public: 0,
        public_auth: 0,
        internal: 0,
        unpointed: 0,
        error: 0,
      };
      state.websiteWebhosts = safeData && Array.isArray(safeData.webhosts) ? safeData.webhosts : [];
      state.websitePhpRuntimes = safeData && Array.isArray(safeData.php_runtimes) ? safeData.php_runtimes : [];
      if (isViewerRole()) {
        populateWebhostOptions();
      }
      renderWebsites();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load websites");
      renderWebsites();
    } finally {
      if (viewEl) {
        viewEl.classList.remove("is-loading");
      }
      if (refreshBtn && refresh) {
        refreshBtn.disabled = false;
        refreshBtn.textContent = "Refresh";
      }
    }
  }

  function formatProbeTimestamp(iso) {
    if (!iso) return "-";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso);
    return d.toLocaleString(undefined, {
      year: "numeric",
      month: "short",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
    });
  }

  function formatPrtgUptimePct(pct) {
    if (typeof pct !== "number" || !Number.isFinite(pct)) return "-";
    if (Math.abs(pct - Math.round(pct)) < 0.005) {
      return `${Math.round(pct)}%`;
    }
    return `${pct.toFixed(2).replace(/0$/, "")}%`;
  }

  function formatPrtgUptimeSummaryText(prtg) {
    if (!prtg || prtg.status === "unconfigured") {
      return "PRTG not configured";
    }
    if (prtg.status === "unmapped") {
      return "Unmapped (host not matched in PRTG)";
    }
    if (prtg.status === "error") {
      return prtg.error ? `PRTG Error (${prtg.error})` : "PRTG Error";
    }
    if (typeof prtg.uptime_pct === "number") {
      const pct = formatPrtgUptimePct(prtg.uptime_pct);
      return prtg.sensor_status ? `${pct} (${prtg.sensor_status})` : pct;
    }
    return "Unmapped";
  }

  function formatPrtgHostText(prtg) {
    if (!prtg || prtg.status === "unconfigured") return "-";
    if (prtg.status === "unmapped") return "Not matched in PRTG";
    const parts = [];
    if (prtg.prtg_host) parts.push(prtg.prtg_host);
    if (typeof prtg.sensor_id === "number") parts.push(`#${prtg.sensor_id}`);
    if (prtg.sensor_name) parts.push(prtg.sensor_name);
    return parts.length > 0 ? parts.join(" · ") : "-";
  }

  function formatDnsStatusLabel(status) {
    if (status === "public") return "Public";
    if (status === "public_auth") return "Public · Auth";
    if (status === "internal") return "Internal";
    return "Unpointed";
  }

  function formatResponseTimeMs(ms) {
    if (typeof ms !== "number" || !Number.isFinite(ms)) return null;
    if (ms >= 1000) return `${(ms / 1000).toFixed(2)}s`;
    return `${Math.round(ms)}ms`;
  }

  const JAKARTA_DT_FORMATTER = new Intl.DateTimeFormat("en-GB", {
    timeZone: "Asia/Jakarta",
    day: "2-digit",
    month: "short",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  });

  function formatCheckDateTime(iso) {
    if (!iso) return null;
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return null;
    const parts = {};
    for (const part of JAKARTA_DT_FORMATTER.formatToParts(d)) {
      parts[part.type] = part.value;
    }
    const hh = parts.hour === "24" ? "00" : parts.hour;
    return `${parts.day} ${parts.month} ${parts.year}, ${hh}:${parts.minute} WIB`;
  }

  function closeWebsiteProbeDrawer() {
    const backdrop = el("website-probe-drawer");
    if (backdrop) backdrop.hidden = true;
  }

  function appendDrawerKvRow(dl, label, valueText, badgeClass) {
    const row = document.createElement("div");
    const dt = document.createElement("dt");
    dt.textContent = label;
    const dd = document.createElement("dd");
    dd.className = "mono";
    if (badgeClass) {
      const pill = document.createElement("span");
      pill.className = badgeClass;
      pill.textContent = valueText;
      dd.appendChild(pill);
    } else {
      dd.textContent = valueText;
    }
    row.append(dt, dd);
    dl.appendChild(row);
  }

  async function openWebsiteProbeDrawer(site) {
    const backdrop = el("website-probe-drawer");
    if (!backdrop) return;
    backdrop.hidden = false;
    const titleEl = el("website-probe-drawer-title");
    const subEl = el("website-probe-drawer-sub");
    const sslLabel = site.ssl_enabled ? "HTTPS" : "HTTP";
    const renderSub = (dnsStatus) => {
      const dnsLabel = formatDnsStatusLabel(dnsStatus);
      const parts = [site.node_id, dnsLabel];
      if (site.php_runtime) parts.push(site.php_runtime);
      parts.push(sslLabel);
      if (subEl) subEl.textContent = parts.join(" · ");
    };
    if (titleEl) titleEl.textContent = site.domain;
    renderSub(site.visibility);

    const setField = (id, text) => {
      const node = el(id);
      if (node) node.textContent = text;
    };

    const renderUptimeMonitoringSection = (src) => {
      const dl = el("probe-drawer-uptime-dl");
      if (!dl) return;
      dl.textContent = "";
      const pd = src.prtg_domain && typeof src.prtg_domain === "object" ? src.prtg_domain : null;
      const dnsVis = src.dns_status || src.visibility || "unpointed";

      if (pd && pd.monitored) {
        const sid = typeof pd.sensor_id === "number" ? ` (#${pd.sensor_id})` : "";
        appendDrawerKvRow(dl, "Source", `PRTG PROBE_DC${sid}`);
        const stLabel =
          pd.state === "down"
            ? "Down"
            : pd.state === "warning"
              ? "Warning"
              : pd.state === "paused"
                ? "Paused"
                : "Up";
        const stCls =
          pd.state === "down"
            ? "pill vis-pill vis-error mono"
            : pd.state === "warning"
              ? "pill pill-warning mono"
              : pd.state === "paused"
                ? "pill vis-pill vis-unpointed mono"
                : "pill pill-ok mono";
        appendDrawerKvRow(dl, "Status", stLabel, stCls);
        const upStr = typeof pd.uptime_pct === "number" ? `${pd.uptime_pct.toFixed(2)}%` : null;
        const dnStr = typeof pd.downtime_pct === "number" ? `${pd.downtime_pct.toFixed(2)}%` : null;
        if (upStr && dnStr) {
          appendDrawerKvRow(dl, "Uptime / Downtime", `${upStr} / ${dnStr}`);
        } else if (upStr) {
          appendDrawerKvRow(dl, "Uptime", upStr);
        }
        const rtStr = formatResponseTimeMs(pd.response_ms);
        if (rtStr) {
          appendDrawerKvRow(dl, "Response Time", rtStr);
        }
        const grpParts = [];
        if (pd.group) grpParts.push(pd.group);
        if (pd.device) grpParts.push(pd.device);
        if (grpParts.length > 0) {
          appendDrawerKvRow(dl, "Group / Device", grpParts.join(" / "));
        }
        const checkedStr = formatCheckDateTime(pd.last_check_iso || pd.fetched_at) || pd.last_check;
        if (checkedStr) {
          appendDrawerKvRow(dl, "Last Check", checkedStr);
        }
        return;
      }

      if (src.uptime_source === "origin" && src.internal_ip) {
        appendDrawerKvRow(dl, "Source", "Origin Vhost Check (Not in PRTG PROBE_DC)");
        const totalChecks = Number(src.total_checks || 0);
        const okChecks = Number(src.ok_checks || 0);
        if (totalChecks > 0) {
          const code = typeof src.last_status_code === "number" ? `HTTP ${src.last_status_code}` : null;
          if (src.is_up === false) {
            appendDrawerKvRow(
              dl,
              "Status",
              code ? `Down (${code})` : "Down",
              "pill vis-pill vis-error mono",
            );
          } else {
            appendDrawerKvRow(
              dl,
              "Status",
              code ? `Up (${code})` : "Up",
              "pill pill-ok mono",
            );
          }
          const pct =
            typeof src.probe_uptime_pct === "number"
              ? `${src.probe_uptime_pct.toFixed(2)}%`
              : typeof src.uptime_pct === "number"
                ? `${src.uptime_pct.toFixed(2)}%`
                : null;
          if (pct) {
            appendDrawerKvRow(dl, "Uptime", `${pct} (${okChecks} / ${totalChecks} checks)`);
          }
          const rtStr = formatResponseTimeMs(src.last_latency_ms);
          if (rtStr) {
            appendDrawerKvRow(dl, "Response Time", rtStr);
          }
        } else {
          appendDrawerKvRow(dl, "Status", "Checking...", "pill vis-pill vis-unpointed mono");
        }
        appendDrawerKvRow(dl, "Origin Target", `http://${src.internal_ip}/ (Host: ${site.domain})`);
        const checkedStr = formatCheckDateTime(src.last_checked_at);
        if (checkedStr) {
          appendDrawerKvRow(dl, "Last Check", checkedStr);
        }
        return;
      }

      if (dnsVis === "unpointed" || src.uptime_source === "unpointed") {
        appendDrawerKvRow(
          dl,
          "Status",
          "Unpointed - No public or internal DNS record found",
        );
        return;
      }

      if (pd && pd.state === "unconfigured") {
        appendDrawerKvRow(dl, "Status", "PRTG not configured");
      } else if (pd && pd.state === "error" && pd.error) {
        appendDrawerKvRow(dl, "Status", `PRTG Error (${pd.error})`, "pill vis-pill vis-error mono");
      } else {
        appendDrawerKvRow(dl, "Status", "Not monitored in PRTG PROBE_DC");
      }
    };

    const stackLabel =
      site.stack && site.stack.framework && site.stack.framework !== "unknown"
        ? (site.stack.framework_version
            ? `${site.stack.framework} ${site.stack.framework_version}`
            : site.stack.framework)
        : "Custom / Static PHP";
    renderUptimeMonitoringSection(site);
    const docEl = el("probe-drawer-docroot");
    if (docEl) {
      docEl.textContent = site.docroot || "-";
      if (site.docroot) docEl.title = site.docroot;
    }
    setField("probe-drawer-dns-status", formatDnsStatusLabel(site.visibility));
    setField("probe-drawer-public-ip", site.public_ip || "None");
    setField("probe-drawer-internal-ip", site.internal_ip || "None");
    setField(
      "probe-drawer-runtime-ssl",
      `${site.php_runtime || "Unknown PHP"} · ${sslLabel}`,
    );
    setField("probe-drawer-stack", stackLabel);

    try {
      const data = await apiCall(`/api/admin/websites/${encodeURIComponent(site.domain)}/probes`);
      const merged = { ...site, ...data };
      renderUptimeMonitoringSection(merged);
      if (data.docroot) {
        if (docEl) {
          docEl.textContent = data.docroot;
          docEl.title = data.docroot;
        }
      }
      if (data.dns_status) {
        renderSub(data.dns_status);
        setField("probe-drawer-dns-status", formatDnsStatusLabel(data.dns_status));
      }
      setField("probe-drawer-public-ip", merged.public_ip || "None");
      setField("probe-drawer-internal-ip", merged.internal_ip || "None");
    } catch {
      // Keep already-rendered details from the table row.
    }
  }

  function renderWebsites() {
    const tbody = el("website-tbody");
    if (!tbody) {
      return;
    }
    try {
    const sum = state.websiteSummary || {
      total: 0,
      live: 0,
      inactive: 0,
      public: 0,
      public_auth: 0,
      internal: 0,
      unpointed: 0,
      error: 0,
    };
    const countOf = (pred) => state.websites.filter(pred).length;
    const publicTotal =
      typeof sum.public === "number"
        ? sum.public
        : countOf((w) => w.visibility === "public" || w.visibility === "public_auth");
    const internalTotal =
      typeof sum.internal === "number" ? sum.internal : countOf((w) => w.visibility === "internal");
    const unpointedTotal =
      typeof sum.unpointed === "number" ? sum.unpointed : countOf((w) => w.visibility === "unpointed");
    const isSiteError = (w) => {
      const pd = w && w.prtg_domain && typeof w.prtg_domain === "object" ? w.prtg_domain : null;
      if (pd && pd.monitored) {
        return pd.state === "down" || pd.state === "warning";
      }
      if (w && w.uptime_source === "origin") {
        return Number(w.total_checks || 0) > 0 && w.is_up === false;
      }
      return false;
    };
    const errorTotal = countOf(isSiteError);

    const filterBtns = [
      ["website-filter-all", "all", `All (${sum.total ?? state.websites.length})`],
      ["website-filter-public", "public", `Public (${publicTotal})`],
      ["website-filter-internal", "internal", `Internal (${internalTotal})`],
      ["website-filter-unpointed", "unpointed", `Unpointed (${unpointedTotal})`],
      ["website-filter-error", "error", `Error (${errorTotal})`],
    ];
    for (const [id, key, label] of filterBtns) {
      const btn = el(id);
      if (btn) {
        btn.textContent = label;
        btn.setAttribute("aria-pressed", String(state.websiteFilterStatus === key));
      }
    }

    const whSel = el("website-filter-webhost");
    if (whSel) {
      const prev = state.websiteFilterWebhost;
      whSel.textContent = "";
      const allOpt = document.createElement("option");
      allOpt.value = "";
      allOpt.textContent = "All Webhosts";
      whSel.appendChild(allOpt);
      for (const wh of state.websiteWebhosts) {
        const opt = document.createElement("option");
        opt.value = wh.node_id;
        opt.textContent = `${wh.node_id} (${wh.site_count})`;
        whSel.appendChild(opt);
      }
      whSel.value = prev;
    }

    const phpSel = el("website-filter-php");
    if (phpSel) {
      const prev = state.websiteFilterPhp;
      phpSel.textContent = "";
      const allOpt = document.createElement("option");
      allOpt.value = "";
      allOpt.textContent = "All PHP";
      phpSel.appendChild(allOpt);
      for (const rt of state.websitePhpRuntimes) {
        const opt = document.createElement("option");
        opt.value = rt;
        opt.textContent = rt;
        phpSel.appendChild(opt);
      }
      phpSel.value = prev;
    }

    const q = (state.websiteFilterSearch || "").trim().toLowerCase();
    const filtered = state.websites.filter((w) => {
      if (
        state.websiteFilterStatus === "public" &&
        w.visibility !== "public" &&
        w.visibility !== "public_auth"
      ) {
        return false;
      }
      if (state.websiteFilterStatus === "internal" && w.visibility !== "internal") {
        return false;
      }
      if (state.websiteFilterStatus === "unpointed" && w.visibility !== "unpointed") {
        return false;
      }
      if (state.websiteFilterStatus === "error" && !isSiteError(w)) {
        return false;
      }
      if (state.websiteFilterWebhost && w.node_id !== state.websiteFilterWebhost) {
        return false;
      }
      if (state.websiteFilterPhp && w.php_runtime !== state.websiteFilterPhp) {
        return false;
      }
      if (
        q &&
        !String(w.domain || "").toLowerCase().includes(q) &&
        !String(w.docroot || "").toLowerCase().includes(q)
      ) {
        return false;
      }
      return true;
    });

    tbody.textContent = "";
    if (filtered.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 6;
      td.className = "empty-cell";
      td.textContent = "No websites match the active filter.";
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    for (const w of filtered) {
      const tr = document.createElement("tr");

      const siteTd = document.createElement("td");
      const siteStack = document.createElement("div");
      siteStack.className = "website-cell-stack";
      const validHost = /^[a-zA-Z0-9.-]+$/.test(String(w.domain || "")) && !String(w.domain || "").includes("..");
      const scheme = w.ssl_enabled ? "https" : "http";
      const link = document.createElement(validHost ? "a" : "span");
      if (validHost) {
        link.href = `${scheme}://${w.domain}`;
        link.target = "_blank";
        link.rel = "noopener noreferrer";
      }
      link.className = "mono website-domain-link";
      link.textContent = w.domain;
      // Keep DNS pointing badge independent from HTTP uptime errors.
      const vis =
        w.visibility === "public" ||
        w.visibility === "public_auth" ||
        w.visibility === "internal" ||
        w.visibility === "unpointed"
          ? w.visibility
          : w.public_ip
            ? "public"
            : w.internal_ip
              ? "internal"
              : "unpointed";
      const visLabelMap = {
        public: "Public",
        public_auth: "Public · Auth",
        internal: "Internal",
        unpointed: "Unpointed",
      };
      const visClassMap = {
        public: "pill vis-pill vis-public",
        public_auth: "pill vis-pill vis-public-auth",
        internal: "pill vis-pill vis-internal",
        unpointed: "pill vis-pill vis-unpointed",
      };
      const badgeRow = document.createElement("div");
      badgeRow.className = "website-badge-row";
      const badge = document.createElement("span");
      badge.className = visClassMap[vis] || "pill vis-pill";
      badge.textContent = visLabelMap[vis] || vis;
      const tipParts = [];
      if (w.public_ip) tipParts.push(`Public IP: ${w.public_ip}`);
      if (w.internal_ip) tipParts.push(`Internal IP: ${w.internal_ip}`);
      if (!w.public_ip && !w.internal_ip && w.resolved_ip) tipParts.push(`IP: ${w.resolved_ip}`);
      if (tipParts.length > 0) {
        badge.title = tipParts.join(" | ");
      }
      badgeRow.appendChild(badge);
      const stack = w.stack && typeof w.stack === "object" ? w.stack : null;
      if (stack && stack.framework && stack.framework !== "unknown") {
        const fwLabels = {
          wordpress: "WordPress",
          laravel: "Laravel",
          codeigniter: "CodeIgniter",
          moodle: "Moodle",
          joomla: "Joomla",
          drupal: "Drupal",
          nextjs: "Next.js",
          nodejs: "Node.js",
          php: "PHP",
          static: "Static HTML",
        };
        const wsLabels = {
          openlitespeed: "OLS",
          litespeed: "LSWS",
          nginx: "Nginx",
          apache: "Apache",
        };
        const fwBadge = document.createElement("span");
        fwBadge.className = "pill website-stack-badge mono";
        const fwName = fwLabels[stack.framework] || stack.framework;
        fwBadge.textContent = stack.framework_version
          ? `${fwName} ${stack.framework_version}`
          : fwName;
        badgeRow.appendChild(fwBadge);
        const wsLabel = wsLabels[stack.webserver];
        if (wsLabel) {
          const wsBadge = document.createElement("span");
          wsBadge.className = "pill website-ws-badge mono";
          wsBadge.textContent = wsLabel;
          badgeRow.appendChild(wsBadge);
        }
      }
      siteStack.append(link, badgeRow);
      if (w.is_live === false && w.live_reason) {
        const sub = document.createElement("div");
        sub.className = "view-sub";
        sub.textContent = w.live_reason;
        siteStack.appendChild(sub);
      }
      siteTd.appendChild(siteStack);
      tr.appendChild(siteTd);

      const whTd = document.createElement("td");
      whTd.className = "mono";
      whTd.textContent = w.node_id;
      tr.appendChild(whTd);

      const phpTd = document.createElement("td");
      const phpPill = document.createElement("span");
      phpPill.className = "pill mono";
      phpPill.textContent = w.php_runtime || DASH;
      if (w.php_source) {
        phpPill.title = `Source: ${w.php_source}`;
      }
      phpTd.appendChild(phpPill);
      tr.appendChild(phpTd);

      const sslTd = document.createElement("td");
      const sslPill = document.createElement("span");
      sslPill.className = w.ssl_enabled ? "pill pill-ok mono" : "pill mono";
      sslPill.textContent = w.ssl_enabled ? "HTTPS" : "HTTP";
      sslTd.appendChild(sslPill);
      tr.appendChild(sslTd);

      const uptimeTd = document.createElement("td");
      const uptimeBtn = document.createElement("button");
      uptimeBtn.type = "button";
      uptimeBtn.className = "uptime-cell-btn";
      const pd = w.prtg_domain && typeof w.prtg_domain === "object" ? w.prtg_domain : null;
      uptimeBtn.title = "View domain uptime & diagnostics";

      if (pd && pd.monitored) {
        const mainRow = document.createElement("div");
        mainRow.className = "uptime-main-row mono";
        const dot = document.createElement("span");
        dot.className =
          pd.state === "down"
            ? "uptime-dot uptime-dot-down"
            : pd.state === "warning"
              ? "uptime-dot uptime-dot-warn"
              : pd.state === "paused"
                ? "uptime-dot uptime-dot-paused"
                : "uptime-dot uptime-dot-up";
        const pctText =
          typeof pd.uptime_pct === "number" ? `${pd.uptime_pct.toFixed(2)}%` : (pd.uptime_raw || "-");
        const rtText = formatResponseTimeMs(pd.response_ms);
        const txt = document.createElement("span");
        txt.textContent = rtText ? `${pctText} · ${rtText}` : pctText;
        mainRow.append(dot, txt);
        uptimeBtn.appendChild(mainRow);

        const subLine = document.createElement("div");
        subLine.className = "uptime-meta mono";
        const ts = formatCheckDateTime(pd.last_check_iso || pd.fetched_at);
        subLine.textContent = ts ? `PRTG · ${ts}` : `PRTG${pd.sensor_id ? ` · #${pd.sensor_id}` : ""}`;
        uptimeBtn.appendChild(subLine);
      } else if (w.uptime_source === "origin" && w.internal_ip) {
        const totalChecks = Number(w.total_checks || 0);
        if (totalChecks > 0) {
          const mainRow = document.createElement("div");
          mainRow.className = "uptime-main-row mono";
          const dot = document.createElement("span");
          dot.className = w.is_up === false ? "uptime-dot uptime-dot-down" : "uptime-dot uptime-dot-up";
          const pctText =
            typeof w.probe_uptime_pct === "number"
              ? `${w.probe_uptime_pct.toFixed(2)}%`
              : typeof w.uptime_pct === "number"
                ? `${w.uptime_pct.toFixed(2)}%`
                : "-";
          const rtText = formatResponseTimeMs(w.last_latency_ms);
          const txt = document.createElement("span");
          txt.textContent = rtText ? `${pctText} · ${rtText}` : pctText;
          mainRow.append(dot, txt);
          uptimeBtn.appendChild(mainRow);

          const subLine = document.createElement("div");
          subLine.className = "uptime-meta mono";
          const ts = formatCheckDateTime(w.last_checked_at);
          subLine.textContent = ts ? `Origin · ${ts}` : `Origin · ${w.internal_ip}`;
          uptimeBtn.appendChild(subLine);
        } else {
          const dash = document.createElement("span");
          dash.className = "uptime-dash mono";
          dash.textContent = "Checking...";
          uptimeBtn.appendChild(dash);
        }
      } else if (vis === "unpointed" || w.uptime_source === "unpointed") {
        const dash = document.createElement("span");
        dash.className = "uptime-dash mono";
        dash.textContent = "-";
        uptimeBtn.appendChild(dash);
      } else if (pd && pd.state === "error") {
        const mainRow = document.createElement("div");
        mainRow.className = "uptime-main-row mono";
        const dot = document.createElement("span");
        dot.className = "uptime-dot uptime-dot-down";
        const txt = document.createElement("span");
        txt.textContent = "PRTG Error";
        mainRow.append(dot, txt);
        uptimeBtn.appendChild(mainRow);
      } else {
        const dash = document.createElement("span");
        dash.className = "uptime-dash mono";
        dash.textContent = "-";
        uptimeBtn.appendChild(dash);
      }
      uptimeBtn.addEventListener("click", () => {
        void openWebsiteProbeDrawer(w);
      });
      uptimeTd.appendChild(uptimeBtn);
      tr.appendChild(uptimeTd);

      const actTd = document.createElement("td");
      actTd.className = "col-actions-right";
      const diagBtn = document.createElement("button");
      diagBtn.type = "button";
      diagBtn.className = "btn btn-ghost btn-sm";
      diagBtn.textContent = "Diagnose";
      diagBtn.addEventListener("click", () => void diagnoseWebsite(w.node_id, w.domain));
      actTd.appendChild(diagBtn);
      tr.appendChild(actTd);

      tbody.appendChild(tr);
    }
    } catch {
      tbody.textContent = "";
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 6;
      td.className = "empty-cell";
      td.textContent = "Unable to render website list right now.";
      tr.appendChild(td);
      tbody.appendChild(tr);
    }
  }

  function applyRoleUi() {
    const user = state.currentUser;
    const role = user && user.role ? user.role : null;
    const isAdmin = role === "admin";
    const isOperator = role === "operator";
    const isContent = role === "content";
    const isViewer = role === "viewer";
    const canSeeOps = isAdmin || isOperator;
    const canSeeInbox = canSeeOps || isContent;

    const showTab = (id, visible) => {
      const t = el(id);
      if (t) {
        t.hidden = !visible;
      }
    };
    showTab("tab-overview", isAdmin || isOperator || isViewer);
    showTab("tab-health", canSeeOps);
    showTab("tab-inbox", canSeeInbox);
    showTab("tab-laptri", canSeeOps);
    showTab("tab-assets", canSeeOps);
    showTab("tab-website", isAdmin || isOperator || isContent || isViewer);
    showTab("tab-chat", isAdmin || isOperator || isContent || isViewer);
    showTab("tab-users", isAdmin);

    const accBadge = el("pending-acc-badge");
    if (accBadge) accBadge.hidden = !canSeeInbox;
    const addHostBtn = el("btn-health-add-webhost");
    if (addHostBtn) addHostBtn.hidden = !isAdmin;
    const updateAllBtn = el("btn-health-update-all");
    if (updateAllBtn && !isAdmin) updateAllBtn.hidden = true;
    const domainInput = el("chat-domain-input");
    if (domainInput && domainInput.options && domainInput.options[0]) {
      const lockSiteOnly = isViewer || isContent;
      domainInput.options[0].hidden = lockSiteOnly;
      if (lockSiteOnly && domainInput.value === "" && domainInput.options.length > 1) {
        domainInput.selectedIndex = 1;
      }
    }
  }

  async function loadUsers() {
    if (!state.authenticated) {
      return;
    }
    try {
      const data = await apiCall("/api/admin/users");
      state.users = Array.isArray(data.users) ? data.users : [];
      renderUsers();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load users");
    }
  }

  function formatUserScope(user) {
    if (user.role === "admin" || user.all_access) {
      return "All Webhosts";
    }
    const nodes = Array.isArray(user.allowed_node_ids) ? user.allowed_node_ids : [];
    const domains = Array.isArray(user.allowed_domains) ? user.allowed_domains : [];
    const items = [...nodes, ...domains];
    if (items.length === 0) {
      return "None";
    }
    const visible = items.slice(0, 3);
    const remaining = items.length - visible.length;
    return remaining > 0 ? `${visible.join(", ")} +${remaining}` : visible.join(", ");
  }

  function renderUsers() {
    const tbody = el("users-tbody");
    if (!tbody) {
      return;
    }
    tbody.textContent = "";
    if (!state.users || state.users.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 6;
      td.className = "empty-cell";
      td.textContent = "No users configured.";
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }
    for (const u of state.users) {
      const tr = document.createElement("tr");
      const nameTd = document.createElement("td");
      nameTd.className = "mono";
      nameTd.textContent = u.username;
      tr.appendChild(nameTd);

      const roleTd = document.createElement("td");
      const rolePill = document.createElement("span");
      rolePill.className =
        u.role === "admin"
          ? "pill pill-ok mono"
          : u.role === "content"
            ? "pill badge-drift mono"
            : "pill mono";
      rolePill.textContent = u.role;
      roleTd.appendChild(rolePill);
      tr.appendChild(roleTd);

      const scopeTd = document.createElement("td");
      if (u.role === "admin" || u.all_access) {
        scopeTd.textContent = "All Webhosts";
      } else {
        const nodes = Array.isArray(u.allowed_node_ids) ? u.allowed_node_ids : [];
        const domains = Array.isArray(u.allowed_domains) ? u.allowed_domains : [];
        const items = [...nodes, ...domains];
        if (items.length === 0) {
          scopeTd.textContent = "None";
        } else {
          const wrapScope = document.createElement("div");
          wrapScope.className = "health-actions-inline";
          for (const item of items.slice(0, 3)) {
            const chip = document.createElement("span");
            chip.className = "pill mono";
            chip.textContent = item;
            wrapScope.appendChild(chip);
          }
          if (items.length > 3) {
            const more = document.createElement("span");
            more.className = "pill mono";
            more.textContent = `+${items.length - 3}`;
            more.title = items.slice(3).join(", ");
            wrapScope.appendChild(more);
          }
          scopeTd.appendChild(wrapScope);
        }
      }
      tr.appendChild(scopeTd);

      const statusTd = document.createElement("td");
      const stPill = document.createElement("span");
      stPill.className = u.is_active ? "pill pill-ok" : "pill";
      stPill.textContent = u.is_active ? "Active" : "Disabled";
      statusTd.appendChild(stPill);
      tr.appendChild(statusTd);

      const loginTd = document.createElement("td");
      loginTd.className = "mono";
      loginTd.textContent = u.last_login_at ? formatRelativeTime(u.last_login_at) : DASH;
      tr.appendChild(loginTd);

      const actTd = document.createElement("td");
      const wrap = document.createElement("div");
      wrap.className = "health-actions-inline";
      const editBtn = document.createElement("button");
      editBtn.type = "button";
      editBtn.className = "btn btn-ghost btn-sm";
      editBtn.textContent = "Edit";
      editBtn.addEventListener("click", () => openUserModal(u));
      const toggleBtn = document.createElement("button");
      toggleBtn.type = "button";
      toggleBtn.className = "btn btn-ghost btn-sm";
      toggleBtn.textContent = u.is_active ? "Disable" : "Enable";
      toggleBtn.addEventListener("click", () => void toggleUserActive(u));
      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "btn btn-ghost btn-sm";
      delBtn.textContent = "Delete";
      delBtn.addEventListener("click", () => void deleteUserAccount(u));
      wrap.append(editBtn, toggleBtn, delBtn);
      actTd.appendChild(wrap);
      tr.appendChild(actTd);
      tbody.appendChild(tr);
    }
  }

  let lastUserModalTrigger = null;

  function openUserModal(user) {
    lastUserModalTrigger = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    state.editingUserId = user ? user.id : null;
    if (el("user-modal-title")) el("user-modal-title").textContent = user ? `Edit ${user.username}` : "New User";
    const uname = el("user-username");
    if (uname) {
      uname.value = user ? user.username : "";
      uname.disabled = Boolean(user);
    }
    if (el("user-password")) el("user-password").value = "";
    if (el("user-password-hint")) {
      el("user-password-hint").textContent = user ? "(leave blank to keep current)" : "(min 8 chars)";
    }
    if (el("user-role")) el("user-role").value = user ? user.role : "viewer";
    if (el("user-all-access")) el("user-all-access").checked = Boolean(user && user.all_access);
    const modalErr = el("user-modal-error");
    if (modalErr) {
      modalErr.hidden = true;
      modalErr.textContent = "";
    }
    if (el("user-nodes")) {
      el("user-nodes").value = user && Array.isArray(user.allowed_node_ids) ? user.allowed_node_ids.join(", ") : "";
    }
    if (el("user-domains")) {
      el("user-domains").value = user && Array.isArray(user.allowed_domains) ? user.allowed_domains.join(", ") : "";
    }
    if (el("user-active")) el("user-active").checked = user ? Boolean(user.is_active) : true;
    const modal = el("user-modal");
    if (modal) {
      modal.hidden = false;
      const firstInput = user ? el("user-password") : uname;
      if (firstInput && typeof firstInput.focus === "function") {
        firstInput.focus();
      }
    }
  }

  function closeUserModal() {
    const modal = el("user-modal");
    if (modal) modal.hidden = true;
    state.editingUserId = null;
    if (lastUserModalTrigger && typeof lastUserModalTrigger.focus === "function") {
      lastUserModalTrigger.focus();
      lastUserModalTrigger = null;
    }
  }

  async function saveUserForm(ev) {
    ev.preventDefault();
    const parseList = (id) =>
      String((el(id) && el(id).value) || "")
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
    const payload = {
      role: el("user-role").value,
      all_access: Boolean(el("user-all-access").checked),
      allowed_node_ids: parseList("user-nodes"),
      allowed_domains: parseList("user-domains"),
      is_active: Boolean(el("user-active").checked),
    };
    const pw = el("user-password").value;
    if (pw) {
      payload.password = pw;
    }
    setError(null);
    const modalErr = el("user-modal-error");
    if (modalErr) {
      modalErr.hidden = true;
      modalErr.textContent = "";
    }
    try {
      if (state.editingUserId) {
        await apiCall(`/api/admin/users/${encodeURIComponent(state.editingUserId)}`, {
          method: "PATCH",
          body: JSON.stringify(payload),
        });
      } else {
        payload.username = el("user-username").value.trim();
        await apiCall("/api/admin/users", {
          method: "POST",
          body: JSON.stringify(payload),
        });
      }
      closeUserModal();
      await loadUsers();
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Failed to save user";
      if (modalErr) {
        modalErr.textContent = msg;
        modalErr.hidden = false;
      } else {
        setError(msg);
      }
    }
  }

  async function toggleUserActive(user) {
    setError(null);
    try {
      await apiCall(`/api/admin/users/${encodeURIComponent(user.id)}`, {
        method: "PATCH",
        body: JSON.stringify({ is_active: !user.is_active }),
      });
      await loadUsers();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update user status");
    }
  }

  let confirmDialogCleanup = null;

  function openConfirmDialog(options) {
    const dialog = el("confirm-dialog");
    const card = dialog ? dialog.querySelector(".confirm-dialog-card") : null;
    const eyebrowEl = el("confirm-dialog-eyebrow");
    const titleEl = el("confirm-dialog-title");
    const subjectWrap = el("confirm-dialog-subject-wrap");
    const subjectEl = el("confirm-dialog-subject");
    const messageEl = el("confirm-dialog-message");
    const closeBtn = el("btn-confirm-dialog-close");
    const cancelBtn = el("btn-confirm-dialog-cancel");
    const confirmBtn = el("btn-confirm-dialog-confirm");

    if (!dialog || !titleEl || !messageEl || !cancelBtn || !confirmBtn) {
      return Promise.resolve(false);
    }

    if (typeof confirmDialogCleanup === "function") {
      confirmDialogCleanup();
    }

    const triggerEl = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const tone = options && options.tone === "default" ? "default" : "danger";
    const confirmText = (options && options.confirmText) || "Confirm";
    const cancelText = (options && options.cancelText) || "Cancel";
    const loadingText = (options && options.loadingText) || "Processing...";
    const onConfirm = options && typeof options.onConfirm === "function" ? options.onConfirm : null;

    if (card) {
      card.setAttribute("data-tone", tone);
    }
    if (eyebrowEl) {
      eyebrowEl.textContent = (options && options.eyebrow) || "CONFIRMATION";
    }
    titleEl.textContent = (options && options.title) || "Confirm Action";
    messageEl.textContent = (options && options.message) || "";
    if (subjectWrap && subjectEl) {
      const subjectLabel = options && options.subjectLabel ? String(options.subjectLabel).trim() : "";
      subjectWrap.hidden = !subjectLabel;
      subjectEl.textContent = subjectLabel;
    }

    cancelBtn.textContent = cancelText;
    cancelBtn.disabled = false;
    confirmBtn.textContent = confirmText;
    confirmBtn.disabled = false;
    confirmBtn.className = tone === "danger" ? "btn btn-danger-solid" : "btn btn-primary";
    if (closeBtn) {
      closeBtn.disabled = false;
    }

    let busy = false;
    let settled = false;

    return new Promise((resolve) => {
      const close = (result) => {
        if (settled) {
          return;
        }
        settled = true;
        dialog.hidden = true;
        if (closeBtn) closeBtn.removeEventListener("click", onCancel);
        cancelBtn.removeEventListener("click", onCancel);
        confirmBtn.removeEventListener("click", onConfirmClick);
        dialog.removeEventListener("click", onBackdropClick);
        document.removeEventListener("keydown", onKeyDown);
        confirmDialogCleanup = null;
        if (triggerEl && typeof triggerEl.focus === "function" && triggerEl.isConnected) {
          triggerEl.focus();
        }
        resolve(result);
      };

      const onCancel = () => {
        if (!busy) {
          close(false);
        }
      };

      const onBackdropClick = (ev) => {
        if (ev.target === dialog && !busy) {
          close(false);
        }
      };

      const onKeyDown = (ev) => {
        if (ev.key === "Escape" && !busy) {
          ev.preventDefault();
          ev.stopPropagation();
          close(false);
        }
      };

      const onConfirmClick = async () => {
        if (busy) {
          return;
        }
        if (!onConfirm) {
          close(true);
          return;
        }
        busy = true;
        confirmBtn.disabled = true;
        cancelBtn.disabled = true;
        if (closeBtn) closeBtn.disabled = true;
        confirmBtn.textContent = loadingText;
        try {
          await onConfirm();
          busy = false;
          close(true);
        } catch {
          busy = false;
          close(false);
        }
      };

      confirmDialogCleanup = () => close(false);
      if (closeBtn) closeBtn.addEventListener("click", onCancel);
      cancelBtn.addEventListener("click", onCancel);
      confirmBtn.addEventListener("click", onConfirmClick);
      dialog.addEventListener("click", onBackdropClick);
      document.addEventListener("keydown", onKeyDown);

      dialog.hidden = false;
      cancelBtn.focus();
    });
  }

  async function deleteUserAccount(user) {
    await openConfirmDialog({
      eyebrow: "USER MANAGEMENT",
      title: "Delete User",
      subjectLabel: user.username,
      message: "This action cannot be undone and will immediately revoke all active sessions for this account.",
      confirmText: "Delete User",
      cancelText: "Cancel",
      loadingText: "Deleting...",
      tone: "danger",
      onConfirm: async () => {
        setError(null);
        try {
          await apiCall(`/api/admin/users/${encodeURIComponent(user.id)}`, {
            method: "DELETE",
          });
          await loadUsers();
        } catch (err) {
          setError(err instanceof Error ? err.message : "Failed to delete user");
          throw err;
        }
      },
    });
  }

  async function diagnoseWebsite(nodeId, domain) {
    setError(null);
    try {
      const data = await apiCall("/api/admin/chat/sessions", {
        method: "POST",
        body: JSON.stringify({ node_id: nodeId, domain }),
      });
      state.chatSession = data.session;
      state.lastTurnCallsCount = 0;
      switchTab("chat");
      const nodeSelect = el("chat-node-select");
      if (nodeSelect) {
        nodeSelect.value = nodeId;
        populateChatDomainOptions();
      }
      const domainSelect = el("chat-domain-input");
      if (domainSelect) {
        domainSelect.value = domain;
      }
      updateHash("chat", data.session.id);
      renderChatHistory();
      renderChat();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to open site diagnosis");
    }
  }

  function renderChatHistory() {
    const list = el("chat-history-list");
    if (!list) {
      return;
    }
    list.textContent = "";
    const sessions = Array.isArray(state.chatSessions) ? state.chatSessions : [];
    if (sessions.length === 0) {
      const empty = document.createElement("div");
      empty.className = "chat-history-empty";
      empty.textContent = "No saved conversations yet.";
      list.appendChild(empty);
      return;
    }
    const activeId = state.chatSession ? state.chatSession.id : null;
    for (const item of sessions) {
      const row = document.createElement("div");
      row.className = `chat-history-item${item.id === activeId ? " is-active" : ""}`;
      row.setAttribute("role", "listitem");
      row.tabIndex = 0;

      const title = document.createElement("div");
      title.className = "chat-history-title";
      title.textContent = item.title || "New chat";
      title.title = item.title || "New chat";

      const meta = document.createElement("div");
      meta.className = "chat-history-meta mono";
      const badge = document.createElement("span");
      badge.className = "chat-history-badge";
      badge.textContent = item.focus_domain || item.node_id || "general";
      const when = document.createElement("span");
      when.textContent = formatRelativeTime(item.updated_at || item.created_at);
      meta.append(badge, document.createTextNode("\u00b7"), when);

      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "chat-history-delete";
      delBtn.textContent = "\u00d7";
      delBtn.title = "Delete conversation";
      delBtn.setAttribute("aria-label", `Delete ${item.title || "conversation"}`);
      delBtn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        void deleteChatSession(item.id);
      });

      row.append(title, meta, delBtn);
      row.addEventListener("click", () => void resumeChatSession(item.id));
      row.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          void resumeChatSession(item.id);
        }
      });
      list.appendChild(row);
    }
  }

  async function loadChatSessions() {
    if (!state.authenticated) {
      return;
    }
    try {
      const data = await apiCall("/api/admin/chat/sessions?limit=50");
      state.chatSessions = Array.isArray(data.sessions) ? data.sessions : [];
      renderChatHistory();
    } catch {
      // Non-fatal; keep existing sidebar list.
    }
  }

  async function resumeChatSession(sessionId, opts) {
    if (!sessionId) {
      return;
    }
    setError(null);
    try {
      const data = await apiCall(`/api/admin/chat/sessions/${encodeURIComponent(sessionId)}`);
      const session = data.session;
      state.chatSession = session;
      state.lastTurnCallsCount = 0;
      const nodeSelect = el("chat-node-select");
      if (nodeSelect && session.node_id) {
        nodeSelect.value = session.node_id;
        populateChatDomainOptions();
      }
      const domainSelect = el("chat-domain-input");
      if (domainSelect) {
        domainSelect.value = session.focus_domain || "";
      }
      if (!opts || opts.updateHash !== false) {
        updateHash("chat", session.id);
      }
      renderChatHistory();
      renderChat();
    } catch (err) {
      if (!opts || !opts.silentNotFound) {
        setError(err instanceof Error ? err.message : "Failed to load conversation");
      }
      if (state.chatSession && state.chatSession.id === sessionId) {
        state.chatSession = null;
      }
      renderChatHistory();
      renderChat();
    }
  }

  async function deleteChatSession(sessionId) {
    setError(null);
    try {
      await apiCall(`/api/admin/chat/sessions/${encodeURIComponent(sessionId)}`, {
        method: "DELETE",
      });
      state.chatSessions = (state.chatSessions || []).filter((s) => s.id !== sessionId);
      if (state.chatSession && state.chatSession.id === sessionId) {
        state.chatSession = null;
        state.lastTurnCallsCount = 0;
        updateHash("chat", null);
        renderChat();
      }
      renderChatHistory();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete conversation");
    }
  }

  function startNewChat() {
    state.chatSession = null;
    state.lastTurnCallsCount = 0;
    state.pendingChatUserMessage = null;
    updateHash("chat", null);
    renderChatHistory();
    renderChat();
    const nodeSelect = el("chat-node-select");
    if (nodeSelect) {
      nodeSelect.focus();
    }
  }

  function assetPhpRuntimes(asset) {
    if (!asset) {
      return [];
    }
    const raw = Array.isArray(asset.php_runtimes)
      ? asset.php_runtimes
      : asset.hardware && Array.isArray(asset.hardware.php_runtimes)
        ? asset.hardware.php_runtimes
        : [];
    return raw.filter((item) => typeof item === "string" && item.length > 0);
  }

  function assetSiteCount(asset) {
    if (!asset) {
      return 0;
    }
    if (typeof asset.domain_count === "number") {
      return asset.domain_count;
    }
    return Array.isArray(asset.domains) ? asset.domains.length : 0;
  }

  // ---------- Chat ----------
  function isViewerRole() {
    return Boolean(state.currentUser && state.currentUser.role === "viewer");
  }

  function isContentRole() {
    return Boolean(state.currentUser && state.currentUser.role === "content");
  }

  function isViewerOrContent() {
    return isViewerRole() || isContentRole();
  }

  function populateChatDomainOptions() {
    const nodeSelect = el("chat-node-select");
    const select = el("chat-domain-input");
    if (!select) {
      return;
    }
    const isViewer = isViewerRole();
    const nodeId = nodeSelect ? nodeSelect.value : "";
    const current = select.value;
    const asset = state.assets.find((item) => item.node_id === nodeId) || null;
    let domains = [];
    if (isViewer) {
      domains = state.websites.filter((entry) => entry && entry.node_id === nodeId);
    } else if (asset && Array.isArray(asset.domains)) {
      domains = asset.domains;
    } else {
      domains = state.domains.filter((entry) => entry && entry.node_id === nodeId);
    }
    select.disabled = !nodeId || domains.length === 0;
    select.textContent = "";
    if (!isViewer) {
      const placeholder = document.createElement("option");
      placeholder.value = "";
      placeholder.textContent = nodeId ? "All sites (webhost-wide)" : "Select a webhost first";
      select.appendChild(placeholder);
    } else if (!nodeId || domains.length === 0) {
      const placeholder = document.createElement("option");
      placeholder.value = "";
      placeholder.textContent = nodeId ? "No authorized sites" : "Select a webhost first";
      select.appendChild(placeholder);
    }
    for (const entry of domains) {
      if (!entry || !entry.domain) {
        continue;
      }
      const option = document.createElement("option");
      option.value = entry.domain;
      option.textContent = entry.docroot
        ? `${entry.domain} · ${entry.docroot}`
        : entry.domain;
      select.appendChild(option);
    }
    if (current && Array.from(select.options).some((option) => option.value === current)) {
      select.value = current;
    } else if (isViewer && domains.length > 0 && domains[0] && domains[0].domain) {
      select.value = domains[0].domain;
    }
  }

  function populateWebhostOptions() {
    const select = el("chat-node-select");
    if (!select) {
      return;
    }
    const isViewer = isViewerRole();
    const current = select.value;
    select.textContent = "";
    const placeholder = document.createElement("option");
    placeholder.value = "";
    placeholder.textContent = "Select a webhost";
    select.appendChild(placeholder);

    if (isViewer) {
      const countsByNode = new Map();
      for (const site of state.websites) {
        if (!site || !site.node_id) continue;
        countsByNode.set(site.node_id, (countsByNode.get(site.node_id) || 0) + 1);
      }
      const sortedNodes = Array.from(countsByNode.entries()).sort((a, b) =>
        a[0].localeCompare(b[0]),
      );
      for (const [nodeId, count] of sortedNodes) {
        const option = document.createElement("option");
        option.value = nodeId;
        option.textContent = `${nodeId} · ${count} ${count === 1 ? "site" : "sites"}`;
        select.appendChild(option);
      }
      if (current && Array.from(select.options).some((option) => option.value === current)) {
        select.value = current;
      } else if (sortedNodes.length > 0) {
        select.value = sortedNodes[0][0];
      }
    } else {
      for (const asset of state.assets) {
        const sites = assetSiteCount(asset);
        const php = assetPhpRuntimes(asset);
        const option = document.createElement("option");
        option.value = asset.node_id;
        option.textContent = `${asset.node_id} · ${sites} sites${php.length > 0 ? ` · ${php.join(", ")}` : ""}`;
        select.appendChild(option);
      }
      if (current && Array.from(select.options).some((option) => option.value === current)) {
        select.value = current;
      }
    }
    populateChatDomainOptions();
  }

  function appendReportAttachment(card, artifact) {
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
    meta.textContent = `${formatPeriodRange(artifact.period_start, artifact.period_end)} | ${sizeLabel}`;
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

  function appendInlineMarkdown(parent, text) {
    const tokenRe = /(\*\*[^*]+\*\*|`[^`]+`)/g;
    let lastIndex = 0;
    let match;
    while ((match = tokenRe.exec(text)) !== null) {
      if (match.index > lastIndex) {
        parent.appendChild(document.createTextNode(text.slice(lastIndex, match.index)));
      }
      const token = match[0];
      if (token.startsWith("**") && token.endsWith("**")) {
        const strong = document.createElement("strong");
        strong.textContent = token.slice(2, -2);
        parent.appendChild(strong);
      } else if (token.startsWith("`") && token.endsWith("`")) {
        const code = document.createElement("code");
        code.className = "chat-inline-code";
        code.textContent = token.slice(1, -1);
        parent.appendChild(code);
      }
      lastIndex = match.index + token.length;
    }
    if (lastIndex < text.length) {
      parent.appendChild(document.createTextNode(text.slice(lastIndex)));
    }
  }

  function renderSafeMarkdown(container, rawText) {
    const text = String(rawText ?? "");
    const parts = text.split(/(```[\s\S]*?```)/g);
    for (const part of parts) {
      if (!part) {
        continue;
      }
      if (part.startsWith("```") && part.endsWith("```") && part.length >= 6) {
        const inner = part.slice(3, -3).replace(/^[a-zA-Z0-9_-]*\n/, "");
        const pre = document.createElement("pre");
        pre.className = "code-block chat-code-block";
        const code = document.createElement("code");
        code.textContent = inner.replace(/\n$/, "");
        pre.appendChild(code);
        container.appendChild(pre);
        continue;
      }
      const lines = part.split("\n");
      let listEl = null;
      let listTag = null;
      const flushList = () => {
        if (listEl) {
          container.appendChild(listEl);
          listEl = null;
          listTag = null;
        }
      };
      for (const line of lines) {
        const bulletMatch = /^\s*[-*]\s+(.*)$/.exec(line);
        const orderedMatch = /^\s*\d+\.\s+(.*)$/.exec(line);
        if (bulletMatch || orderedMatch) {
          const desiredTag = bulletMatch ? "ul" : "ol";
          if (!listEl || listTag !== desiredTag) {
            flushList();
            listEl = document.createElement(desiredTag);
            listEl.className = "chat-md-list";
            listTag = desiredTag;
          }
          const li = document.createElement("li");
          appendInlineMarkdown(li, (bulletMatch || orderedMatch)[1]);
          listEl.appendChild(li);
          continue;
        }
        flushList();
        if (line.trim().length === 0) {
          continue;
        }
        const p = document.createElement("p");
        p.className = "chat-md-p";
        appendInlineMarkdown(p, line);
        container.appendChild(p);
      }
      flushList();
    }
  }

  function renderThinkingBubble(container) {
    const card = document.createElement("div");
    card.className = "chat-msg chat-msg-assistant chat-msg-thinking";

    const role = document.createElement("div");
    role.className = "chat-msg-role";
    role.textContent = "ASSISTANT";
    card.appendChild(role);

    const body = document.createElement("div");
    body.className = "chat-thinking";
    const dots = document.createElement("span");
    dots.className = "chat-thinking-dots";
    dots.setAttribute("aria-hidden", "true");
    for (let i = 0; i < 3; i += 1) {
      dots.appendChild(document.createElement("span"));
    }
    const label = document.createElement("span");
    label.textContent = "Thinking\u2026";
    body.append(dots, label);
    card.appendChild(body);
    container.appendChild(card);
  }

  function parseToolResultEntry(msg) {
    const raw = typeof msg.content === "string" ? msg.content : String(msg.content ?? "");
    let parsed = null;
    try {
      const candidate = JSON.parse(raw);
      if (candidate && typeof candidate === "object" && !Array.isArray(candidate)) {
        parsed = candidate;
      }
    } catch {
      parsed = null;
    }

    const toolName =
      msg.tool_name ||
      msg.tool ||
      (parsed && (parsed.tool || parsed.tool_name || parsed.action)) ||
      "diagnostic";

    let status = "ok";
    if (typeof msg.status === "string" && msg.status.trim()) {
      status = msg.status.trim().toLowerCase();
    } else if (parsed && typeof parsed.status === "string" && parsed.status.trim()) {
      status = parsed.status.trim().toLowerCase();
    } else if (parsed && (parsed.ok === false || parsed.error)) {
      status = "failed";
    }

    let outputText = raw;
    if (parsed) {
      if (typeof parsed.output === "string") {
        outputText = parsed.output;
      } else if (typeof parsed.error === "string") {
        outputText = parsed.error;
      } else if (parsed.result !== undefined) {
        outputText =
          typeof parsed.result === "string"
            ? parsed.result
            : JSON.stringify(parsed.result, null, 2);
      } else {
        outputText = JSON.stringify(parsed, null, 2);
      }
    }

    return {
      tool: String(toolName),
      status,
      output: outputText || "(no output)",
    };
  }

  function appendDiagnosticTraceDisclosure(card, toolMessages) {
    if (!Array.isArray(toolMessages) || toolMessages.length === 0) {
      return;
    }
    const entries = toolMessages.map(parseToolResultEntry);
    const uniqueNames = [];
    for (const entry of entries) {
      if (entry.tool && entry.tool !== "diagnostic" && !uniqueNames.includes(entry.tool)) {
        uniqueNames.push(entry.tool);
      }
    }
    const noun = entries.length === 1 ? "diagnostic" : "diagnostics";
    const nameSuffix = uniqueNames.length > 0 ? ` (${uniqueNames.join(", ")})` : "";

    const details = document.createElement("details");
    details.className = "chat-trace-disclosure";
    const summary = document.createElement("summary");
    summary.textContent = `Checked ${entries.length} ${noun}${nameSuffix}`;
    details.appendChild(summary);

    const list = document.createElement("div");
    list.className = "chat-trace-list";
    for (const entry of entries) {
      const item = document.createElement("div");
      item.className = "chat-trace-item";

      const head = document.createElement("div");
      head.className = "chat-trace-head";
      const name = document.createElement("span");
      name.textContent = entry.tool;
      const status = document.createElement("span");
      const isFailed = entry.status === "failed" || entry.status === "error";
      status.className = `chat-trace-status${isFailed ? " is-failed" : ""}`;
      status.textContent = entry.status;
      head.append(name, status);

      const pre = document.createElement("pre");
      pre.className = "chat-trace-output";
      pre.textContent = entry.output;

      item.append(head, pre);
      list.appendChild(item);
    }
    details.appendChild(list);
    card.appendChild(details);
  }

  function renderMessageCards(container, messages) {
    const groups = [];
    let pendingTools = [];

    for (const msg of messages) {
      if (msg.role === "tool_result" || msg.role === "tool") {
        const last = groups[groups.length - 1];
        if (last && last.msg.role === "assistant") {
          last.tools.push(msg);
        } else {
          pendingTools.push(msg);
        }
        continue;
      }

      const entry = { msg, tools: [] };
      if (msg.role === "assistant" && pendingTools.length > 0) {
        entry.tools.push(...pendingTools);
        pendingTools = [];
      }
      groups.push(entry);
    }

    for (const group of groups) {
      const { msg, tools } = group;
      const card = document.createElement("div");
      const roleClass = msg.role === "user" ? "chat-msg-user" : "chat-msg-assistant";
      card.className = `chat-msg ${roleClass}`;

      const role = document.createElement("div");
      role.className = "chat-msg-role";
      role.textContent = msg.role.toUpperCase();
      card.appendChild(role);

      const body = document.createElement("div");
      body.className = "chat-msg-body";
      if (msg.role === "assistant") {
        renderSafeMarkdown(body, msg.content);
      } else {
        body.textContent = msg.content;
      }
      card.appendChild(body);

      if (tools.length > 0) {
        appendDiagnosticTraceDisclosure(card, tools);
      } else if (Array.isArray(msg.tool_calls) && msg.tool_calls.length > 0) {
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
        appendReportAttachment(card, artifact);
      }

      container.appendChild(card);
    }

    if (pendingTools.length > 0) {
      const orphan = document.createElement("div");
      orphan.className = "chat-msg chat-msg-assistant";
      appendDiagnosticTraceDisclosure(orphan, pendingTools);
      container.appendChild(orphan);
    }
  }

  function renderChat() {
    const meta = el("chat-scope-meta");
    const docrootEl = el("chat-scope-docroot");
    const callsEl = el("chat-scope-calls");
    const unlockBtn = el("btn-chat-unlock");
    const stream = el("chat-stream");
    const msgInput = el("chat-message-input");
    const sendBtn = el("btn-chat-send");
    if (!stream || !msgInput || !sendBtn) {
      return;
    }

    const s = state.chatSession;
    const locked = Boolean(s && s.node_id);
    const isViewer = Boolean(state.currentUser && state.currentUser.role === "viewer");
    msgInput.disabled = !locked || state.chatSending;
    sendBtn.disabled = !locked || state.chatSending;
    stream.textContent = "";
    if (unlockBtn) {
      unlockBtn.hidden = !locked;
    }
    if (meta) {
      meta.hidden = !locked;
    }

    if (!locked) {
      if (docrootEl) {
        docrootEl.textContent = "";
        docrootEl.removeAttribute("title");
        docrootEl.hidden = true;
      }
      if (callsEl) {
        callsEl.textContent = "";
      }
      const empty = document.createElement("div");
      empty.className = "empty-state";
      const icon = document.createElement("span");
      icon.className = "empty-icon";
      icon.innerHTML = ICONS.emptyChat;
      const title = document.createElement("div");
      title.className = "empty-title";
      title.textContent = "No webhost locked";
      const sub = document.createElement("div");
      sub.className = "empty-sub";
      sub.textContent = isViewer
        ? "Select a webhost and site to start a read-only diagnostic chat."
        : "Lock a webhost to inspect global PHP runtimes, services, resources, or host-wide persistence.";
      empty.append(icon, title, sub);
      stream.appendChild(empty);
      return;
    }

    const maxCalls = Number(s.max_tool_calls || s.max_calls_per_turn || 20);
    if (docrootEl) {
      const docroot = s.focus_domain && s.scoped_docroot ? String(s.scoped_docroot) : "";
      docrootEl.hidden = !docroot;
      docrootEl.textContent = docroot;
      if (docroot) {
        docrootEl.title = docroot;
      } else {
        docrootEl.removeAttribute("title");
      }
    }
    if (callsEl) {
      callsEl.textContent = `${state.lastTurnCallsCount}/${maxCalls} calls`;
    }

    const hasMessages = Array.isArray(s.messages) && s.messages.length > 0;
    if (!hasMessages && !state.pendingChatUserMessage && !state.chatSending) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      const icon = document.createElement("span");
      icon.className = "empty-icon";
      icon.innerHTML = ICONS.emptyChat;
      const title = document.createElement("div");
      title.className = "empty-title";
      title.textContent = s.focus_domain
        ? `Focused on ${s.focus_domain}`
        : isViewer
          ? `Webhost ${s.node_id}`
          : `Webhost ${s.node_id} · ${s.site_count} sites`;
      const sub = document.createElement("div");
      sub.className = "empty-sub";
      sub.textContent = s.focus_domain
        ? isViewer
          ? "Ask about files, configuration, or error logs for this site."
          : `Ask about modified PHP files, error logs, or this vhost. Global PHP or service changes affect all ${s.site_count} sites on ${s.node_id}.`
        : "Ask about global PHP runtimes, lsws/nginx/apache2 services, resources, or host-wide persistence. Select a focus domain for docroot/log diagnostics.";
      empty.append(icon, title, sub);
      stream.appendChild(empty);
      return;
    }

    const displayMessages = hasMessages ? [...s.messages] : [];
    if (state.pendingChatUserMessage) {
      displayMessages.push({
        role: "user",
        content: state.pendingChatUserMessage,
      });
    }
    renderMessageCards(stream, displayMessages);
    if (state.chatSending) {
      renderThinkingBubble(stream);
    }
    stream.scrollTop = stream.scrollHeight;
  }

  async function lockDomainScope(ev) {
    ev.preventDefault();
    const nodeId = el("chat-node-select").value.trim();
    const focusDomain = el("chat-domain-input").value.trim();
    if (!nodeId) {
      setError("Select a webhost from inventory to lock investigation scope.");
      return;
    }
    setError(null);
    setLoading(true, `Locking webhost ${nodeId}...`);
    try {
      const body = { node_id: nodeId };
      if (focusDomain.length > 0) {
        body.domain = focusDomain;
      }
      const data = await apiCall("/api/admin/chat/sessions", {
        method: "POST",
        body: JSON.stringify(body),
      });
      state.chatSession = data.session;
      state.lastTurnCallsCount = 0;
      updateHash("chat", data.session.id);
      void loadChatSessions();
      renderChat();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to lock webhost scope");
    } finally {
      setLoading(false);
    }
  }

  async function ensureLaptriSession() {
    if (state.laptriSession) {
      return state.laptriSession;
    }
    const data = await apiCall("/api/admin/chat/sessions", {
      method: "POST",
      body: JSON.stringify({}),
    });
    state.laptriSession = data.session;
    return state.laptriSession;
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

  async function loadReports() {
    if (!state.authenticated) {
      return;
    }
    try {
      const data = await apiCall("/api/admin/reports");
      state.reports = data.reports || [];
      renderReports();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load reports");
    }
  }

  function renderReports() {
    const list = el("reports-list");
    const empty = el("reports-empty");
    if (!list || !empty) {
      return;
    }
    list.textContent = "";
    if (state.reports.length === 0) {
      empty.hidden = false;
      list.hidden = true;
      return;
    }
    empty.hidden = true;
    list.hidden = false;
    for (const report of state.reports) {
      const li = document.createElement("li");
      li.className = "report-item";

      const title = document.createElement("div");
      title.className = "report-item-title";
      title.textContent = report.title || report.filename;
      li.appendChild(title);

      const meta = document.createElement("div");
      meta.className = "report-item-meta";
      const bytes = Number(report.byte_size || 0);
      const sizeLabel = bytes >= 1024 ? `${(bytes / 1024).toFixed(1)} KB` : `${bytes} B`;
      meta.textContent = `${formatPeriodRange(report.period_start, report.period_end)} | ${formatLocalTimestamp(report.created_at)} | ${sizeLabel}`;
      li.appendChild(meta);

      const actions = document.createElement("div");
      actions.className = "report-item-actions";
      const downloadBtn = document.createElement("button");
      downloadBtn.type = "button";
      downloadBtn.className = "btn btn-ghost btn-sm";
      downloadBtn.textContent = "Download .xlsx";
      downloadBtn.addEventListener("click", () => {
        void downloadReportArtifact(report.id, report.filename);
      });
      actions.appendChild(downloadBtn);
      li.appendChild(actions);
      list.appendChild(li);
    }
  }

  function syncLaptriSendState() {
    const msgInput = el("laptri-message-input");
    const sendBtn = el("btn-laptri-send");
    if (!sendBtn) {
      return;
    }
    const hasText = Boolean(msgInput && msgInput.value.trim().length > 0);
    sendBtn.disabled = Boolean(state.laptriSending) || !hasText;
  }

  function renderLaptri() {
    const banner = el("laptri-scope-banner");
    const stream = el("laptri-stream");
    const msgInput = el("laptri-message-input");
    const sendBtn = el("btn-laptri-send");
    if (!banner || !stream || !msgInput || !sendBtn) {
      return;
    }
    msgInput.disabled = false;
    syncLaptriSendState();
    stream.textContent = "";
    const s = state.laptriSession;
    banner.textContent = s ? "Session active" : "Session ready";
    banner.title = s
      ? "Laptri session active. Reports are generated on the Hub; no Agent jobs are queued."
      : "Quarterly report session ready. Ask for a period or pick a quick prompt.";

    if (!s || !s.messages || s.messages.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      const icon = document.createElement("span");
      icon.className = "empty-icon";
      icon.innerHTML = ICONS.file;
      const title = document.createElement("div");
      title.className = "empty-title";
      title.textContent = "Generate a quarterly report";
      const sub = document.createElement("div");
      sub.className = "empty-sub";
      sub.textContent = 'Ask "buatkan laptri Q4 2026" or pick a quick prompt below. Reports include executive summary, asset inventory, and incidents.';
      empty.append(icon, title, sub);
      stream.appendChild(empty);
      return;
    }

    renderMessageCards(stream, s.messages);
    stream.scrollTop = stream.scrollHeight;
  }

  async function sendLaptriMessage(textOverride) {
    const input = el("laptri-message-input");
    const text = (textOverride || (input ? input.value : "")).trim();
    if (!text) {
      return;
    }
    setError(null);
    state.laptriSending = true;
    syncLaptriSendState();
    setLoading(true, "Generating quarterly report...");
    try {
      const session = await ensureLaptriSession();
      const data = await apiCall(
        `/api/admin/chat/sessions/${encodeURIComponent(session.id)}/messages`,
        {
          method: "POST",
          body: JSON.stringify({ message: text }),
        },
      );
      if (input) {
        input.value = "";
      }
      state.laptriSession = data.session;
      renderLaptri();
      await loadReports();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Laptri generation failed");
    } finally {
      state.laptriSending = false;
      syncLaptriSendState();
      setLoading(false);
    }
  }

  async function sendChatMessage(ev) {
    if (ev) {
      ev.preventDefault();
    }
    if (state.chatSending) {
      return;
    }
    const input = el("chat-message-input");
    const text = input.value.trim();
    if (!text) {
      return;
    }
    if (!state.chatSession || !state.chatSession.node_id) {
      setError("Lock a webhost scope before sending a diagnostic request.");
      return;
    }
    setError(null);
    state.chatSending = true;
    state.pendingChatUserMessage = text;
    input.value = "";
    renderChat();
    try {
      const data = await apiCall(
        `/api/admin/chat/sessions/${encodeURIComponent(state.chatSession.id)}/messages`,
        {
          method: "POST",
          body: JSON.stringify({ message: text }),
        },
      );
      state.chatSession = data.session;
      state.lastTurnCallsCount = (data.queued_diagnostics || []).length;
      updateHash("chat", data.session.id);
      void loadChatSessions();
      if (data.draft_acc_job) {
        await loadJobs();
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Chat turn failed");
    } finally {
      state.chatSending = false;
      state.pendingChatUserMessage = null;
      renderChat();
      maybeStartChatPolling();
      input.focus();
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
      const statusVal = el("filter-status") ? el("filter-status").value : "pending_acc";
      const sevVal = el("filter-severity") ? el("filter-severity").value : "all";
      const copy = {
        pending_acc: {
          title: "No pending ACC jobs",
          sub: "All nodes nominal. Lock a domain in Chat or run triage to create a finding.",
        },
        approved: {
          title: "No approved jobs",
          sub: "Approved bundles appear here while waiting for Agent execution.",
        },
        verified: {
          title: "No verified jobs",
          sub: "Executed jobs with verified post-checks appear here.",
        },
        all: {
          title: "No jobs found",
          sub: "No findings or remediation jobs match the current filters.",
        },
      };
      const selected = copy[statusVal] || copy.all;
      const titleEl = el("queue-empty-title");
      const subEl = el("queue-empty-sub");
      if (titleEl) {
        titleEl.textContent = sevVal !== "all" && statusVal === "all" ? "No matching jobs" : selected.title;
      }
      if (subEl) {
        subEl.textContent =
          sevVal !== "all" && statusVal === "all"
            ? "No jobs match the selected severity. Try another filter."
            : selected.sub;
      }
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
      leftInfo.className = "queue-item-meta mono queue-item-scope";
      const dot = document.createElement("span");
      dot.className = `sev-dot sev-${job.severity || "info"}`;
      dot.setAttribute("aria-hidden", "true");
      leftInfo.appendChild(dot);
      const scopeLines = document.createElement("span");
      scopeLines.className = "queue-item-scope-lines";
      const domainLine = document.createElement("span");
      domainLine.className = "queue-item-domain";
      domainLine.textContent = job.domain || "host-scope";
      const nodeLine = document.createElement("span");
      nodeLine.className = "queue-item-node";
      nodeLine.textContent = job.node_id;
      scopeLines.append(domainLine, nodeLine);
      leftInfo.appendChild(scopeLines);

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
      const tierBadge = document.createElement("span");
      const isHostTier = job.scope_tier === "host";
      tierBadge.className = isHostTier ? "pill badge-high" : "pill badge-safe";
      tierBadge.textContent = isHostTier ? "Escalated to Ops" : "Site Approval";
      const status = document.createElement("span");
      status.className = "muted";
      status.textContent = formatJobStatus(job);
      bottom.append(sev, tierBadge, status);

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
    el("detail-status").textContent = formatJobStatus(job);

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
    el("plan-expires").textContent = formatLocalTimestamp(job.expires_at);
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
    const blockedByEscalation = isContentRole() && job.scope_tier === "host";
    const accBtn = el("btn-open-acc");
    const rejectBtn = el("btn-reject");
    accBtn.disabled = !canAct || ttl.expired || blockedByEscalation;
    rejectBtn.disabled = !canAct || blockedByEscalation;
    accBtn.title = blockedByEscalation
      ? "Host-level remediation requires operator or admin approval (Escalated to Ops)."
      : "";

    const confirmModal = el("acc-confirm-guard");
    const showConfirm = canAct && !ttl.expired && state.confirmingJobId === job.id;
    confirmModal.hidden = !showConfirm;
    if (showConfirm) {
      el("confirm-action-target").textContent = `${job.action_type} -> ${formatTargetSummary(job)}`;
      el("confirm-node").textContent = job.node_id;
      el("confirm-digest-short").textContent = job.precondition_digest.slice(0, 16);
      el("confirm-expires").textContent = formatLocalTimestamp(job.expires_at);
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

      state.domains = Array.isArray(data.domains) ? data.domains : [];
      populateChatDomainOptions();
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
    info.textContent = `Active baseline: ${baseline.filename} / uploaded ${formatLocalTimestamp(baseline.created_at)} by ${baseline.uploaded_by} / ${baseline.row_count} rows`;
    const counts = data.summary || { synced: 0, drift: 0, new: 0, orphan: 0 };
    for (const key of ["synced", "drift", "new", "orphan"]) {
      const span = document.createElement("span");
      span.className = `pill badge-${key} mono`;
      span.textContent = `${key.toUpperCase()} ${counts[key] || 0}`;
      summary.appendChild(span);
    }
    const priority = { DRIFT: 0, NEW: 1, ORPHAN: 2, SYNCED: 3 };
    const items = [...(data.items || [])].sort(
      (a, b) => (priority[a.status] ?? 9) - (priority[b.status] ?? 9),
    );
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
      const diffLines = (item.diffs || [])
        .map((d) => `${d.field}: ${d.baseline_value} -> ${d.live_value}`)
        .join("\n");
      diffTd.textContent = diffLines.length > 0 ? diffLines : DASH;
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
      populateWebhostOptions();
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
      const phpRuntimes = assetPhpRuntimes(asset);
      const sites = assetSiteCount(asset);

      // 1. WEBHOST: node_id + asset_name / codename subtitle
      const webhostTd = document.createElement("td");
      const webhostId = document.createElement("div");
      webhostId.className = "mono";
      webhostId.textContent = asset.node_id;
      webhostTd.appendChild(webhostId);
      const subtitle = [profile.asset_name, profile.codename].filter(Boolean).join(" · ");
      if (subtitle.length > 0) {
        const sub = document.createElement("div");
        sub.className = "cell-sub";
        sub.textContent = subtitle;
        webhostTd.appendChild(sub);
      }
      tr.appendChild(webhostTd);

      // 2. BRAND / MODEL + serial subtitle
      const brandTd = document.createElement("td");
      const brandLine = document.createElement("div");
      brandLine.textContent = [hw.brand, hw.model].filter(Boolean).join(" / ") || "Unknown hardware";
      brandTd.appendChild(brandLine);
      const serial = profile.serial_override || hw.serial_number || "";
      if (serial.length > 0) {
        const sn = document.createElement("div");
        sn.className = "cell-sub mono";
        sn.textContent = `SN ${serial}`;
        brandTd.appendChild(sn);
      }
      tr.appendChild(brandTd);

      // 3. SPECS: CPU · RAM on line 1, Disk on line 2
      const specsTd = document.createElement("td");
      const specs = document.createElement("div");
      specs.className = "specs-cell mono";
      const formattedSpecs = formatSpecs(hw);
      const cpuLine = document.createElement("div");
      cpuLine.textContent = formattedSpecs.cpuRam;
      specs.appendChild(cpuLine);
      const diskLine = document.createElement("div");
      diskLine.className = "cell-sub";
      diskLine.textContent = formattedSpecs.diskLine;
      specs.appendChild(diskLine);
      specsTd.appendChild(specs);
      tr.appendChild(specsTd);

      // 4. STACK & PHP: 2-row layout (Core Stack on row 1, PHP version chips on row 2)
      const stackTd = document.createElement("td");
      const stack = document.createElement("div");
      stack.className = "stack-cell";

      const CORE_LABELS = {
        lsws: "LSWS",
        lshttpd: "LSWS",
        nginx: "Nginx",
        apache2: "Apache",
        httpd: "Apache",
        caddy: "Caddy",
        mariadb: "MariaDB",
        mysql: "MySQL",
        mysqld: "MySQL",
        postgresql: "PostgreSQL",
        redis: "Redis",
        "redis-server": "Redis",
        memcached: "Memcached",
        snmpd: "SNMP",
      };
      const services = Array.isArray(asset.active_services) ? asset.active_services : [];
      const coreServices = [];
      const seenCore = new Set();
      for (const svc of services) {
        const key = String(svc || "").trim().toLowerCase();
        if (!key || key === "php-fpm" || /^lsphp\d*$/.test(key) || /^php.*fpm/.test(key)) {
          continue;
        }
        const label = CORE_LABELS[key] || svc;
        if (!seenCore.has(label)) {
          seenCore.add(label);
          const title = key === "lsws" || key === "lshttpd" ? `OpenLiteSpeed (${key})` : undefined;
          coreServices.push({ label, title });
        }
      }
      if (!seenCore.has("LSWS") && Array.isArray(asset.domains)) {
        const hasLswsDomain = asset.domains.some((d) => {
          const ws = String((d && d.web_server) || "").toLowerCase();
          return ws === "lsws" || ws === "lshttpd";
        });
        if (hasLswsDomain) {
          seenCore.add("LSWS");
          coreServices.unshift({ label: "LSWS", title: "OpenLiteSpeed (lsws)" });
        }
      }
      const coreRow = document.createElement("div");
      coreRow.className = "stack-core-row";
      if (coreServices.length > 0) {
        for (const entry of coreServices) {
          const tag = document.createElement("span");
          tag.className = "stack-core-tag";
          tag.textContent = entry.label;
          if (entry.title) {
            tag.title = entry.title;
          }
          coreRow.appendChild(tag);
        }
      } else {
        const emptyTag = document.createElement("span");
        emptyTag.className = "cell-sub";
        emptyTag.textContent = DASH;
        coreRow.appendChild(emptyTag);
      }
      stack.appendChild(coreRow);

      const phpSiteCounts =
        asset.php_site_counts && typeof asset.php_site_counts === "object"
          ? { ...asset.php_site_counts }
          : {};
      if (Object.keys(phpSiteCounts).length === 0 && Array.isArray(asset.domains)) {
        for (const d of asset.domains) {
          const rt = String(d.php_runtime || d.runtime_version || "").trim();
          if (rt) {
            phpSiteCounts[rt] = (phpSiteCounts[rt] || 0) + 1;
          }
        }
      }
      const allPhpSet = new Set(phpRuntimes.map((r) => String(r || "").trim()).filter(Boolean));
      for (const rt of Object.keys(phpSiteCounts)) {
        if (rt) {
          allPhpSet.add(rt);
        }
      }
      const parsePhpVer = (rt) => {
        const m1 = /lsphp(\d)(\d+)/i.exec(rt);
        if (m1) {
          const major = Number(m1[1]);
          const minor = Number(m1[2]);
          return { label: `${major}.${minor}`, numeric: major + minor / 100 };
        }
        const m2 = /php[^\d]*(\d+)\.(\d+)/i.exec(rt);
        if (m2) {
          const major = Number(m2[1]);
          const minor = Number(m2[2]);
          return { label: `${major}.${minor}`, numeric: major + minor / 100 };
        }
        return { label: rt, numeric: 999 };
      };
      const sortedPhp = Array.from(allPhpSet).sort((a, b) => {
        const pa = parsePhpVer(a);
        const pb = parsePhpVer(b);
        if (pa.numeric !== pb.numeric) {
          return pa.numeric - pb.numeric;
        }
        return pa.label.localeCompare(pb.label);
      });

      if (sortedPhp.length > 0) {
        const phpRow = document.createElement("div");
        phpRow.className = "stack-php-row";
        const phpLabel = document.createElement("span");
        phpLabel.className = "stack-php-label";
        phpLabel.textContent = "PHP";
        phpRow.appendChild(phpLabel);

        for (const rt of sortedPhp) {
          const ver = parsePhpVer(rt);
          const count = Number(phpSiteCounts[rt] || 0);
          const isEol = ver.numeric < 8.01;
          if (count >= 1) {
            const btn = document.createElement("button");
            btn.type = "button";
            btn.className = `php-chip is-active mono${isEol ? " is-eol" : ""}`;
            btn.textContent = `${ver.label} · ${count}`;
            btn.title = `${rt}: ${count} ${count === 1 ? "site" : "sites"}${isEol ? " (EOL < 8.1)" : ""} - filter in Website tab`;
            btn.addEventListener("click", () => {
              state.websiteFilterWebhost = asset.node_id;
              state.websiteFilterPhp = rt;
              state.websiteFilterStatus = "all";
              state.websiteFilterSearch = "";
              switchTab("website");
            });
            phpRow.appendChild(btn);
          } else {
            const chip = document.createElement("span");
            chip.className = "php-chip is-idle mono";
            chip.textContent = ver.label;
            chip.title = "Installed on host (0 sites)";
            phpRow.appendChild(chip);
          }
        }
        stack.appendChild(phpRow);
      }

      stackTd.appendChild(stack);
      tr.appendChild(stackTd);

      // 5. SITES: clickable pill opening drawer hosted-sites list
      const sitesTd = document.createElement("td");
      const sitesBtn = document.createElement("button");
      sitesBtn.type = "button";
      sitesBtn.className = "pill sites-pill mono";
      const totalSites = typeof asset.sites_total === "number" ? asset.sites_total : sites;
      const liveSites = typeof asset.sites_live === "number" ? asset.sites_live : null;
      const hasLiveFlags = Array.isArray(asset.domains) && asset.domains.some((d) => typeof d.is_live === "boolean");
      sitesBtn.textContent =
        hasLiveFlags && liveSites !== null
          ? `${liveSites}/${totalSites} live`
          : `${totalSites} ${totalSites === 1 ? "site" : "sites"}`;
      sitesBtn.setAttribute("aria-label", `View ${totalSites} hosted sites on ${asset.node_id}`);
      sitesBtn.addEventListener("click", () => openAssetEditor(asset.node_id, true));
      sitesTd.appendChild(sitesBtn);
      tr.appendChild(sitesTd);

      // 6. ACTIONS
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

  function renderHostedSites(asset, filterText) {
    const list = el("hosted-sites-list");
    const count = el("hosted-sites-count");
    if (!list) {
      return;
    }
    const domains = asset && Array.isArray(asset.domains) ? asset.domains : [];
    if (count) {
      count.textContent = String(domains.length);
    }
    list.textContent = "";
    const needle = (filterText || "").trim().toLowerCase();
    const visible = domains.filter((entry) => {
      if (needle.length === 0) {
        return true;
      }
      return (
        String(entry.domain || "").toLowerCase().includes(needle) ||
        String(entry.docroot || "").toLowerCase().includes(needle)
      );
    });
    if (visible.length === 0) {
      const li = document.createElement("li");
      li.className = "hosted-site";
      const empty = document.createElement("div");
      empty.className = "hosted-site-meta";
      empty.textContent = domains.length === 0 ? "No hosted sites reported." : "No hosted sites match the filter.";
      li.appendChild(empty);
      list.appendChild(li);
      return;
    }
    for (const entry of visible) {
      const li = document.createElement("li");
      li.className = "hosted-site";
      const domain = document.createElement("div");
      domain.className = "hosted-site-domain";
      domain.textContent = entry.domain || "";
      if (typeof entry.is_live === "boolean") {
        const badge = document.createElement("span");
        badge.className = `pill mono health-cert-badge ${entry.is_live ? "badge-safe" : "badge-orphan"}`;
        badge.textContent = entry.is_live ? "LIVE" : "INACTIVE";
        if (entry.live_reason) {
          badge.title = entry.live_reason;
        }
        domain.appendChild(badge);
      }
      li.appendChild(domain);
      const meta = document.createElement("div");
      meta.className = "hosted-site-meta";
      meta.textContent = [
        entry.docroot,
        entry.web_server,
        entry.php_runtime || entry.runtime_version,
        entry.live_reason,
      ].filter(Boolean).join(" · ");
      li.appendChild(meta);
      list.appendChild(li);
    }
  }

  function openAssetEditor(nodeId, focusSites) {
    const asset = state.assets.find((item) => item.node_id === nodeId);
    if (!asset) {
      return;
    }
    const profile = asset.profile || {};
    const hw = asset.hardware || {};
    const phpRuntimes = assetPhpRuntimes(asset);
    const sites = assetSiteCount(asset);
    state.editingNodeId = nodeId;
    el("asset-edit-node").textContent = nodeId;
    const sub = [profile.asset_name, profile.codename].filter(Boolean).join(" · ");
    if (el("asset-drawer-sub")) {
      el("asset-drawer-sub").textContent = sub || asset.hostname || "";
    }
    el("drawer-hardware").textContent = [hw.brand, hw.model].filter(Boolean).join(" / ") || "n/a";
    el("drawer-serial").textContent = profile.serial_override || hw.serial_number || "n/a";
    el("drawer-disk").textContent = hw.disk_total_gb
      ? `${hw.disk_used_gb ?? "?"} / ${hw.disk_total_gb} GB`
      : DASH;
    el("drawer-ip").textContent = (hw.ip_addresses || []).join(", ") || "n/a";
    el("drawer-services").textContent = (asset.active_services || []).join(", ") || "n/a";
    const phpBox = el("drawer-php");
    phpBox.textContent = "";
    if (phpRuntimes.length === 0) {
      const none = document.createElement("span");
      none.className = "muted";
      none.textContent = "none reported";
      phpBox.appendChild(none);
    } else {
      for (const runtime of phpRuntimes) {
        const tag = document.createElement("span");
        tag.className = "pill mono badge-new";
        tag.textContent = runtime;
        phpBox.appendChild(tag);
      }
    }
    el("drawer-php-note").textContent = `PHP runtime applies globally to all ${sites} sites on this webhost.`;
    if (el("hosted-sites-filter")) {
      el("hosted-sites-filter").value = "";
    }
    renderHostedSites(asset, "");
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
    if (focusSites && el("hosted-sites-filter")) {
      el("hosted-sites-filter").focus();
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
      await loadDiff();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to save asset metadata");
    } finally {
      setLoading(false);
    }
  }

  // ---------- Health (Phase 8) ----------
  function formatRelativeTime(value) {
    if (!value) {
      return "never";
    }
    const ts = Date.parse(value);
    if (Number.isNaN(ts)) {
      return String(value);
    }
    const diffSecs = Math.max(0, Math.round((Date.now() - ts) / 1000));
    if (diffSecs < 60) {
      return `${diffSecs}s ago`;
    }
    const mins = Math.floor(diffSecs / 60);
    if (mins < 60) {
      return `${mins}m ago`;
    }
    const hours = Math.floor(mins / 60);
    if (hours < 48) {
      return `${hours}h ago`;
    }
    return `${Math.floor(hours / 24)}d ago`;
  }

  function formatUptime(secs) {
    if (secs === null || secs === undefined) {
      return "uptime unknown";
    }
    const total = Math.max(0, Math.floor(Number(secs)));
    const days = Math.floor(total / 86400);
    const hours = Math.floor((total % 86400) / 3600);
    const mins = Math.floor((total % 3600) / 60);
    if (days > 0) {
      return `up ${days}d ${hours}h`;
    }
    if (hours > 0) {
      return `up ${hours}h ${mins}m`;
    }
    return `up ${mins}m`;
  }

  function formatMetric(value, digits = 1) {
    if (value === null || value === undefined || Number.isNaN(Number(value))) {
      return DASH;
    }
    return Number(value).toFixed(digits);
  }

  function formatCompactCount(value) {
    if (value === null || value === undefined || Number.isNaN(Number(value))) {
      return null;
    }
    const n = Number(value);
    if (n >= 1_000_000) {
      return `${(n / 1_000_000).toFixed(2).replace(/\.?0+$/, "")}M`;
    }
    if (n >= 1_000) {
      return `${(n / 1_000).toFixed(1).replace(/\.0$/, "")}K`;
    }
    return String(Math.round(n));
  }

  function healthProgressBar(pct, kind) {
    const bar = document.createElement("div");
    bar.className = "metric-bar";
    const fill = document.createElement("span");
    fill.className = "metric-bar-fill";
    const value = pct === null || pct === undefined ? 0 : Math.max(0, Math.min(100, Number(pct)));
    fill.style.width = `${value}%`;
    const critAt = kind === "inode" ? 90 : 95;
    const warnAt = kind === "inode" ? 75 : 85;
    if (value >= critAt) {
      fill.classList.add("metric-crit");
    } else if (value >= warnAt) {
      fill.classList.add("metric-warn");
    }
    if (kind === "inode") {
      fill.dataset.kind = "inode";
    }
    bar.appendChild(fill);
    return bar;
  }

  function statusDotElement(status) {
    const dot = document.createElement("span");
    dot.className = `status-dot health-status-dot status-dot-${status === "degraded" ? "degraded" : status === "offline" ? "offline" : "online"}`;
    dot.setAttribute("aria-hidden", "true");
    return dot;
  }

  async function investigateWebhost(nodeId) {
    setError(null);
    if (!state.assets || state.assets.length === 0) {
      await loadAssets();
    }
    switchTab("chat");
    const select = el("chat-node-select");
    if (select) {
      select.value = nodeId;
      populateChatDomainOptions();
      select.focus();
    }
  }

  const SERVICE_STATE_PRIORITY = { failed: 0, inactive: 1, unknown: 2, active: 3 };

  function sortServiceStates(states) {
    return [...states].sort((a, b) => {
      const pa = SERVICE_STATE_PRIORITY[a.state] ?? 9;
      const pb = SERVICE_STATE_PRIORITY[b.state] ?? 9;
      if (pa !== pb) {
        return pa - pb;
      }
      return String(a.name || "").localeCompare(String(b.name || ""));
    });
  }

  function serviceStateClass(state) {
    if (state === "active") {
      return "svc-active";
    }
    if (state === "inactive" || state === "failed") {
      return "svc-down";
    }
    return "svc-unknown";
  }

  function isGlobalPhpService(name) {
    const lower = String(name || "").toLowerCase();
    return lower.startsWith("lsphp") || lower.startsWith("php-fpm") || lower.startsWith("php ");
  }

  function isWebServerService(name) {
    const lower = String(name || "").toLowerCase();
    return (
      lower === "lsws" ||
      lower === "lshttpd" ||
      lower === "nginx" ||
      lower === "apache2" ||
      lower === "httpd" ||
      isGlobalPhpService(name)
    );
  }

  function updateServicesFilterUI() {
    const filter = state.servicesDrawer ? state.servicesDrawer.filter : "all";
    for (const btn of document.querySelectorAll("[data-services-filter]")) {
      btn.setAttribute("aria-pressed", String(btn.getAttribute("data-services-filter") === filter));
    }
  }

  function renderServicesDrawer() {
    const ctx = state.servicesDrawer;
    if (!ctx) {
      return;
    }
    const host = (state.healthData && state.healthData.webhosts
      ? state.healthData.webhosts
      : []).find((item) => item.node_id === ctx.nodeId) || null;
    if (!host) {
      return;
    }
    const health = host.health || {};
    const allStates = Array.isArray(health.service_states) ? health.service_states : [];
    const sorted = sortServiceStates(allStates);
    const activeCount = allStates.filter((svc) => svc.state === "active").length;
    const downCount = allStates.filter((svc) => svc.state === "failed" || svc.state === "inactive").length;
    const unknownCount = allStates.filter((svc) => svc.state === "unknown").length;

    if (el("services-drawer-node")) el("services-drawer-node").textContent = host.node_id;
    const statusEl = el("services-drawer-status");
    if (statusEl) {
      const status = host.status || "offline";
      statusEl.textContent = String(status).toUpperCase();
      statusEl.className = `pill mono ${
        status === "online" ? "badge-safe" : status === "degraded" ? "badge-drift" : "badge-critical"
      }`;
    }
    if (el("services-drawer-summary")) {
      el("services-drawer-summary").textContent = `${activeCount} active · ${downCount} down · ${unknownCount} unknown`;
    }
    const seenEl = el("services-drawer-seen");
    if (seenEl) {
      const seenAt = health.last_heartbeat_at || null;
      seenEl.textContent = `Last seen ${formatRelativeTime(seenAt)}`;
      if (seenAt) {
        seenEl.title = formatLocalTimestamp(seenAt);
      } else {
        seenEl.removeAttribute("title");
      }
    }

    const storageSummary = el("services-storage-summary");
    if (storageSummary) {
      storageSummary.textContent = "";
      const hasDisk = health.disk_total_gb != null;
      const hasInode = health.inode_total != null && health.inode_used != null;
      storageSummary.hidden = !hasDisk && !hasInode;
      if (hasDisk || hasInode) {
        const mount = health.inode_mount || "/";
        const head = document.createElement("div");
        head.className = "services-storage-head mono";
        head.textContent = `Storage · ${mount}`;
        storageSummary.appendChild(head);
        const grid = document.createElement("div");
        grid.className = "services-storage-grid mono";
        if (hasDisk) {
          const diskItem = document.createElement("div");
          diskItem.className = "services-storage-item";
          const diskPctText = health.disk_used_pct != null ? `${formatMetric(health.disk_used_pct, 1)}%` : DASH;
          diskItem.textContent = `Disk: ${formatMetric(health.disk_used_gb, 1)} / ${formatMetric(health.disk_total_gb, 1)} GB (${diskPctText})`;
          grid.appendChild(diskItem);
        }
        if (hasInode) {
          const inodeUsed = Number(health.inode_used);
          const inodeTotal = Number(health.inode_total);
          const inodeFree = Math.max(0, inodeTotal - inodeUsed);
          const inodePctText = health.inode_used_pct != null ? `${formatMetric(health.inode_used_pct, 1)}%` : DASH;
          const inodeItem = document.createElement("div");
          inodeItem.className = "services-storage-item";
          inodeItem.textContent = `Inodes: ${formatCompactCount(inodeUsed)} / ${formatCompactCount(inodeTotal)} (${inodePctText}) · Free ${formatCompactCount(inodeFree)}`;
          inodeItem.title = `${inodeUsed.toLocaleString()} / ${inodeTotal.toLocaleString()} inodes (${inodeFree.toLocaleString()} free) on ${mount}`;
          grid.appendChild(inodeItem);
        }
        storageSummary.appendChild(grid);
      }
    }

    const downImpact = sorted.filter(
      (svc) =>
        isWebServerService(svc.name) &&
        (svc.state === "failed" || svc.state === "inactive" || svc.state === "unknown"),
    );
    const note = el("services-impact-note");
    if (note) {
      const hasGlobalService = sorted.some((svc) => isWebServerService(svc.name));
      note.hidden = !hasGlobalService && downImpact.length === 0;
      if (downImpact.length > 0) {
        note.textContent = `Global PHP / web server issue: ${downImpact.map((svc) => svc.name).join(", ")} is not active on this webhost. Restart or configuration changes affect all ${host.site_count} sites.`;
      } else if (hasGlobalService) {
        note.textContent = `Global PHP and web server services on this webhost affect all ${host.site_count} sites.`;
      } else {
        note.textContent = "";
      }
    }

    const filter = ctx.filter || "all";
    const query = String(ctx.search || "").trim().toLowerCase();
    const filtered = sorted.filter((svc) => {
      const state = String(svc.state || "unknown");
      if (filter === "down" && state !== "failed" && state !== "inactive") return false;
      if (filter === "active" && state !== "active") return false;
      if (filter === "unknown" && state !== "unknown") return false;
      if (query.length > 0 && !String(svc.name || "").toLowerCase().includes(query)) return false;
      return true;
    });

    const list = el("services-drawer-list");
    if (!list) {
      return;
    }
    list.textContent = "";
    if (filtered.length === 0) {
      const li = document.createElement("li");
      li.className = "services-drawer-empty";
      li.textContent = allStates.length === 0
        ? "No service data reported for this webhost."
        : "No services match the current filter or search.";
      list.appendChild(li);
      return;
    }
    for (const svc of filtered) {
      const li = document.createElement("li");
      li.className = "services-drawer-item";

      const dot = document.createElement("span");
      dot.className = `service-state-dot service-dot-${svc.state || "unknown"}`;
      dot.setAttribute("aria-hidden", "true");

      const body = document.createElement("div");
      body.className = "services-drawer-item-body";
      const topLine = document.createElement("div");
      topLine.className = "services-drawer-item-top";
      const name = document.createElement("span");
      name.className = "service-name mono";
      name.textContent = svc.name || "unknown";
      topLine.appendChild(name);
      if (isGlobalPhpService(svc.name)) {
        const tag = document.createElement("span");
        tag.className = "pill service-global-tag mono";
        tag.textContent = "Global PHP";
        topLine.appendChild(tag);
      }
      const badge = document.createElement("span");
      badge.className = `pill mono service-state-badge service-badge-${svc.state || "unknown"}`;
      badge.textContent = String(svc.state || "unknown").toUpperCase();
      topLine.appendChild(badge);
      body.appendChild(topLine);
      if (typeof svc.detail === "string" && svc.detail.trim().length > 0) {
        const detail = document.createElement("div");
        detail.className = "services-drawer-detail";
        detail.textContent = svc.detail;
        body.appendChild(detail);
      }
      li.append(dot, body);
      list.appendChild(li);
    }
  }

  function setServicesDrawerFilter(filter) {
    if (!state.servicesDrawer) {
      return;
    }
    state.servicesDrawer.filter = filter;
    updateServicesFilterUI();
    renderServicesDrawer();
  }

  function openEnrollDrawer() {
    const drawer = el("enroll-drawer");
    if (!drawer) return;
    drawer.hidden = false;
    const status = el("enroll-copy-status");
    if (status) status.textContent = "";
    const syncStatus = el("enroll-sync-status");
    if (syncStatus) syncStatus.textContent = "";
    void loadReleaseMirrorStatus();
    void loadEnrollmentHistory();
    const input = el("enroll-node-id");
    if (input) input.focus();
  }

  async function loadReleaseMirrorStatus() {
    const badge = el("enroll-mirror-badge");
    const detail = el("enroll-mirror-detail");
    if (!badge || !detail) return;
    try {
      const data = await apiCall("/api/admin/releases/status");
      if (data.ready) {
        badge.className = "pill badge-safe mono";
        badge.textContent = data.version ? `v${data.version}` : "Ready";
        const shortHash = data.sha256 ? `${String(data.sha256).slice(0, 12)}…` : "sha256 ok";
        detail.textContent = `Binary ready · ${shortHash}`;
      } else {
        badge.className = "pill badge-drift mono";
        badge.textContent = "Missing";
        detail.textContent = "No agent binary in HONJO_RELEASES_DIR yet. Click Sync Latest Release.";
      }
    } catch {
      badge.className = "pill badge-critical mono";
      badge.textContent = "Unavailable";
      detail.textContent = "Unable to check release mirror status.";
    }
  }

  async function syncLatestRelease() {
    const btn = el("btn-sync-release");
    const status = el("enroll-sync-status");
    if (!btn) return;
    btn.disabled = true;
    if (status) status.textContent = "Syncing…";
    try {
      const data = await apiCall("/api/admin/releases/sync", {
        method: "POST",
        body: JSON.stringify({}),
      });
      if (status) status.textContent = `Synced v${data.version}`;
      await loadReleaseMirrorStatus();
    } catch (err) {
      if (status) status.textContent = "Sync failed";
      setError(err instanceof Error ? err.message : "Failed to sync latest release.");
    } finally {
      btn.disabled = false;
    }
  }

  function closeEnrollDrawer() {
    const drawer = el("enroll-drawer");
    if (!drawer) return;
    drawer.hidden = true;
  }

  async function loadEnrollmentHistory() {
    const list = el("enroll-history-list");
    const empty = el("enroll-history-empty");
    if (!list || !empty) return;
    try {
      const data = await apiCall("/api/admin/enrollments");
      const rows = Array.isArray(data.enrollments) ? data.enrollments : [];
      list.innerHTML = "";
      empty.hidden = rows.length > 0;
      for (const row of rows) {
        const li = document.createElement("li");
        li.className = "enroll-history-item";
        const badgeClass =
          row.status === "active"
            ? "badge-safe"
            : row.status === "used"
              ? "badge-orphan"
              : "badge-drift";
        const left = document.createElement("div");
        const title = document.createElement("div");
        title.className = "mono";
        title.textContent = row.node_id;
        const meta = document.createElement("div");
        meta.className = "enroll-history-meta";
        const expText = row.expires_at ? formatLocalTimestamp(row.expires_at) : "-";
        meta.textContent = `Expires ${expText}`;
        left.appendChild(title);
        left.appendChild(meta);
        const badge = document.createElement("span");
        badge.className = `pill ${badgeClass} mono`;
        badge.textContent = row.status;
        li.appendChild(left);
        li.appendChild(badge);
        list.appendChild(li);
      }
    } catch (err) {
      empty.hidden = false;
      empty.textContent = "Unable to load enrollment history.";
    }
  }

  async function submitEnrollmentForm() {
    const nodeInput = el("enroll-node-id");
    const svcInput = el("enroll-services");
    const ttlSelect = el("enroll-ttl");
    const btn = el("btn-enroll-generate");
    const result = el("enroll-result");
    const cmdBox = el("enroll-command-box");
    const ttlBadge = el("enroll-result-ttl");
    const copyStatus = el("enroll-copy-status");
    if (!nodeInput || !btn) return;
    const nodeId = nodeInput.value.trim();
    if (!nodeId) return;
    btn.disabled = true;
    if (copyStatus) copyStatus.textContent = "";
    try {
      const payload = {
        node_id: nodeId,
        monitored_services: svcInput && svcInput.value.trim() ? svcInput.value.trim() : "auto",
        ttl_minutes: ttlSelect ? Number.parseInt(ttlSelect.value, 10) : 15,
      };
      const data = await apiCall("/api/admin/enrollments", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      if (cmdBox) cmdBox.textContent = data.command || "";
      if (ttlBadge) ttlBadge.textContent = `Expires ${formatLocalTimestamp(data.expires_at)}`;
      if (result) result.hidden = false;
      void loadEnrollmentHistory();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to generate enrollment command.");
    } finally {
      btn.disabled = false;
    }
  }

  async function copyTextToClipboard(text, hostContainer, fallbackSelectEl) {
    if (!text) return false;
    if (window.isSecureContext && navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      try {
        await navigator.clipboard.writeText(text);
        return true;
      } catch {
        // Fall through to execCommand fallback.
      }
    }
    const mount = hostContainer && hostContainer.appendChild ? hostContainer : document.body;
    const textarea = document.createElement("textarea");
    textarea.value = text;
    textarea.setAttribute("readonly", "");
    textarea.style.position = "fixed";
    textarea.style.top = "0";
    textarea.style.left = "0";
    textarea.style.width = "2em";
    textarea.style.height = "2em";
    textarea.style.opacity = "0";
    textarea.style.pointerEvents = "none";
    mount.appendChild(textarea);
    try {
      textarea.focus();
      textarea.select();
      textarea.setSelectionRange(0, text.length);
      if (document.execCommand && document.execCommand("copy")) {
        return true;
      }
    } catch {
      // Fall through to selection fallback.
    } finally {
      textarea.remove();
    }
    if (fallbackSelectEl && window.getSelection && document.createRange) {
      try {
        const range = document.createRange();
        range.selectNodeContents(fallbackSelectEl);
        const sel = window.getSelection();
        if (sel) {
          sel.removeAllRanges();
          sel.addRange(range);
        }
      } catch {
        // Ignore selection errors.
      }
    }
    return false;
  }

  async function copyEnrollCommand() {
    const cmdBox = el("enroll-command-box");
    const status = el("enroll-copy-status");
    const copyBtn = el("btn-enroll-copy");
    const drawer = el("enroll-drawer");
    if (!cmdBox || !cmdBox.textContent) return;
    const ok = await copyTextToClipboard(cmdBox.textContent, drawer || document.body, cmdBox);
    if (ok) {
      if (status) status.textContent = "Copied!";
      if (copyBtn) {
        const prev = copyBtn.textContent;
        copyBtn.textContent = "Copied!";
        window.setTimeout(() => {
          copyBtn.textContent = prev || "Copy Command";
        }, 2000);
      }
    } else if (status) {
      status.textContent = "Selected - press Ctrl/Cmd+C";
    }
  }

  function openServicesDrawer(nodeId) {
    state.servicesDrawer = { nodeId, filter: "all", search: "" };
    const input = el("services-filter-input");
    if (input) {
      input.value = "";
    }
    updateServicesFilterUI();
    renderServicesDrawer();
    const drawer = el("health-services-drawer");
    if (drawer) {
      drawer.hidden = false;
    }
  }

  function closeServicesDrawer() {
    const drawer = el("health-services-drawer");
    if (drawer) {
      drawer.hidden = true;
    }
    state.servicesDrawer = null;
  }

  function renderHealth() {
    const data = state.healthData;
    if (!data) {
      return;
    }
    const summary = data.summary || { online: 0, degraded: 0, offline: 0, open_alerts: 0 };
    if (el("health-summary-online")) el("health-summary-online").textContent = String(summary.online ?? 0);
    if (el("health-summary-degraded")) el("health-summary-degraded").textContent = String(summary.degraded ?? 0);
    if (el("health-summary-offline")) el("health-summary-offline").textContent = String(summary.offline ?? 0);
    if (el("health-summary-alerts")) el("health-summary-alerts").textContent = String(summary.open_alerts ?? 0);

    const total = (summary.online ?? 0) + (summary.degraded ?? 0) + (summary.offline ?? 0);
    if (el("nodes-online-text")) {
      el("nodes-online-text").textContent = `${summary.online ?? 0}/${total} Online`;
    }
    const degradedBadge = el("nodes-degraded-badge");
    const offlineBadge = el("nodes-offline-badge");
    if (degradedBadge) {
      degradedBadge.hidden = !(summary.degraded > 0);
      if (el("nodes-degraded-text")) el("nodes-degraded-text").textContent = `${summary.degraded} Degraded`;
    }
    if (offlineBadge) {
      offlineBadge.hidden = !(summary.offline > 0);
      if (el("nodes-offline-text")) el("nodes-offline-text").textContent = `${summary.offline} Offline`;
    }

    const alerts = Array.isArray(data.alerts) ? data.alerts : [];
    const strip = el("health-alerts-strip");
    const alertList = el("health-alerts-list");
    if (strip && alertList) {
      alertList.textContent = "";
      if (alerts.length === 0) {
        strip.hidden = true;
      } else {
        strip.hidden = false;
        for (const alert of alerts) {
          const li = document.createElement("li");
          li.className = "health-alert-item";
          const dot = document.createElement("span");
          dot.className = `sev-dot sev-${alert.severity === "critical" ? "critical" : alert.severity === "warning" ? "high" : "info"}`;
          dot.setAttribute("aria-hidden", "true");
          const body = document.createElement("div");
          body.className = "health-alert-body";
          const title = document.createElement("div");
          title.className = "health-alert-title";
          const nodeSpan = document.createElement("span");
          nodeSpan.className = "mono";
          nodeSpan.textContent = alert.node_id;
          title.append(nodeSpan, document.createTextNode(" · "), document.createTextNode(alert.summary || alert.alert_key));
          const meta = document.createElement("div");
          meta.className = "health-alert-meta mono";
          meta.textContent = `${alert.kind} · ${formatRelativeTime(alert.first_seen_at)}`;
          body.append(title, meta);
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "btn btn-ghost btn-sm";
          btn.textContent = "Investigate";
          btn.addEventListener("click", () => void investigateWebhost(alert.node_id));
          li.append(dot, body, btn);
          alertList.appendChild(li);
        }
      }
    }

    const tbody = el("health-table-body");
    const empty = el("health-empty");
    const tableWrap = el("health-table-wrap");
    if (!tbody || !empty || !tableWrap) {
      return;
    }
    tbody.textContent = "";
    const webhosts = Array.isArray(data.webhosts) ? data.webhosts : [];
    if (webhosts.length === 0) {
      empty.hidden = false;
      tableWrap.hidden = true;
      return;
    }
    empty.hidden = true;
    tableWrap.hidden = false;
    for (const host of webhosts) {
      const tr = document.createElement("tr");
      const health = host.health || {};

      const webhostTd = document.createElement("td");
      const webhostWrap = document.createElement("div");
      webhostWrap.className = "health-webhost-cell";
      webhostWrap.appendChild(statusDotElement(host.status));
      const webhostText = document.createElement("div");
      const name = document.createElement("div");
      name.className = "health-webhost-name mono";
      name.textContent = host.node_id;
      const agentVer = host.agent_version ? String(host.agent_version).replace(/^v/, "") : "";
      if (agentVer) {
        const verBadge = document.createElement("span");
        verBadge.className = "pill health-cert-badge mono";
        verBadge.textContent = `v${agentVer}`;
        name.appendChild(verBadge);
      }
      const certDays =
        typeof host.cert_days_remaining === "number"
          ? host.cert_days_remaining
          : typeof health.cert_days_remaining === "number"
            ? health.cert_days_remaining
            : null;
      if (certDays !== null && certDays <= 30) {
        const certBadge = document.createElement("span");
        certBadge.className = `pill health-cert-badge mono ${certDays <= 0 ? "badge-critical" : "badge-drift"}`;
        certBadge.textContent = certDays <= 0 ? "Cert Expired" : `Cert ${certDays}d left`;
        if (host.cert_expires_at || health.cert_expires_at) {
          certBadge.title = `mTLS certificate expires ${formatLocalTimestamp(host.cert_expires_at || health.cert_expires_at)}`;
        }
        name.appendChild(certBadge);
      }
      const sub = document.createElement("div");
      sub.className = "cell-sub";
      sub.textContent = `${formatUptime(health.uptime_secs)} · ${host.site_count} sites`;
      webhostText.append(name, sub);
      webhostWrap.appendChild(webhostText);
      webhostTd.appendChild(webhostWrap);
      tr.appendChild(webhostTd);

      const loadTd = document.createElement("td");
      loadTd.className = "mono";
      const load = health.load_avg || {};
      loadTd.textContent = `${formatMetric(load.m1, 2)} / ${formatMetric(load.m5, 2)} / ${formatMetric(load.m15, 2)}`;
      tr.appendChild(loadTd);

      const memTd = document.createElement("td");
      const memWrap = document.createElement("div");
      memWrap.className = "metric-cell";
      const memPct = health.ram_used_pct;
      memWrap.appendChild(healthProgressBar(memPct));
      const memLabel = document.createElement("div");
      memLabel.className = "metric-label mono";
      memLabel.textContent = `${formatMetric(memPct, 1)}%${health.ram_total_mb != null ? ` · ${Math.round(health.ram_total_mb / 1024)} GB` : ""}`;
      memWrap.appendChild(memLabel);
      if (health.swap_used_mb > 0) {
        const swap = document.createElement("div");
        swap.className = "cell-sub mono";
        swap.textContent = `swap ${formatMetric(health.swap_used_mb, 0)} / ${formatMetric(health.swap_total_mb, 0)} MB`;
        memWrap.appendChild(swap);
      }
      memTd.appendChild(memWrap);
      tr.appendChild(memTd);

      const diskTd = document.createElement("td");
      const diskWrap = document.createElement("div");
      diskWrap.className = "metric-cell";
      const diskPct = health.disk_used_pct;
      diskWrap.appendChild(healthProgressBar(diskPct));
      const diskLabel = document.createElement("div");
      diskLabel.className = "metric-label mono";
      diskLabel.textContent = `${formatMetric(diskPct, 1)}%`;
      const diskSub = document.createElement("div");
      diskSub.className = "cell-sub mono";
      diskSub.textContent = health.disk_total_gb != null
        ? `${formatMetric(health.disk_used_gb, 0)} / ${formatMetric(health.disk_total_gb, 0)} GB`
        : DASH;
      diskWrap.append(diskLabel, diskSub);
      diskTd.appendChild(diskWrap);
      tr.appendChild(diskTd);

      const inodeTd = document.createElement("td");
      const inodeWrap = document.createElement("div");
      inodeWrap.className = "metric-cell";
      const inodePct = health.inode_used_pct;
      inodeWrap.appendChild(healthProgressBar(inodePct, "inode"));
      const inodeLabel = document.createElement("div");
      const inodePctNum = inodePct === null || inodePct === undefined ? 0 : Number(inodePct);
      inodeLabel.className = `metric-label mono${inodePctNum >= 90 ? " is-crit" : inodePctNum >= 75 ? " is-warn" : ""}`;
      inodeLabel.textContent = `${formatMetric(inodePct, 1)}%`;
      const inodeSub = document.createElement("div");
      inodeSub.className = "cell-sub mono";
      if (health.inode_used != null && health.inode_total != null) {
        const usedNum = Number(health.inode_used);
        const totalNum = Number(health.inode_total);
        const mount = health.inode_mount || "/";
        inodeSub.textContent = `${formatCompactCount(usedNum)} / ${formatCompactCount(totalNum)}`;
        const tip = `${usedNum.toLocaleString()} / ${totalNum.toLocaleString()} inodes on ${mount}`;
        inodeWrap.title = tip;
        inodeSub.title = tip;
      } else {
        inodeSub.textContent = DASH;
      }
      inodeWrap.append(inodeLabel, inodeSub);
      inodeTd.appendChild(inodeWrap);
      tr.appendChild(inodeTd);

      const servicesTd = document.createElement("td");
      const servicesWrap = document.createElement("div");
      servicesWrap.className = "health-services";
      const states = Array.isArray(health.service_states) ? health.service_states : [];
      if (states.length === 0) {
        const none = document.createElement("span");
        none.className = "cell-sub";
        none.textContent = DASH;
        servicesWrap.appendChild(none);
      } else {
        const sortedStates = sortServiceStates(states);
        const visibleStates = sortedStates.slice(0, 3);
        for (const svc of visibleStates) {
          const chip = document.createElement("span");
          chip.className = `pill mono ${serviceStateClass(svc.state)}`;
          chip.textContent = svc.name;
          chip.title = `${svc.name}: ${svc.state}${svc.detail ? ` (${svc.detail})` : ""}`;
          servicesWrap.appendChild(chip);
        }
        const hiddenCount = sortedStates.length - visibleStates.length;
        const detailsBtn = document.createElement("button");
        detailsBtn.type = "button";
        detailsBtn.className = "pill services-details-btn mono";
        detailsBtn.textContent = hiddenCount > 0
          ? `+${hiddenCount} · Details`
          : `Details (${sortedStates.length})`;
        detailsBtn.setAttribute("aria-label", `View all ${sortedStates.length} services on ${host.node_id}`);
        detailsBtn.addEventListener("click", () => openServicesDrawer(host.node_id));
        servicesWrap.appendChild(detailsBtn);
      }
      servicesTd.appendChild(servicesWrap);
      tr.appendChild(servicesTd);

      const seenTd = document.createElement("td");
      seenTd.className = "mono";
      const seenAt = health.last_heartbeat_at || null;
      seenTd.textContent = formatRelativeTime(seenAt);
      if (seenAt) {
        seenTd.title = formatLocalTimestamp(seenAt);
      }
      tr.appendChild(seenTd);

      const actionTd = document.createElement("td");
      const actionsWrap = document.createElement("div");
      actionsWrap.className = "health-actions-inline";
      const releaseStatus = state.releaseStatus || {};
      const latestVer = releaseStatus.latest_version
        ? String(releaseStatus.latest_version).replace(/^v/, "")
        : "";
      const nodeVer = host.agent_version ? String(host.agent_version).replace(/^v/, "") : "";
      const activeUpd = host.active_update || null;
      const pendingTarget = host.pending_update && host.pending_update.target_version
        ? String(host.pending_update.target_version).replace(/^v/, "")
        : "";
      const hasActivePending = pendingTarget && (!nodeVer || compareSemver(pendingTarget, nodeVer) > 0);
      if (activeUpd && (activeUpd.stage === "completed" || activeUpd.stage === "failed" || !nodeVer || compareSemver(activeUpd.target_version, nodeVer) > 0)) {
        const wrap = document.createElement("div");
        wrap.className = "update-progress-wrap";
        const head = document.createElement("div");
        head.className = "update-progress-head mono";
        const stageLabelMap = {
          queued: "Queued",
          downloading: "Downloading",
          verifying: "Verifying",
          restarting: "Restarting",
          completed: "Updated",
          failed: "Failed",
        };
        const titleSpan = document.createElement("span");
        titleSpan.textContent = `${stageLabelMap[activeUpd.stage] || activeUpd.stage} v${activeUpd.target_version}`;
        const pctSpan = document.createElement("span");
        pctSpan.textContent = `${Math.max(0, Math.min(100, Number(activeUpd.progress_pct || 0)))}%`;
        head.append(titleSpan, pctSpan);

        const track = document.createElement("div");
        track.className = "update-progress-track";
        const fill = document.createElement("div");
        const isDone = activeUpd.stage === "completed";
        const isFail = activeUpd.stage === "failed";
        fill.className = `update-progress-fill${isDone ? " is-completed" : isFail ? " is-failed" : " is-active"}`;
        fill.style.width = `${Math.max(5, Math.min(100, Number(activeUpd.progress_pct || 0)))}%`;
        track.appendChild(fill);

        const sub = document.createElement("div");
        sub.className = "update-progress-sub";
        sub.textContent = activeUpd.error_message || activeUpd.stage_label || "";
        wrap.append(head, track, sub);
        actionsWrap.appendChild(wrap);
        if (isFail) {
          const retryBtn = document.createElement("button");
          retryBtn.type = "button";
          retryBtn.className = "btn btn-ghost btn-sm";
          retryBtn.textContent = "Retry";
          retryBtn.addEventListener("click", () => void triggerOneClickUpdate([host.node_id], retryBtn));
          actionsWrap.appendChild(retryBtn);
        }
      } else if (hasActivePending) {
        const queuedBadge = document.createElement("span");
        queuedBadge.className = "pill badge-new mono";
        queuedBadge.textContent = `Queued v${pendingTarget}`;
        actionsWrap.appendChild(queuedBadge);
      } else {
        const updateBtn = document.createElement("button");
        updateBtn.type = "button";
        updateBtn.className = "btn btn-ghost btn-sm";
        updateBtn.textContent = "Update";
        updateBtn.title = "Check GitHub for the latest agent release";
        updateBtn.addEventListener("click", () => void triggerOneClickUpdate([host.node_id], updateBtn));
        actionsWrap.appendChild(updateBtn);
      }
      const inspectBtn = document.createElement("button");
      inspectBtn.type = "button";
      inspectBtn.className = "btn btn-ghost btn-sm";
      inspectBtn.textContent = "Inspect";
      inspectBtn.addEventListener("click", () => void investigateWebhost(host.node_id));
      actionsWrap.appendChild(inspectBtn);
      actionTd.appendChild(actionsWrap);
      tr.appendChild(actionTd);

      tbody.appendChild(tr);
    }
    const updateAllBtn = el("btn-health-update-all");
    if (updateAllBtn) {
      const candidateIds = webhosts
        .filter((h) => {
          const v = h.agent_version ? String(h.agent_version).replace(/^v/, "") : "";
          const pending = h.pending_update && h.pending_update.target_version
            ? String(h.pending_update.target_version).replace(/^v/, "")
            : "";
          const hasActivePending = pending && (!v || compareSemver(pending, v) > 0);
          return !hasActivePending && h.status !== "offline";
        })
        .map((h) => h.node_id);
      if (candidateIds.length > 0) {
        updateAllBtn.hidden = false;
        updateAllBtn.textContent = "Update All";
        updateAllBtn.title = "Check GitHub and update all outdated online webhosts";
        updateAllBtn.dataset.nodeIds = JSON.stringify(candidateIds);
      } else {
        updateAllBtn.hidden = true;
        updateAllBtn.dataset.nodeIds = "[]";
      }
    }
    const drawer = el("health-services-drawer");
    if (drawer && !drawer.hidden && state.servicesDrawer) {
      renderServicesDrawer();
    }
  }

  function compareSemver(a, b) {
    const pa = String(a || "").replace(/^v/, "").split(".").map((n) => Number.parseInt(n, 10));
    const pb = String(b || "").replace(/^v/, "").split(".").map((n) => Number.parseInt(n, 10));
    for (let i = 0; i < 3; i += 1) {
      const av = Number.isFinite(pa[i]) ? pa[i] : 0;
      const bv = Number.isFinite(pb[i]) ? pb[i] : 0;
      if (av !== bv) {
        return av < bv ? -1 : 1;
      }
    }
    return 0;
  }

  async function triggerOneClickUpdate(nodeIds, button) {
    if (!Array.isArray(nodeIds) || nodeIds.length === 0) {
      return;
    }
    const status = state.releaseStatus || {};
    if (status.can_sign_updates === false) {
      setError("HONJO_RELEASE_SIGNING_PRIVATE_KEY_FILE is not configured on this Hub.");
      return;
    }
    const prevText = button ? button.textContent : "";
    if (button) {
      button.disabled = true;
      button.textContent = "Checking\u2026";
    }
    try {
      const result = await apiCall("/api/admin/updates/rollout", {
        method: "POST",
        body: JSON.stringify({ node_ids: nodeIds, confirm: true, auto_sync: true }),
      });
      if (result.status === "up_to_date") {
        if (button) {
          button.textContent = "This is latest";
          button.title = `Already on latest (v${result.latest_version || result.current_version || ""})`;
          window.setTimeout(() => {
            if (button && button.textContent === "This is latest") {
              button.disabled = false;
              button.textContent = prevText || "Update";
            }
          }, 4000);
        }
        return;
      }
      if (button) {
        button.textContent = `Queued v${result.target_version || result.version}`;
      }
      await loadHealth();
    } catch (err) {
      if (button) {
        button.disabled = false;
        button.textContent = prevText;
      }
      setError(err instanceof Error ? err.message : "Failed to queue agent update");
    }
  }

  async function loadHealth(opts) {
    if (!state.authenticated || isViewerOrContent()) {
      stopHealthPolling();
      return;
    }
    const silent = Boolean(opts && opts.silent);
    try {
      const [data, releaseStatus] = await Promise.all([
        apiCall("/api/admin/health"),
        apiCall("/api/admin/releases/status").catch(() => null),
      ]);
      state.healthData = data;
      if (releaseStatus) {
        state.releaseStatus = releaseStatus;
      }
      renderHealth();
      const hosts = Array.isArray(data.webhosts) ? data.webhosts : [];
      const hasInFlightUpdate = hosts.some(
        (h) =>
          h.active_update &&
          (h.active_update.stage === "queued" ||
            h.active_update.stage === "downloading" ||
            h.active_update.stage === "verifying" ||
            h.active_update.stage === "restarting"),
      );
      startHealthPolling(hasInFlightUpdate ? 2000 : 30000);
    } catch (err) {
      if (err instanceof Error && err.message === "unauthorized_admin") {
        throw err;
      }
      if (!silent) {
        setError(err instanceof Error ? err.message : "Failed to load health");
      }
    }
  }

  function stopHealthPolling() {
    if (state.healthPollTimer !== null) {
      clearInterval(state.healthPollTimer);
      state.healthPollTimer = null;
    }
  }

  function startHealthPolling(intervalMs) {
    const targetMs = typeof intervalMs === "number" && intervalMs > 0 ? intervalMs : 30000;
    if (state.healthPollTimer !== null && state.healthPollIntervalMs === targetMs) {
      return;
    }
    stopHealthPolling();
    if (!state.authenticated || isViewerOrContent()) {
      return;
    }
    state.healthPollIntervalMs = targetMs;
    const liveBadge = el("health-live-text") || el("health-live-badge");
    if (liveBadge) {
      liveBadge.textContent = targetMs <= 2000 ? "Updating \u00b7 2s" : "Live \u00b7 30s";
    }
    state.healthPollTimer = setInterval(() => {
      if (!state.authenticated || document.hidden || isViewerOrContent()) {
        return;
      }
      void loadHealth({ silent: true });
    }, targetMs);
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

  async function openWebhostChat(nodeId) {
    setError(null);
    try {
      const data = await apiCall("/api/admin/chat/sessions", {
        method: "POST",
        body: JSON.stringify({ node_id: nodeId }),
      });
      state.chatSession = data.session;
      state.lastTurnCallsCount = 0;
      switchTab("chat");
      const nodeSelect = el("chat-node-select");
      if (nodeSelect) {
        nodeSelect.value = nodeId;
        populateChatDomainOptions();
      }
      updateHash("chat", data.session.id);
      renderChatHistory();
      renderChat();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to open webhost chat");
    }
  }

  function formatCompactPct(val) {
    return typeof val === "number" && Number.isFinite(val) ? `${Math.round(val)}%` : DASH;
  }

  function renderOverview(data) {
    const kpiGrid = el("overview-kpi-grid");
    const attentionList = el("overview-attention-list");
    const attentionCount = el("overview-attention-count");
    const fleetList = el("overview-fleet-list");
    const fleetCount = el("overview-fleet-count");
    const updatedAt = el("overview-updated-at");
    if (!kpiGrid || !attentionList || !fleetList) {
      return;
    }

    if (updatedAt) {
      updatedAt.textContent = `Updated ${new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}`;
    }

    const health = data.health;
    const websitesData = data.websites;
    const accData = data.acc;
    const alertsData = data.alerts;
    const viewer = isViewerRole();

    // --- Row 1: KPI Summary Cards ---
    try {
    kpiGrid.textContent = "";
    const addKpi = ({ label, value, metaText, pillText, pillClass, targetTab }) => {
      const card = document.createElement("button");
      card.type = "button";
      card.className = "overview-kpi-card";
      card.addEventListener("click", () => switchTab(targetTab));

      const lbl = document.createElement("div");
      lbl.className = "overview-kpi-label";
      lbl.textContent = label;

      const val = document.createElement("div");
      val.className = "overview-kpi-value mono";
      val.textContent = value;

      const meta = document.createElement("div");
      meta.className = "overview-kpi-meta";
      if (pillText) {
        const pill = document.createElement("span");
        pill.className = pillClass || "pill mono";
        pill.textContent = pillText;
        meta.appendChild(pill);
      }
      if (metaText) {
        const span = document.createElement("span");
        span.textContent = metaText;
        meta.appendChild(span);
      }

      card.append(lbl, val, meta);
      kpiGrid.appendChild(card);
    };

    if (health && !viewer) {
      const sum = health.summary || {};
      const online = Number(sum.online || 0);
      const degraded = Number(sum.degraded || 0);
      const offline = Number(sum.offline || 0);
      const total = online + degraded + offline;
      const healthy = degraded === 0 && offline === 0;
      addKpi({
        label: "Webhosts Online",
        value: `${online} / ${total}`,
        pillText: healthy ? "Healthy" : offline > 0 ? `${offline} Offline` : `${degraded} Degraded`,
        pillClass: healthy ? "pill badge-safe mono" : offline > 0 ? "pill status-pill-danger mono" : "pill badge-drift mono",
        metaText: degraded > 0 && offline > 0 ? `${degraded} degraded` : "",
        targetTab: "health",
      });
    }

    if (accData && !viewer) {
      const jobs = Array.isArray(accData.jobs) ? accData.jobs : [];
      const pending = jobs.length;
      addKpi({
        label: "Pending ACC",
        value: String(pending),
        pillText: pending > 0 ? "Action Required" : "Clear",
        pillClass: pending > 0 ? "pill badge-drift mono" : "pill badge-safe mono",
        metaText: pending > 0 ? "Click to review & sign" : "No queued approvals",
        targetTab: "inbox",
      });
    }

    if (alertsData && !viewer) {
      const alerts = Array.isArray(alertsData.alerts) ? alertsData.alerts : [];
      const crit = alerts.filter((a) => a.severity === "critical").length;
      addKpi({
        label: "Open Alerts",
        value: String(alerts.length),
        pillText: crit > 0 ? `${crit} Critical` : alerts.length > 0 ? "Warning" : "Nominal",
        pillClass: crit > 0 ? "pill status-pill-danger mono" : alerts.length > 0 ? "pill badge-drift mono" : "pill badge-safe mono",
        metaText: alerts.length > 0 ? "Active host alerts" : "Zero open alerts",
        targetTab: "health",
      });
    }

    if (websitesData) {
      const sum = websitesData.summary || {};
      const totalSites = Number(sum.total || 0);
      const errSites = Number(sum.error || 0);
      const unpointed = Number(sum.unpointed || 0);
      addKpi({
        label: "Websites",
        value: String(totalSites),
        pillText: errSites > 0 ? `${errSites} Error` : unpointed > 0 ? `${unpointed} Unpointed` : "Healthy",
        pillClass: errSites > 0 ? "pill status-pill-danger mono" : unpointed > 0 ? "pill badge-drift mono" : "pill badge-safe mono",
        metaText: errSites > 0 && unpointed > 0 ? `${unpointed} unpointed` : `${Number(sum.public || 0)} public`,
        targetTab: "website",
      });
    }
    } catch {
      kpiGrid.textContent = "";
    }

    // --- Row 2 Left: Needs Attention (max 8 items) ---
    try {
    const attentionItems = [];
    if (accData && !viewer && Array.isArray(accData.jobs)) {
      for (const job of accData.jobs) {
        attentionItems.push({
          priority: 1,
          badge: "ACC Pending",
          badgeClass: "pill badge-drift mono",
          title: job.summary || `${job.action_type} on ${job.node_id}`,
          detail: `${job.node_id}${job.domain ? ` · ${job.domain}` : ""} · ${job.severity || "high"}`,
          actionLabel: "Review",
          onAction: () => {
            state.selectedJobId = job.id;
            switchTab("inbox");
          },
        });
      }
    }
    if (alertsData && !viewer && Array.isArray(alertsData.alerts)) {
      for (const alert of alertsData.alerts) {
        const isCrit = alert.severity === "critical";
        attentionItems.push({
          priority: isCrit ? 0 : 2,
          badge: isCrit ? "Critical" : "Alert",
          badgeClass: isCrit ? "pill status-pill-danger mono" : "pill badge-drift mono",
          title: alert.summary || alert.kind || "Host alert",
          detail: `${alert.node_id}${alert.detail ? ` · ${alert.detail}` : ""}`,
          actionLabel: "Inspect",
          onAction: () => switchTab("health"),
        });
      }
    }
    if (websitesData && Array.isArray(websitesData.websites)) {
      for (const w of websitesData.websites) {
        const pd = w && w.prtg_domain && typeof w.prtg_domain === "object" ? w.prtg_domain : null;
        const isPrtgDown = Boolean(pd && (pd.state === "down" || pd.state === "warning"));
        if (isPrtgDown) {
          attentionItems.push({
            priority: 3,
            badge: "Site Error",
            badgeClass: "pill status-pill-danger mono",
            title: w.domain,
            detail: `${w.node_id}${pd && pd.status_text ? ` · PRTG ${pd.status_text}` : ""}`,
            actionLabel: "Inspect",
            onAction: () => {
              state.websiteFilterWebhost = w.node_id;
              state.websiteFilterStatus = "error";
              switchTab("website");
            },
          });
        }
      }
    }
    attentionItems.sort((a, b) => a.priority - b.priority);
    const topAttention = attentionItems.slice(0, 8);
    if (attentionCount) {
      attentionCount.textContent = String(attentionItems.length);
    }
    attentionList.textContent = "";
    if (topAttention.length === 0) {
      const empty = document.createElement("div");
      empty.className = "overview-empty";
      empty.textContent = "All systems nominal - no pending approvals or critical alerts.";
      attentionList.appendChild(empty);
    } else {
      for (const item of topAttention) {
        const row = document.createElement("div");
        row.className = "attention-item";
        const main = document.createElement("div");
        main.className = "attention-item-main";
        const titleRow = document.createElement("div");
        titleRow.className = "attention-item-title-row";
        const badge = document.createElement("span");
        badge.className = item.badgeClass;
        badge.textContent = item.badge;
        const title = document.createElement("span");
        title.className = "attention-item-title mono";
        title.textContent = item.title;
        titleRow.append(badge, title);
        const detail = document.createElement("div");
        detail.className = "attention-item-detail";
        detail.textContent = item.detail;
        main.append(titleRow, detail);

        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "btn btn-ghost btn-sm";
        btn.textContent = item.actionLabel;
        btn.addEventListener("click", item.onAction);

        row.append(main, btn);
        attentionList.appendChild(row);
      }
    }
    } catch {
      attentionList.textContent = "";
      const empty = document.createElement("div");
      empty.className = "overview-empty";
      empty.textContent = "Unable to render priority queue.";
      attentionList.appendChild(empty);
    }

    // --- Row 2 Right: Fleet Matrix ---
    try {
    const fleetRows = [];
    if (health && !viewer && Array.isArray(health.webhosts)) {
      for (const wh of health.webhosts) {
        const h = wh.health || {};
        fleetRows.push({
          nodeId: wh.node_id,
          status: wh.status || "offline",
          siteCount: Number(wh.site_count || 0),
          agentVersion: wh.agent_version || null,
          cpuPct: h.cpu_usage_pct,
          ramPct: h.ram_used_pct,
          diskPct: h.disk_used_pct,
        });
      }
    } else if (websitesData && Array.isArray(websitesData.webhosts)) {
      for (const wh of websitesData.webhosts) {
        fleetRows.push({
          nodeId: wh.node_id,
          status: "online",
          siteCount: Number(wh.site_count || 0),
          agentVersion: null,
          cpuPct: null,
          ramPct: null,
          diskPct: null,
        });
      }
    }
    if (fleetCount) {
      fleetCount.textContent = String(fleetRows.length);
    }
    fleetList.textContent = "";
    if (fleetRows.length === 0) {
      const empty = document.createElement("div");
      empty.className = "overview-empty";
      empty.textContent = "No webhosts available in your current scope.";
      fleetList.appendChild(empty);
    } else {
      for (const node of fleetRows) {
        const row = document.createElement("div");
        row.className = "fleet-matrix-row";

        const main = document.createElement("div");
        main.className = "fleet-matrix-main";
        const titleRow = document.createElement("div");
        titleRow.className = "fleet-matrix-title-row";
        const name = document.createElement("span");
        name.className = "fleet-matrix-name mono";
        name.textContent = node.nodeId;
        const statusPill = document.createElement("span");
        statusPill.className =
          node.status === "online"
            ? "pill badge-safe mono"
            : node.status === "degraded"
              ? "pill badge-drift mono"
              : "pill status-pill-danger mono";
        statusPill.textContent = node.status;
        titleRow.append(name, statusPill);
        if (node.agentVersion) {
          const ver = document.createElement("span");
          ver.className = "pill mono";
          ver.textContent = `v${node.agentVersion}`;
          titleRow.appendChild(ver);
        }

        const metrics = document.createElement("div");
        metrics.className = "fleet-matrix-metrics mono";
        const parts = [`${node.siteCount} site${node.siteCount === 1 ? "" : "s"}`];
        if (!viewer) {
          parts.push(`CPU ${formatCompactPct(node.cpuPct)}`);
          parts.push(`RAM ${formatCompactPct(node.ramPct)}`);
          parts.push(`Disk ${formatCompactPct(node.diskPct)}`);
        }
        metrics.textContent = parts.join(" · ");
        main.append(titleRow, metrics);

        const actions = document.createElement("div");
        actions.className = "fleet-matrix-actions";
        if (!viewer) {
          const chatBtn = document.createElement("button");
          chatBtn.type = "button";
          chatBtn.className = "btn btn-ghost btn-sm";
          chatBtn.textContent = "Chat";
          chatBtn.addEventListener("click", () => void openWebhostChat(node.nodeId));
          actions.appendChild(chatBtn);
        }
        const sitesBtn = document.createElement("button");
        sitesBtn.type = "button";
        sitesBtn.className = "btn btn-ghost btn-sm";
        sitesBtn.textContent = "Websites";
        sitesBtn.addEventListener("click", () => {
          state.websiteFilterWebhost = node.nodeId;
          state.websiteFilterStatus = "all";
          const sel = el("website-filter-webhost");
          if (sel) sel.value = node.nodeId;
          switchTab("website");
        });
        actions.appendChild(sitesBtn);

        row.append(main, actions);
        fleetList.appendChild(row);
      }
    }
    } catch {
      fleetList.textContent = "";
      const empty = document.createElement("div");
      empty.className = "overview-empty";
      empty.textContent = "Unable to render fleet matrix.";
      fleetList.appendChild(empty);
    }
  }

  async function loadOverview() {
    if (!state.authenticated) {
      return;
    }
    const viewEl = el("view-overview");
    if (viewEl) {
      viewEl.classList.add("is-loading");
    }
    try {
      const viewer = isViewerRole();
      const calls = viewer
        ? [apiCall("/api/admin/websites")]
        : [
            apiCall("/api/admin/health"),
            apiCall("/api/admin/websites"),
            apiCall("/api/admin/acc/jobs?status=pending_acc"),
            apiCall("/api/admin/health/alerts?status=open"),
          ];
      const results = await Promise.allSettled(calls);
      const val = (res) => (res && res.status === "fulfilled" ? res.value : null);
      const fallbackWebsites =
        state.websites && state.websites.length > 0
          ? {
              summary: state.websiteSummary,
              webhosts: state.websiteWebhosts,
              websites: state.websites,
            }
          : null;
      if (viewer) {
        renderOverview({
          health: null,
          websites: val(results[0]) || fallbackWebsites,
          acc: null,
          alerts: null,
        });
      } else {
        renderOverview({
          health: val(results[0]) || state.healthData || null,
          websites: val(results[1]) || fallbackWebsites,
          acc: val(results[2]) || (state.jobs.length > 0 ? { jobs: state.jobs } : null),
          alerts: val(results[3]) || null,
        });
      }
    } finally {
      if (viewEl) {
        viewEl.classList.remove("is-loading");
      }
    }
  }

  async function enterApp() {
    try {
      const me = await apiCall("/api/admin/me");
      if (
        !me ||
        (me.role !== "admin" &&
          me.role !== "operator" &&
          me.role !== "content" &&
          me.role !== "viewer")
      ) {
        throw new Error("Invalid user role returned by /api/admin/me");
      }
      state.currentUser = me;
    } catch (err) {
      state.currentUser = { username: state.username, role: null, all_access: false };
      applyRoleUi();
      const detail = err instanceof Error && err.message ? `: ${err.message}` : "";
      setError(`Failed to load account permissions from /api/admin/me${detail}. Access is restricted until permissions can be verified.`);
      return;
    }
    applyRoleUi();
    const role = state.currentUser.role;
    const route = parseHashRoute();
    const defaultTab = role === "content" ? "website" : "overview";
    const targetTab =
      role === "viewer" && route.tab !== "overview" && route.tab !== "website" && route.tab !== "chat"
        ? defaultTab
        : role === "content" &&
            route.tab !== "website" &&
            route.tab !== "chat" &&
            route.tab !== "inbox"
          ? "website"
          : role !== "admin" && route.tab === "users"
            ? defaultTab
            : route.tab || defaultTab;

    if (role !== "viewer" && role !== "content") {
      await loadJobs();
      await loadAssets();
      await loadHealth();
      startHealthPolling();
    } else if (role === "content") {
      await loadWebsites();
      await loadJobs();
    } else {
      await loadWebsites();
    }
    switchTab(targetTab, { updateHash: false });
    updateHash(targetTab, targetTab === "chat" ? route.sessionId : null, { replace: true });
    if (targetTab === "chat") {
      await loadChatSessions();
      const resumeId = route.sessionId || state.pendingRouteSessionId;
      state.pendingRouteSessionId = null;
      if (resumeId) {
        await resumeChatSession(resumeId, { updateHash: false, silentNotFound: true });
      }
    }
  }

  function sanitizeLoginQueryString() {
    const route = parseHashRoute();
    if (!window.location.search && !route.fromLegacyHash && window.location.pathname !== "/") {
      return;
    }
    const cleanPath = buildRoutePath(route.tab, route.sessionId);
    if (
      window.location.search ||
      window.location.hash ||
      window.location.pathname !== cleanPath
    ) {
      window.history.replaceState(
        { tab: route.tab, sessionId: route.sessionId || null },
        "",
        cleanPath,
      );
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
      sanitizeLoginQueryString();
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

  function setExportMenuOpen(open) {
    const menu = el("export-dropdown");
    const button = el("btn-export-menu");
    if (!menu || !button) {
      return;
    }
    menu.hidden = !open;
    button.setAttribute("aria-expanded", String(open));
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
    button.innerHTML = showing
      ? '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2 12s3.6-6 10-6 10 6 10 6-3.6 6-10 6-10-6-10-6z"/><circle cx="12" cy="12" r="2.5"/></svg>'
      : '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M17.94 17.94A10.94 10.94 0 0 1 12 18c-6.4 0-10-6-10-6a21.8 21.8 0 0 1 5.06-5.94"/><path d="M9.9 4.24A10.94 10.94 0 0 1 12 4c6.4 0 10 6 10 6a21.8 21.8 0 0 1-2.16 3.19"/><line x1="2" y1="2" x2="22" y2="22"/></svg>';
  }

  function setupKeyboardA11y() {
    const tablist = document.querySelector('[role="tablist"]');
    if (tablist) {
      tablist.addEventListener("keydown", (ev) => {
        if (ev.key !== "ArrowRight" && ev.key !== "ArrowLeft") return;
        const tabs = Array.from(tablist.querySelectorAll('[role="tab"]')).filter((t) => !t.hidden);
        if (tabs.length === 0) return;
        const curIdx = tabs.indexOf(document.activeElement);
        if (curIdx === -1) return;
        ev.preventDefault();
        const delta = ev.key === "ArrowRight" ? 1 : -1;
        const nextTab = tabs[(curIdx + delta + tabs.length) % tabs.length];
        if (nextTab) {
          nextTab.focus();
          nextTab.click();
        }
      });
    }

    document.addEventListener("keydown", (ev) => {
      const userModal = el("user-modal");
      if (ev.key === "Escape" && userModal && !userModal.hidden) {
        ev.preventDefault();
        closeUserModal();
        return;
      }
      if (ev.key === "Tab") {
        const isElementVisible = (node) =>
          !node.hidden &&
          node.getClientRects().length > 0 &&
          window.getComputedStyle(node).visibility !== "hidden";
        const activeDialog = Array.from(document.querySelectorAll('[role="dialog"][aria-modal="true"]')).find(
          (d) => isElementVisible(d) && (!d.parentElement || !d.parentElement.hidden),
        );
        if (!activeDialog) return;
        const focusable = Array.from(
          activeDialog.querySelectorAll('a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'),
        ).filter((node) => isElementVisible(node));
        if (focusable.length === 0) return;
        const first = focusable[0];
        const last = focusable[focusable.length - 1];
        if (ev.shiftKey && document.activeElement === first) {
          ev.preventDefault();
          last.focus();
        } else if (!ev.shiftKey && document.activeElement === last) {
          ev.preventDefault();
          first.focus();
        }
      }
    });
  }

  const PUBLIC_STATUS_TICKS = 48;
  const PUBLIC_STATUS_MINI_TICKS = 30;
  const CAMPUS_ROOT_SUFFIX = ".telkomuniversity.ac.id";

  function formatLatencyDuration(ms) {
    if (typeof ms !== "number" || !Number.isFinite(ms) || ms < 0) return "-";
    if (ms < 1000) return `${Math.round(ms)}ms`;
    return `${(Math.round(ms / 100) / 10).toFixed(1)}s`;
  }

  function formatPublicStatusDateTime(iso) {
    return formatCheckDateTime(iso) || "-";
  }

  function statusBadgeMeta(status) {
    if (status === "down") {
      return { label: "Down", cls: "status-pill-down", dotCls: "status-dot-down" };
    }
    if (status === "degraded") {
      return { label: "Degraded", cls: "status-pill-degraded", dotCls: "status-dot-degraded" };
    }
    return { label: "Operational", cls: "status-pill-operational", dotCls: "status-dot-operational" };
  }

  function appendSplitDomainName(target, domain) {
    const raw = String(domain || "");
    const lower = raw.toLowerCase();
    if (lower.endsWith(CAMPUS_ROOT_SUFFIX) && raw.length > CAMPUS_ROOT_SUFFIX.length) {
      const subSpan = document.createElement("span");
      subSpan.className = "domain-sub";
      subSpan.textContent = raw.slice(0, raw.length - CAMPUS_ROOT_SUFFIX.length);
      const rootSpan = document.createElement("span");
      rootSpan.className = "domain-root";
      rootSpan.textContent = raw.slice(raw.length - CAMPUS_ROOT_SUFFIX.length);
      target.appendChild(subSpan);
      target.appendChild(rootSpan);
      return;
    }
    const subSpan = document.createElement("span");
    subSpan.className = "domain-sub";
    subSpan.textContent = raw;
    target.appendChild(subSpan);
  }

  function buildMiniHeartbeatStrip(heartbeats) {
    const wrap = document.createElement("div");
    wrap.className = "status-mini-hb";
    wrap.setAttribute("role", "img");
    wrap.setAttribute("aria-label", "30-tick heartbeat history");
    const points = Array.isArray(heartbeats) ? heartbeats.slice(-PUBLIC_STATUS_MINI_TICKS) : [];
    const padCount = Math.max(0, PUBLIC_STATUS_MINI_TICKS - points.length);
    for (let i = 0; i < padCount; i++) {
      const tick = document.createElement("span");
      tick.className = "status-mini-tick status-hb-empty";
      tick.title = "No data yet";
      wrap.appendChild(tick);
    }
    for (const point of points) {
      const tick = document.createElement("span");
      const rawState = point ? point.status : "";
      const st = rawState === "down" ? "down" : rawState === "warning" ? "warning" : "up";
      tick.className = `status-mini-tick status-hb-${st}`;
      const latencyText = st === "down"
        ? (point?.error_label || "Failed")
        : typeof point?.latency_ms === "number"
          ? formatLatencyDuration(point.latency_ms)
          : "n/a";
      const stateLabel = st === "up" ? "Up" : st === "warning" ? "Warning" : "Down";
      const ts = point ? point.timestamp : null;
      tick.title = `${formatPublicStatusDateTime(ts)} · ${stateLabel} (${latencyText})`;
      wrap.appendChild(tick);
    }
    return wrap;
  }

  function buildLatencySparkline(heartbeats, stats) {
    const box = document.createElement("div");
    box.className = "status-sparkline-wrap";

    const rawPoints = Array.isArray(heartbeats) ? heartbeats.slice(-PUBLIC_STATUS_TICKS) : [];
    const upValues = rawPoints
      .filter((p) => p && p.status !== "down" && typeof p.latency_ms === "number" && Number.isFinite(p.latency_ms))
      .map((p) => p.latency_ms);
    const maxVal = upValues.length > 0 ? Math.max(...upValues, 50) : 1000;
    const width = 360;
    const height = 76;
    const padTop = 8;
    const padBottom = 8;
    const plotH = height - padTop - padBottom;

    const chartRow = document.createElement("div");
    chartRow.className = "status-sparkline-chart-row";

    const yAxis = document.createElement("div");
    yAxis.className = "status-sparkline-yaxis mono";
    const yMax = document.createElement("span");
    yMax.textContent = upValues.length > 0 ? formatLatencyDuration(maxVal) : "-";
    const yMin = document.createElement("span");
    yMin.textContent = "0ms";
    yAxis.appendChild(yMax);
    yAxis.appendChild(yMin);
    chartRow.appendChild(yAxis);

    const svgNS = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(svgNS, "svg");
    svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
    svg.setAttribute("class", "status-sparkline-svg");
    svg.setAttribute("preserveAspectRatio", "none");
    svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", "Response latency history chart");

    // 3 thin horizontal grid lines (0%, 50%, 100%).
    for (const frac of [0, 0.5, 1]) {
      const gy = Number((padTop + frac * plotH).toFixed(1));
      const gLine = document.createElementNS(svgNS, "line");
      gLine.setAttribute("x1", "0");
      gLine.setAttribute("y1", String(gy));
      gLine.setAttribute("x2", String(width));
      gLine.setAttribute("y2", String(gy));
      gLine.setAttribute("class", "status-sparkline-grid");
      svg.appendChild(gLine);
    }

    if (rawPoints.length === 0) {
      const emptyLine = document.createElementNS(svgNS, "line");
      emptyLine.setAttribute("x1", "0");
      emptyLine.setAttribute("y1", String(height - padBottom));
      emptyLine.setAttribute("x2", String(width));
      emptyLine.setAttribute("y2", String(height - padBottom));
      emptyLine.setAttribute("class", "status-sparkline-empty");
      svg.appendChild(emptyLine);
    } else {
      const denom = Math.max(rawPoints.length - 1, 1);
      const xAt = (i) => (rawPoints.length === 1 ? width : Number(((i / denom) * width).toFixed(1)));
      const yAt = (val) => Number((height - padBottom - (Math.min(val, maxVal) / Math.max(maxVal, 1)) * plotH).toFixed(1));

      // Split into contiguous green segments so down ticks NEVER draw a false green bridge.
      const segments = [];
      let currentSeg = [];
      for (let i = 0; i < rawPoints.length; i++) {
        const p = rawPoints[i];
        const isValidUp = p && p.status !== "down" && typeof p.latency_ms === "number" && Number.isFinite(p.latency_ms);
        if (isValidUp) {
          currentSeg.push({ x: xAt(i), y: yAt(p.latency_ms), p });
        } else {
          if (currentSeg.length > 0) {
            segments.push(currentSeg);
            currentSeg = [];
          }
        }
      }
      if (currentSeg.length > 0) segments.push(currentSeg);

      for (const seg of segments) {
        if (seg.length >= 2) {
          const lineD = seg.map((pt, idx) => `${idx === 0 ? "M" : "L"}${pt.x} ${pt.y}`).join(" ");
          const first = seg[0];
          const last = seg[seg.length - 1];
          const areaD = `${lineD} L${last.x} ${height - padBottom} L${first.x} ${height - padBottom} Z`;

          const area = document.createElementNS(svgNS, "path");
          area.setAttribute("d", areaD);
          area.setAttribute("class", "status-sparkline-area");
          svg.appendChild(area);

          const path = document.createElementNS(svgNS, "path");
          path.setAttribute("d", lineD);
          path.setAttribute("class", "status-sparkline-line");
          svg.appendChild(path);
        } else if (seg.length === 1) {
          const only = seg[0];
          const dot = document.createElementNS(svgNS, "circle");
          dot.setAttribute("cx", String(only.x));
          dot.setAttribute("cy", String(only.y));
          dot.setAttribute("r", "2.5");
          dot.setAttribute("class", "status-sparkline-dot");
          svg.appendChild(dot);
        }
      }

      // Draw thin red vertical bars + dots for down ticks and hover tooltips for every point.
      for (let i = 0; i < rawPoints.length; i++) {
        const p = rawPoints[i];
        const x = xAt(i);
        if (!p) continue;
        if (p.status === "down") {
          const bar = document.createElementNS(svgNS, "line");
          bar.setAttribute("x1", String(x));
          bar.setAttribute("y1", String(padTop));
          bar.setAttribute("x2", String(x));
          bar.setAttribute("y2", String(height - padBottom));
          bar.setAttribute("class", "status-sparkline-down-bar");
          const barTitle = document.createElementNS(svgNS, "title");
          barTitle.textContent = `${formatPublicStatusDateTime(p.timestamp)} · Down (${p.error_label || "Failed"})`;
          bar.appendChild(barTitle);
          svg.appendChild(bar);

          const dDot = document.createElementNS(svgNS, "circle");
          dDot.setAttribute("cx", String(x));
          dDot.setAttribute("cy", String(padTop + 2));
          dDot.setAttribute("r", "2.5");
          dDot.setAttribute("class", "status-sparkline-down-dot");
          const dTitle = document.createElementNS(svgNS, "title");
          dTitle.textContent = barTitle.textContent;
          dDot.appendChild(dTitle);
          svg.appendChild(dDot);
        } else if (typeof p.latency_ms === "number" && Number.isFinite(p.latency_ms)) {
          const hit = document.createElementNS(svgNS, "circle");
          hit.setAttribute("cx", String(x));
          hit.setAttribute("cy", String(yAt(p.latency_ms)));
          hit.setAttribute("r", "4");
          hit.setAttribute("class", "status-sparkline-hit");
          const label = p.status === "warning" ? "Warning" : "Up";
          const tip = document.createElementNS(svgNS, "title");
          tip.textContent = `${formatPublicStatusDateTime(p.timestamp)} · ${label} (${formatLatencyDuration(p.latency_ms)})`;
          hit.appendChild(tip);
          svg.appendChild(hit);
        }
      }
    }

    chartRow.appendChild(svg);
    box.appendChild(chartRow);

    if (rawPoints.length > 0) {
      const rangeRow = document.createElement("div");
      rangeRow.className = "status-sparkline-range mono";
      const leftTs = document.createElement("span");
      leftTs.textContent = formatPublicStatusDateTime(rawPoints[0]?.timestamp);
      const rightTs = document.createElement("span");
      rightTs.textContent = formatPublicStatusDateTime(rawPoints[rawPoints.length - 1]?.timestamp);
      rangeRow.appendChild(leftTs);
      rangeRow.appendChild(rightTs);
      box.appendChild(rangeRow);
    }

    const isDown = stats?.status === "down";
    const latestValue = isDown
      ? (stats?.error_label || "Failed")
      : formatLatencyDuration(stats?.latest_latency_ms);

    const statsRow = document.createElement("div");
    statsRow.className = "status-detail-stats mono";
    const pairs = [
      ["Min", formatLatencyDuration(stats?.min_latency_ms), false],
      ["Avg", formatLatencyDuration(stats?.avg_latency_ms), false],
      ["Latest", latestValue, isDown],
      ["Uptime", typeof stats?.uptime_pct === "number" ? `${stats.uptime_pct.toFixed(2)}%` : "-", false],
      ["Last Checked", formatPublicStatusDateTime(stats?.last_checked_at), false],
    ];
    for (const [k, v, danger] of pairs) {
      const chip = document.createElement("div");
      chip.className = "status-detail-stat";
      const lbl = document.createElement("span");
      lbl.className = "status-detail-stat-label";
      lbl.textContent = k;
      const val = document.createElement("strong");
      val.className = danger ? "status-detail-stat-val status-detail-stat-val-down" : "status-detail-stat-val";
      val.textContent = v;
      chip.appendChild(lbl);
      chip.appendChild(val);
      statsRow.appendChild(chip);
    }
    box.appendChild(statsRow);
    return box;
  }

  function buildCompactWebsiteItem(item, expandedDomains, onToggle) {
    const isExpanded = expandedDomains.has(item.domain);
    const wrapper = document.createElement("div");
    wrapper.className = isExpanded ? "status-compact-item is-expanded" : "status-compact-item";
    const meta = statusBadgeMeta(item.status);

    const row = document.createElement("button");
    row.type = "button";
    row.className = "status-compact-row";
    row.setAttribute("aria-expanded", isExpanded ? "true" : "false");

    const left = document.createElement("div");
    left.className = "status-compact-domain";
    const dot = document.createElement("span");
    dot.className = `status-dot ${meta.dotCls}`;
    dot.setAttribute("aria-hidden", "true");
    left.appendChild(dot);

    const domainText = document.createElement("span");
    domainText.className = "status-domain-text";
    domainText.title = item.domain;
    appendSplitDomainName(domainText, item.domain);
    left.appendChild(domainText);
    row.appendChild(left);

    row.appendChild(buildMiniHeartbeatStrip(item.heartbeats));

    const metric = document.createElement("span");
    metric.className = item.status === "down"
      ? "status-compact-metric status-compact-metric-down mono"
      : "status-compact-metric mono";
    if (item.status === "down") {
      metric.textContent = item.error_label || "Down";
    } else {
      const upStr = typeof item.uptime_pct === "number" ? `${item.uptime_pct.toFixed(1)}%` : "-";
      const latStr = formatLatencyDuration(item.latest_latency_ms);
      metric.textContent = `${upStr} · ${latStr}`;
    }
    row.appendChild(metric);

    row.addEventListener("click", () => onToggle(item.domain));
    wrapper.appendChild(row);

    if (isExpanded) {
      const detail = document.createElement("div");
      detail.className = "status-compact-detail";
      detail.appendChild(buildLatencySparkline(item.heartbeats, item));
      wrapper.appendChild(detail);
    }

    return wrapper;
  }

  function initPublicStatusPage() {
    initTheme();
    const pubState = {
      filter: "all",
      query: "",
      data: null,
      loading: false,
      expanded: new Set(),
    };

    const banner = el("status-banner");
    const bannerTitle = el("status-banner-title");
    const bannerUpdated = el("status-banner-updated");
    const countOperational = el("status-count-operational");
    const countDegraded = el("status-count-degraded");
    const countDown = el("status-count-down");
    const issuesSection = el("status-issues-section");
    const issuesList = el("status-issues-list");
    const issuesCount = el("status-issues-count");
    const websitesSection = el("status-websites-section");
    const websitesList = el("status-websites-list");
    const websitesCount = el("status-websites-count");
    const emptyEl = el("status-empty");
    const errorEl = el("status-error");
    const refreshBtn = el("btn-status-refresh");
    const themeBtn = el("btn-status-theme");
    const searchInput = el("status-search");
    const tabs = Array.from(document.querySelectorAll("[data-status-filter]"));

    function toggleExpand(domain) {
      if (pubState.expanded.has(domain)) {
        pubState.expanded.delete(domain);
      } else {
        pubState.expanded.add(domain);
      }
      renderPublicStatus();
    }

    function renderPublicStatus() {
      const data = pubState.data;
      if (!data) return;
      const summary = data.summary || {};

      const totalCount = Number(summary.total || 0);
      const degradedCount = Number(summary.degraded || 0);
      const downCount = Number(summary.down || 0);
      let bannerStatus = "operational";
      let bannerLabel = "All Websites Operational";
      if (downCount > 0 && totalCount > 0 && downCount * 2 >= totalCount) {
        bannerStatus = "outage";
        bannerLabel = "Major Outage";
      } else if (degradedCount > 0 || downCount > 0) {
        bannerStatus = "degraded";
        bannerLabel = "Partial Service Degradation";
      }

      if (banner) {
        banner.classList.remove(
          "status-banner-operational",
          "status-banner-degraded",
          "status-banner-outage",
        );
        banner.classList.add(`status-banner-${bannerStatus}`);
      }
      if (bannerTitle) bannerTitle.textContent = bannerLabel;
      if (bannerUpdated) bannerUpdated.textContent = formatPublicStatusDateTime(data.generated_at);
      if (countOperational) countOperational.textContent = String(summary.operational || 0);
      if (countDegraded) countDegraded.textContent = String(summary.degraded || 0);
      if (countDown) countDown.textContent = String(summary.down || 0);

      const q = pubState.query.trim().toLowerCase();
      const allSites = (Array.isArray(data.websites) ? data.websites : []).filter((item) => {
        if (q && !String(item.domain || "").toLowerCase().includes(q)) return false;
        return true;
      });

      const issues = allSites.filter((item) => item.status === "down" || item.status === "degraded");
      const regular = pubState.filter === "issues"
        ? []
        : allSites.filter((item) => item.status === "operational");

      if (issuesCount) issuesCount.textContent = String(issues.length);
      if (issuesList) {
        issuesList.replaceChildren(...issues.map((item) => buildCompactWebsiteItem(item, pubState.expanded, toggleExpand)));
      }
      if (issuesSection) issuesSection.hidden = issues.length === 0;

      if (websitesCount) websitesCount.textContent = String(regular.length);
      if (websitesList) {
        websitesList.replaceChildren(...regular.map((item) => buildCompactWebsiteItem(item, pubState.expanded, toggleExpand)));
      }
      if (websitesSection) websitesSection.hidden = regular.length === 0;
      if (emptyEl) emptyEl.hidden = issues.length > 0 || regular.length > 0;
    }

    async function loadPublicStatus() {
      if (pubState.loading) return;
      pubState.loading = true;
      if (refreshBtn) refreshBtn.disabled = true;
      if (errorEl) errorEl.hidden = true;
      try {
        const res = await fetch("/api/public/status", {
          method: "GET",
          headers: { Accept: "application/json" },
          cache: "no-store",
        });
        if (!res.ok) {
          throw new Error(`HTTP ${res.status}`);
        }
        pubState.data = await res.json();
        renderPublicStatus();
      } catch (err) {
        if (errorEl) {
          errorEl.textContent = `Unable to load status feed (${err instanceof Error ? err.message : "network error"}).`;
          errorEl.hidden = false;
        }
      } finally {
        pubState.loading = false;
        if (refreshBtn) refreshBtn.disabled = false;
      }
    }

    for (const tab of tabs) {
      tab.addEventListener("click", () => {
        pubState.filter = tab.getAttribute("data-status-filter") || "all";
        for (const t of tabs) {
          const active = t === tab;
          t.classList.toggle("is-active", active);
          t.setAttribute("aria-selected", active ? "true" : "false");
        }
        renderPublicStatus();
      });
    }
    if (searchInput) {
      searchInput.addEventListener("input", () => {
        pubState.query = searchInput.value || "";
        renderPublicStatus();
      });
    }
    if (refreshBtn) {
      refreshBtn.addEventListener("click", () => void loadPublicStatus());
    }
    if (themeBtn) {
      themeBtn.addEventListener("click", toggleTheme);
    }

    void loadPublicStatus();
    window.setInterval(() => {
      if (!document.hidden) {
        void loadPublicStatus();
      }
    }, 60_000);
  }

  window.addEventListener("DOMContentLoaded", () => {
    if (document.body && document.body.dataset && document.body.dataset.page === "public-status") {
      initPublicStatusPage();
      return;
    }
    setupKeyboardA11y();
    el("login-form").addEventListener("submit", (ev) => {
      ev.preventDefault();
      void submitLogin(ev);
    });
    el("btn-toggle-password").addEventListener("click", togglePasswordVisibility);
    el("btn-signout").addEventListener("click", () => void signOut());
    for (const id of ["btn-theme-toggle", "btn-theme-login"]) {
      const button = el(id);
      if (button) {
        button.addEventListener("click", toggleTheme);
      }
    }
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
      const btn = el("btn-copy-digest");
      const job = state.jobs.find((j) => j.id === state.selectedJobId);
      if (!job) return;
      const modal = btn ? btn.closest(".modal-card") : document.body;
      void copyTextToClipboard(job.precondition_digest, modal || document.body, el("confirm-digest-short")).then((ok) => {
        if (ok && btn) {
          const prev = btn.textContent;
          btn.textContent = "Copied!";
          window.setTimeout(() => {
            btn.textContent = prev || "Copy Full SHA-256";
          }, 2000);
        }
      });
    });

    el("btn-reject").addEventListener("click", () => {
      void rejectSelectedJob();
    });

    el("scope-form").addEventListener("submit", (ev) => {
      void lockDomainScope(ev);
    });
    const unlockBtn = el("btn-chat-unlock");
    if (unlockBtn) {
      unlockBtn.addEventListener("click", () => {
        state.chatSession = null;
        state.lastTurnCallsCount = 0;
        state.pendingChatUserMessage = null;
        updateHash("chat");
        renderChatHistory();
        renderChat();
      });
    }
    el("chat-node-select").addEventListener("change", () => populateChatDomainOptions());
    el("hosted-sites-filter").addEventListener("input", (ev) => {
      const asset = state.assets.find((item) => item.node_id === state.editingNodeId) || null;
      renderHostedSites(asset, ev.target.value || "");
    });

    el("chat-form").addEventListener("submit", (ev) => {
      void sendChatMessage(ev);
    });

    el("chat-message-input").addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" && !ev.shiftKey && !ev.isComposing) {
        ev.preventDefault();
        void sendChatMessage(null);
      }
    });

    el("laptri-form").addEventListener("submit", (ev) => {
      ev.preventDefault();
      void sendLaptriMessage();
    });
    el("laptri-message-input").addEventListener("input", () => {
      syncLaptriSendState();
    });
    el("laptri-message-input").addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" && !ev.shiftKey) {
        ev.preventDefault();
        void sendLaptriMessage();
      }
    });
    for (const chip of document.querySelectorAll(".prompt-chip[data-prompt]")) {
      chip.addEventListener("click", () => {
        void sendLaptriMessage(chip.getAttribute("data-prompt") || "");
      });
    }
    el("btn-refresh-reports").addEventListener("click", () => void loadReports());

    const brandHomeLink = el("brand-home-link");
    if (brandHomeLink) {
      brandHomeLink.addEventListener("click", (ev) => {
        ev.preventDefault();
        switchTab("overview");
      });
    }
    const overviewRefreshBtn = el("btn-overview-refresh");
    if (overviewRefreshBtn) {
      overviewRefreshBtn.addEventListener("click", () => void loadOverview());
    }

    for (const tab of ["overview", "health", "inbox", "chat", "laptri", "assets", "website", "users"]) {
      const tabEl = el(`tab-${tab}`);
      if (tabEl) {
        tabEl.addEventListener("click", () => switchTab(tab));
      }
    }
    if (el("btn-users-new")) {
      el("btn-users-new").addEventListener("click", () => openUserModal(null));
    }
    if (el("btn-user-close")) {
      el("btn-user-close").addEventListener("click", () => closeUserModal());
    }
    if (el("btn-user-cancel")) {
      el("btn-user-cancel").addEventListener("click", () => closeUserModal());
    }
    if (el("user-form")) {
      el("user-form").addEventListener("submit", (ev) => void saveUserForm(ev));
    }
    if (el("btn-website-refresh")) {
      el("btn-website-refresh").addEventListener("click", () => void loadWebsites({ refresh: true }));
    }
    for (const [id, key] of [
      ["website-filter-all", "all"],
      ["website-filter-public", "public"],
      ["website-filter-internal", "internal"],
      ["website-filter-unpointed", "unpointed"],
      ["website-filter-error", "error"],
    ]) {
      const btn = el(id);
      if (btn) {
        btn.addEventListener("click", () => {
          state.websiteFilterStatus = key;
          renderWebsites();
        });
      }
    }
    if (el("website-filter-webhost")) {
      el("website-filter-webhost").addEventListener("change", (ev) => {
        state.websiteFilterWebhost = ev.target.value || "";
        renderWebsites();
      });
    }
    if (el("website-filter-php")) {
      el("website-filter-php").addEventListener("change", (ev) => {
        state.websiteFilterPhp = ev.target.value || "";
        renderWebsites();
      });
    }
    if (el("website-filter-search")) {
      el("website-filter-search").addEventListener("input", (ev) => {
        state.websiteFilterSearch = ev.target.value || "";
        renderWebsites();
      });
    }
    if (el("btn-website-probe-close")) {
      el("btn-website-probe-close").addEventListener("click", closeWebsiteProbeDrawer);
    }
    if (el("btn-website-probe-footer-close")) {
      el("btn-website-probe-footer-close").addEventListener("click", closeWebsiteProbeDrawer);
    }
    if (el("website-probe-drawer")) {
      el("website-probe-drawer").addEventListener("click", (ev) => {
        if (ev.target === el("website-probe-drawer")) {
          closeWebsiteProbeDrawer();
        }
      });
    }
    if (el("btn-health-refresh")) {
      el("btn-health-refresh").addEventListener("click", () => void loadHealth());
    }
    if (el("services-filter-input")) {
      el("services-filter-input").addEventListener("input", (ev) => {
        if (!state.servicesDrawer) {
          return;
        }
        state.servicesDrawer.search = ev.target.value || "";
        renderServicesDrawer();
      });
    }
    for (const btn of document.querySelectorAll("[data-services-filter]")) {
      btn.addEventListener("click", () => {
        setServicesDrawerFilter(btn.getAttribute("data-services-filter") || "all");
      });
    }
    if (el("btn-services-close")) {
      el("btn-services-close").addEventListener("click", closeServicesDrawer);
    }
    if (el("btn-services-footer-close")) {
      el("btn-services-footer-close").addEventListener("click", closeServicesDrawer);
    }
    if (el("health-services-drawer")) {
      el("health-services-drawer").addEventListener("click", (ev) => {
        if (ev.target === el("health-services-drawer")) {
          closeServicesDrawer();
        }
      });
    }
    if (el("btn-services-inspect")) {
      el("btn-services-inspect").addEventListener("click", () => {
        const nodeId = state.servicesDrawer ? state.servicesDrawer.nodeId : null;
        closeServicesDrawer();
        if (nodeId) {
          void investigateWebhost(nodeId);
        }
      });
    }
    if (el("btn-health-update-all")) {
      el("btn-health-update-all").addEventListener("click", (evt) => {
        const btn = evt.currentTarget;
        let ids = [];
        try {
          ids = JSON.parse(btn.dataset.nodeIds || "[]");
        } catch {
          ids = [];
        }
        void triggerOneClickUpdate(ids, btn);
      });
    }
    if (el("btn-health-add-webhost")) {
      el("btn-health-add-webhost").addEventListener("click", openEnrollDrawer);
    }
    if (el("btn-assets-add-webhost")) {
      el("btn-assets-add-webhost").addEventListener("click", openEnrollDrawer);
    }
    if (el("btn-enroll-close")) {
      el("btn-enroll-close").addEventListener("click", closeEnrollDrawer);
    }
    if (el("btn-enroll-footer-close")) {
      el("btn-enroll-footer-close").addEventListener("click", closeEnrollDrawer);
    }
    if (el("enroll-drawer")) {
      el("enroll-drawer").addEventListener("click", (ev) => {
        if (ev.target === el("enroll-drawer")) {
          closeEnrollDrawer();
        }
      });
    }
    if (el("enroll-form")) {
      el("enroll-form").addEventListener("submit", (ev) => {
        ev.preventDefault();
        void submitEnrollmentForm();
      });
    }
    if (el("btn-enroll-copy")) {
      el("btn-enroll-copy").addEventListener("click", () => {
        void copyEnrollCommand();
      });
    }
    if (el("btn-sync-release")) {
      el("btn-sync-release").addEventListener("click", () => {
        void syncLatestRelease();
      });
    }
    document.addEventListener("visibilitychange", () => {
      if (!document.hidden && state.authenticated) {
        if (isViewerRole()) {
          if (state.activeTab === "website") {
            void loadWebsites();
          } else if (state.activeTab === "chat") {
            void loadChatSessions();
          }
        } else {
          void loadHealth({ silent: true });
        }
      }
    });

    el("btn-export-menu").addEventListener("click", (ev) => {
      ev.stopPropagation();
      const menu = el("export-dropdown");
      setExportMenuOpen(Boolean(menu && menu.hidden));
    });
    document.addEventListener("click", (ev) => {
      const menu = el("export-dropdown");
      const button = el("btn-export-menu");
      if (!menu || menu.hidden) {
        return;
      }
      if (ev.target === button || (button && button.contains(ev.target))) {
        return;
      }
      setExportMenuOpen(false);
    });

    el("btn-export-servers").addEventListener("click", () => {
      setExportMenuOpen(false);
      void exportCsv("servers");
    });
    el("btn-export-services").addEventListener("click", () => {
      setExportMenuOpen(false);
      void exportCsv("services");
    });
    el("btn-export-domains").addEventListener("click", () => {
      setExportMenuOpen(false);
      void exportCsv("domains");
    });
    el("btn-export-delta").addEventListener("click", () => {
      setExportMenuOpen(false);
      void exportCsv(el("baseline-type").value || "servers", "delta");
    });
    el("btn-export-full").addEventListener("click", () => {
      setExportMenuOpen(false);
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
      const exportMenu = el("export-dropdown");
      if (exportMenu && !exportMenu.hidden) {
        setExportMenuOpen(false);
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
      const servicesDrawer = el("health-services-drawer");
      if (servicesDrawer && !servicesDrawer.hidden) {
        closeServicesDrawer();
        return;
      }
      const enrollDrawer = el("enroll-drawer");
      if (enrollDrawer && !enrollDrawer.hidden) {
        closeEnrollDrawer();
        return;
      }
      const drawer = el("asset-drawer");
      if (drawer && !drawer.hidden) {
        closeAssetEditor();
      }
    });

    const newChatBtn = el("btn-chat-new");
    if (newChatBtn) {
      newChatBtn.addEventListener("click", () => startNewChat());
    }
    const sidebarToggle = el("btn-chat-sidebar-toggle");
    if (sidebarToggle) {
      sidebarToggle.addEventListener("click", () => {
        const sidebar = el("chat-sidebar");
        if (sidebar) {
          sidebar.classList.toggle("is-collapsed");
        }
      });
    }
    const onLocationChange = () => {
      if (!state.authenticated) {
        return;
      }
      const route = parseHashRoute();
      if (route.fromLegacyHash) {
        updateHash(route.tab, route.sessionId, { replace: true });
      }
      if (route.tab !== state.activeTab) {
        switchTab(route.tab, { updateHash: false });
      }
      if (route.tab === "chat" && route.sessionId && (!state.chatSession || state.chatSession.id !== route.sessionId)) {
        void resumeChatSession(route.sessionId, { updateHash: false, silentNotFound: true });
      }
    };
    window.addEventListener("popstate", onLocationChange);
    window.addEventListener("hashchange", onLocationChange);

    sanitizeLoginQueryString();
    initTheme();
    const initialRoute = parseHashRoute();
    state.activeTab = initialRoute.tab;
    state.pendingRouteSessionId = initialRoute.sessionId;
    renderChatHistory();
    renderChat();
    renderLaptri();
    void checkSession();
  });
})();
