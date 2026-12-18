(() => {
  const state = {
    token: "",
    jobs: [],
    selectedJobId: null,
    confirmingJobId: null,
    activeTab: "queue",
    chatSession: null,
    lastTurnCallsCount: 0,
    loading: false,
    error: null,
    assets: [],
    editingNodeId: null,
    diffData: null,
  };

  const el = (id) => document.getElementById(id);

  function setLoading(isLoading, label) {
    state.loading = isLoading;
    const wrap = el("loading-wrap");
    const txt = el("loading-text");
    if (wrap && txt) {
      wrap.hidden = !isLoading;
      txt.textContent = label || "Syncing Hub state...";
    }
  }

  function setError(message) {
    state.error = message;
    const banner = el("error-banner");
    const msgEl = el("error-text");
    if (banner && msgEl) {
      banner.hidden = !message;
      msgEl.textContent = message || "";
    }
  }

  async function apiCall(path, options = {}) {
    if (!state.token) {
      throw new Error("Enter the Admin Bearer Token in the top bar first.");
    }
    const resp = await fetch(path, {
      ...options,
      headers: {
        authorization: `Bearer ${state.token}`,
        "content-type": "application/json",
        ...(options.headers || {}),
      },
    });
    const payload = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(payload.message || payload.error || `HTTP ${resp.status}`);
    }
    return payload;
  }

  function formatRemainingTtl(expiresIso) {
    const diffMs = Date.parse(expiresIso) - Date.now();
    if (Number.isNaN(diffMs) || diffMs <= 0) {
      return { expired: true, text: "EXPIRED: Re-scan Required" };
    }
    const totalSecs = Math.floor(diffMs / 1000);
    const mins = Math.floor(totalSecs / 60);
    const secs = totalSecs % 60;
    return { expired: false, text: `TTL ${mins}m ${secs}s` };
  }

  function switchTab(tabName) {
    state.activeTab = tabName;
    const tabs = ["queue", "detail", "chat", "assets"];
    for (const name of tabs) {
      const btn = el(`tab-${name}`);
      if (btn) {
        btn.setAttribute("aria-selected", String(name === tabName));
      }
    }
    const leftPane = el("pane-queue");
    const zoneDetail = el("zone-detail");
    const zoneChat = el("zone-chat");
    const zoneAssets = el("zone-assets");
    const workspace = el("main-workspace");
    if (workspace) {
      workspace.classList.toggle("assets-mode", tabName === "assets");
    }
    if (leftPane && zoneDetail && zoneChat) {
      leftPane.classList.toggle("pane-hidden-mobile", tabName !== "queue");
      zoneDetail.classList.toggle("pane-hidden-mobile", tabName !== "detail");
      zoneChat.classList.toggle("pane-hidden-mobile", tabName !== "chat");
    }
    if (zoneAssets) {
      zoneAssets.classList.toggle("pane-hidden", tabName !== "assets");
    }
    if (tabName === "assets") {
      void loadAssets();
      void loadDiff();
    }
  }

  async function loadDiff() {
    if (!state.token) {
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
    if (!info || !summary || !body) {
      return;
    }
    summary.textContent = "";
    body.textContent = "";
    const data = state.diffData;
    if (!data || !data.baseline) {
      info.textContent = `No baseline uploaded for ${el("baseline-type").value || "servers"} yet.`;
      return;
    }
    const baseline = data.baseline;
    info.textContent = `Active baseline: ${baseline.filename} | uploaded ${baseline.created_at} by ${baseline.uploaded_by} | ${baseline.row_count} rows`;
    const counts = data.summary || { synced: 0, drift: 0, new: 0, orphan: 0 };
    for (const key of ["synced", "drift", "new", "orphan"]) {
      const span = document.createElement("span");
      span.className = `badge badge-${key} mono`;
      span.textContent = `${key.toUpperCase()}: ${counts[key] || 0}`;
      summary.appendChild(span);
    }
    for (const item of data.items || []) {
      const tr = document.createElement("tr");
      const statusTd = document.createElement("td");
      const badge = document.createElement("span");
      badge.className = `badge badge-${item.status.toLowerCase()} mono`;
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

  async function uploadBaseline() {
    if (!state.token) {
      setError("Enter the Admin Bearer Token in the top bar first.");
      return;
    }
    const type = el("baseline-type").value || "servers";
    const fileInput = el("baseline-file");
    const file = fileInput && fileInput.files && fileInput.files[0];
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
      await loadDiff();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Baseline upload failed");
    } finally {
      setLoading(false);
    }
  }

  async function autofillMetadata() {
    if (!state.token) {
      setError("Enter the Admin Bearer Token in the top bar first.");
      return;
    }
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
    if (!state.token) {
      setError("Enter the Admin Bearer Token in the top bar first.");
      return;
    }
    try {
      setLoading(true, `Exporting ${type} CSV...`);
      const query = mode ? `?type=${encodeURIComponent(type)}&mode=${encodeURIComponent(mode)}` : `?type=${encodeURIComponent(type)}`;
      const resp = await fetch(`/api/admin/itop/export${query}`, {
        headers: { authorization: `Bearer ${state.token}` },
      });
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
    if (!state.token) {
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
    if (!body || !empty) {
      return;
    }
    body.textContent = "";
    if (state.assets.length === 0) {
      empty.hidden = false;
      return;
    }
    empty.hidden = true;

    for (const asset of state.assets) {
      const tr = document.createElement("tr");
      const hw = asset.hardware || {};
      const profile = asset.profile || {};
      const cells = [
        asset.node_id,
        profile.asset_name || "",
        profile.codename || "",
        [hw.brand, hw.model].filter(Boolean).join(" / "),
        profile.serial_override || hw.serial_number || "",
        (asset.active_services || []).join(", "),
        (asset.domains || []).map((d) => d.domain).join(", "),
      ];
      for (const value of cells) {
        const td = document.createElement("td");
        td.className = "mono";
        td.textContent = value;
        tr.appendChild(td);
      }
      const actionTd = document.createElement("td");
      const editBtn = document.createElement("button");
      editBtn.type = "button";
      editBtn.className = "btn";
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
    const form = el("asset-edit-form");
    if (form) {
      form.hidden = false;
      form.scrollIntoView({ behavior: "smooth", block: "nearest" });
    }
  }

  function closeAssetEditor() {
    state.editingNodeId = null;
    const form = el("asset-edit-form");
    if (form) {
      form.hidden = true;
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
      leftInfo.className = "mono";
      const dot = document.createElement("span");
      dot.className = `sev-dot sev-${job.severity || "info"}`;
      dot.setAttribute("aria-hidden", "true");
      leftInfo.appendChild(dot);
      leftInfo.append(` [${(job.severity || "info").toUpperCase()}] ${job.domain || "host-scope"} (${job.node_id})`);

      const ttl = formatRemainingTtl(job.expires_at);
      const ttlSpan = document.createElement("span");
      ttlSpan.className = "mono";
      ttlSpan.textContent = ttl.text;

      top.appendChild(leftInfo);
      top.appendChild(ttlSpan);

      const summary = document.createElement("div");
      summary.textContent = job.summary;

      btn.appendChild(top);
      btn.appendChild(summary);
      btn.addEventListener("click", () => {
        state.selectedJobId = job.id;
        state.confirmingJobId = null;
        renderQueue();
        renderDetail();
        if (window.innerWidth < 1024) {
          switchTab("detail");
        }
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
    ttlBadge.className = ttl.expired ? "badge badge-critical mono" : "badge badge-medium mono";

    const compatBadge = el("detail-compat-verdict");
    compatBadge.textContent = job.compatibility_verdict;
    compatBadge.className =
      job.compatibility_verdict === "PASSED"
        ? "badge badge-safe mono"
        : job.compatibility_verdict === "CONFLICT"
          ? "badge badge-critical mono"
          : "badge badge-medium mono";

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

    const confirmBox = el("acc-confirm-guard");
    const showConfirm = canAct && !ttl.expired && state.confirmingJobId === job.id;
    confirmBox.hidden = !showConfirm;
    if (showConfirm) {
      el("confirm-action-target").textContent = `${job.action_type} -> ${formatTargetSummary(job)}`;
      el("confirm-node").textContent = job.node_id;
      el("confirm-digest-short").textContent = job.precondition_digest.slice(0, 16);
      el("confirm-expires").textContent = job.expires_at;
    }
  }

  async function loadJobs() {
    setError(null);
    setLoading(true, "Loading ACC queue...");
    try {
      const statusVal = el("filter-status").value;
      const sevVal = el("filter-severity").value;
      const qs = new URLSearchParams({ status: statusVal, severity: sevVal });
      const data = await apiCall(`/api/admin/acc/jobs?${qs.toString()}`);

      el("nodes-online-badge").textContent = `${data.fleet.online_nodes}/${data.fleet.total_nodes} Nodes Online`;
      el("pending-acc-badge").textContent = `${data.fleet.pending_acc_count} Pending ACC`;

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

  function renderChat() {
    const banner = el("chat-scope-banner");
    const stream = el("chat-stream");
    const msgInput = el("chat-message-input");
    const sendBtn = el("btn-chat-send");

    if (!state.chatSession) {
      banner.textContent =
        "General mode available: ask for a Laptri/report, or lock an inventory domain above for read-only server diagnostics.";
      msgInput.disabled = false;
      sendBtn.disabled = false;
      stream.textContent = "";
      const hint = document.createElement("div");
      hint.className = "empty-box";
      hint.textContent =
        'No active chat session. Send a message to start general chat (e.g. "buatkan laptri Q4 2026") or lock a domain scope for diagnostics.';
      stream.appendChild(hint);
      return;
    }

    const s = state.chatSession;
    const isGeneral = s.mode === "general" || !s.domain;
    banner.textContent = isGeneral
      ? "General session (no domain locked) | Laptri reports active | Read-only diagnostics disabled"
      : `Scope: ${s.domain} on ${s.node_id} (${s.scoped_docroot}) | Read-Only Tools Active | ${state.lastTurnCallsCount}/${s.max_calls_per_turn} calls`;
    msgInput.disabled = false;
    sendBtn.disabled = false;

    stream.textContent = "";
    if (!s.messages || s.messages.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty-box";
      empty.textContent = `Session locked to ${s.domain}. Ask to inspect snippets, recent modified files, or vhost error logs.`;
      stream.appendChild(empty);
      return;
    }

    for (const msg of s.messages) {
      const card = document.createElement("div");
      card.className = "chat-msg";

      const role = document.createElement("div");
      role.className = "chat-msg-role";
      role.textContent = msg.role.toUpperCase();
      card.appendChild(role);

      const body = document.createElement("div");
      body.className = msg.role === "tool_result" ? "mono" : "";
      body.textContent = msg.content;
      card.appendChild(body);

      if (Array.isArray(msg.tool_calls) && msg.tool_calls.length > 0) {
        for (const tc of msg.tool_calls) {
          const details = document.createElement("details");
          details.className = "tool-card mono";
          const sum = document.createElement("summary");
          sum.textContent = `ReadOnlyTool queued: ${tc.tool} (${tc.job_id.slice(0, 8)})`;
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
        const title = document.createElement("div");
        title.className = "report-attachment-title";
        title.textContent = artifact.filename;
        box.appendChild(title);

        const period = document.createElement("div");
        period.className = "report-attachment-meta";
        period.textContent = `Periode: ${String(artifact.period_start || "").slice(0, 10)} s/d ${String(artifact.period_end || "").slice(0, 10)}`;
        box.appendChild(period);

        const sheets = document.createElement("div");
        sheets.className = "report-attachment-meta";
        const sheetList = Array.isArray(artifact.sheets) ? artifact.sheets : [];
        sheets.textContent = `Sheets: ${sheetList.join(", ")}`;
        box.appendChild(sheets);

        const size = document.createElement("div");
        size.className = "report-attachment-meta";
        const bytes = Number(artifact.byte_size || 0);
        const sizeLabel = bytes >= 1024 ? `${(bytes / 1024).toFixed(1)} KB` : `${bytes} B`;
        size.textContent = `Ukuran: ${sizeLabel} | ${artifact.title || ""}`;
        box.appendChild(size);

        const actions = document.createElement("div");
        actions.className = "action-bar";
        const downloadBtn = document.createElement("button");
        downloadBtn.type = "button";
        downloadBtn.className = "btn btn-primary";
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
    if (!state.token) {
      setError("Enter the Admin Bearer Token in the top bar first.");
      return;
    }
    setError(null);
    setLoading(true, "Starting general chat session...");
    try {
      const data = await apiCall("/api/admin/chat/sessions", {
        method: "POST",
        body: JSON.stringify({}),
      });
      state.chatSession = data.session;
      state.lastTurnCallsCount = 0;
      renderChat();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to start general chat");
    } finally {
      setLoading(false);
    }
  }

  async function downloadReportArtifact(reportId, filename) {
    if (!state.token) {
      setError("Enter the Admin Bearer Token in the top bar first.");
      return;
    }
    try {
      const resp = await fetch(`/api/admin/reports/${encodeURIComponent(reportId)}/download`, {
        headers: { authorization: `Bearer ${state.token}` },
      });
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
    setLoading(true, "Running scoped read-only investigation turn...");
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
      setError(err instanceof Error ? err.message : "Scoped chat turn failed");
    } finally {
      setLoading(false);
    }
  }

  window.addEventListener("DOMContentLoaded", () => {
    el("auth-form").addEventListener("submit", (ev) => {
      ev.preventDefault();
      state.token = el("admin-token-input").value.trim();
      void loadJobs();
      if (state.activeTab === "assets") {
        void loadAssets();
        void loadDiff();
      }
    });

    el("btn-retry").addEventListener("click", () => {
      void loadJobs();
    });

    el("filter-status").addEventListener("change", () => {
      if (state.token) {
        void loadJobs();
      }
    });
    el("filter-severity").addEventListener("change", () => {
      if (state.token) {
        void loadJobs();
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

    el("chat-form").addEventListener("submit", (ev) => {
      void sendChatMessage(ev);
    });

    el("chat-message-input").addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" && !ev.shiftKey) {
        ev.preventDefault();
        void sendChatMessage(null);
      }
    });

    for (const tab of ["queue", "detail", "chat", "assets"]) {
      el(`tab-${tab}`).addEventListener("click", () => switchTab(tab));
    }

    el("btn-export-servers").addEventListener("click", () => void exportCsv("servers"));
    el("btn-export-services").addEventListener("click", () => void exportCsv("services"));
    el("btn-export-domains").addEventListener("click", () => void exportCsv("domains"));
    el("btn-general-chat").addEventListener("click", () => void startGeneralChat());
    el("btn-baseline-upload").addEventListener("click", () => void uploadBaseline());
    el("btn-baseline-autofill").addEventListener("click", () => void autofillMetadata());
    el("baseline-type").addEventListener("change", () => void loadDiff());
    el("btn-export-delta").addEventListener("click", () => {
      void exportCsv(el("baseline-type").value || "servers", "delta");
    });
    el("btn-export-full").addEventListener("click", () => {
      void exportCsv(el("baseline-type").value || "servers", "full");
    });
    el("asset-edit-form").addEventListener("submit", (ev) => {
      void saveAssetMetadata(ev);
    });
    el("btn-asset-cancel").addEventListener("click", () => closeAssetEditor());

    document.addEventListener("keydown", (ev) => {
      if (ev.key === "Escape" && state.confirmingJobId !== null) {
        state.confirmingJobId = null;
        renderDetail();
        el("btn-open-acc").focus();
      }
    });

    renderChat();
  });
})();
