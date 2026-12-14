"use strict";

const state = {
  activeScanId: null,
  activeScan: null,
  lastRealScanId: null,
  demoMode: false,
  history: [],
  systemInfo: null,
  pollTimer: null,
  activeView: "overview",
  severityFilter: "all",
  categoryFilter: "all",
  searchQuery: "",
  chatHistory: [],
};

const SEV_COLORS = {
  critical: "#ef4444",
  high: "#f97316",
  medium: "#eab308",
  low: "#3b82f6",
  informational: "#64748b",
};

const el = {
  osBadge: document.getElementById("os-badge"),
  nmapBadge: document.getElementById("nmap-badge"),
  navBadgeRunning: document.getElementById("nav-badge-running"),
  navBadgeDevices: document.getElementById("nav-badge-devices"),
  navBadgeFindings: document.getElementById("nav-badge-findings"),
  navBadgeHistory: document.getElementById("nav-badge-history"),
  navBadgeAuth: document.getElementById("nav-badge-auth"),
  navBadgeIntel: document.getElementById("nav-badge-intel"),
  navBadgeAlerts: document.getElementById("nav-badge-alerts"),
  navRail: document.querySelector(".nav-rail"),
  mobileMenuBtn: document.getElementById("mobile-menu-btn"),
  logoutBtn: document.getElementById("logout-btn"),
  activeTargetTitle: document.getElementById("active-target-title"),
  activeStatusBadge: document.getElementById("active-status-badge"),
  activeMeta: document.getElementById("active-meta"),
  contextActions: document.getElementById("context-actions"),
  exportJsonBtn: document.getElementById("export-json-btn"),
  exportHtmlBtn: document.getElementById("export-html-btn"),
  exportPdfBtn: document.getElementById("export-pdf-btn"),
  previewHtmlBtn: document.getElementById("preview-html-btn"),
  demoBanner: document.getElementById("demo-mode-banner"),
  loadDemoBtn: document.getElementById("load-demo-btn"),
  exitDemoBtn: document.getElementById("exit-demo-btn"),
  alertsTopBanner: document.getElementById("alerts-top-banner"),
  alertsBannerTitle: document.getElementById("alerts-banner-title"),
  alertsBannerSub: document.getElementById("alerts-banner-sub"),
  openAlertsViewBtn: document.getElementById("open-alerts-view-btn"),
  ackAllBannerBtn: document.getElementById("ack-all-banner-btn"),
  alertsContainer: document.getElementById("alerts-container"),
  refreshAlertsBtn: document.getElementById("refresh-alerts-btn"),
  ackAllAlertsBtn: document.getElementById("ack-all-alerts-btn"),
  scheduleRoleNote: document.getElementById("schedule-role-note"),
  scheduleForm: document.getElementById("schedule-form"),
  schedNameInput: document.getElementById("sched-name-input"),
  schedAgentSelect: document.getElementById("sched-agent-select"),
  schedTargetInput: document.getElementById("sched-target-input"),
  schedProfileSelect: document.getElementById("sched-profile-select"),
  schedCustomPortsGroup: document.getElementById("sched-custom-ports-group"),
  schedCustomPortsInput: document.getElementById("sched-custom-ports-input"),
  schedFreqSelect: document.getElementById("sched-freq-select"),
  schedTimeInput: document.getElementById("sched-time-input"),
  schedDayGroup: document.getElementById("sched-day-group"),
  schedDaySelect: document.getElementById("sched-day-select"),
  schedUtcPreview: document.getElementById("sched-utc-preview"),
  schedOwnerInput: document.getElementById("sched-owner-input"),
  schedNmapCheckbox: document.getElementById("sched-nmap-checkbox"),
  schedAuthCheckbox: document.getElementById("sched-auth-checkbox"),
  scheduleMsg: document.getElementById("schedule-msg"),
  createScheduleBtn: document.getElementById("create-schedule-btn"),
  refreshSchedulesBtn: document.getElementById("refresh-schedules-btn"),
  schedulesTbody: document.getElementById("schedules-tbody"),
  globalProgress: document.getElementById("global-progress-strip"),
  globalProgressStage: document.getElementById("global-progress-stage"),
  globalProgressPct: document.getElementById("global-progress-pct"),
  globalProgressFill: document.getElementById("global-progress-fill"),
  presetLanTag: document.getElementById("preset-lan-tag"),
  presetSubnetTag: document.getElementById("preset-subnet-tag"),
  kpiDevices: document.getElementById("kpi-devices"),
  kpiDevicesSub: document.getElementById("kpi-devices-sub"),
  kpiPorts: document.getElementById("kpi-ports"),
  kpiFindings: document.getElementById("kpi-findings"),
  kpiFindingsSub: document.getElementById("kpi-findings-sub"),
  kpiRiskScore: document.getElementById("kpi-risk-score"),
  kpiPosture: document.getElementById("kpi-posture"),
  severityDonut: document.getElementById("severity-donut"),
  severityLegend: document.getElementById("severity-legend"),
  categoryBars: document.getElementById("category-bars"),
  trendSeriesSelect: document.getElementById("trend-series-select"),
  trendDeltaPill: document.getElementById("trend-delta-pill"),
  riskTrendWrap: document.getElementById("risk-trend-wrap"),
  priorityQueue: document.getElementById("priority-queue"),
  viewAllFindingsBtn: document.getElementById("view-all-findings-btn"),
  scanForm: document.getElementById("scan-form"),
  scannerNodeSelect: document.getElementById("scanner-node-select"),
  scannerNodeHelp: document.getElementById("scanner-node-help"),
  targetInput: document.getElementById("target-input"),
  targetHints: document.getElementById("target-hints"),
  profileSelect: document.getElementById("profile-select"),
  customPortsGroup: document.getElementById("custom-ports-group"),
  customPortsInput: document.getElementById("custom-ports-input"),
  ownerInput: document.getElementById("owner-input"),
  nmapCheckbox: document.getElementById("nmap-checkbox"),
  nmapCheckboxLabel: document.getElementById("nmap-checkbox-label"),
  authConfirmCheckbox: document.getElementById("auth-confirm-checkbox"),
  formError: document.getElementById("form-error"),
  startScanBtn: document.getElementById("start-scan-btn"),
  cancelScanBtn: document.getElementById("cancel-scan-btn"),
  consolePct: document.getElementById("console-pct"),
  progressFill: document.getElementById("progress-fill"),
  progressStage: document.getElementById("progress-stage"),
  telemetryLog: document.getElementById("telemetry-log"),
  topologyWrap: document.getElementById("topology-wrap"),
  devicesContainer: document.getElementById("devices-container"),
  findingSearch: document.getElementById("finding-search"),
  findingSevSelect: document.getElementById("finding-sev-select"),
  findingCatSelect: document.getElementById("finding-cat-select"),
  findingsContainer: document.getElementById("findings-container"),
  matrixSummary: document.getElementById("matrix-summary"),
  matrixTbody: document.getElementById("matrix-tbody"),
  authNoticeText: document.getElementById("authorized-notice-text"),
  scopeList: document.getElementById("scope-list"),
  historyTbody: document.getElementById("history-tbody"),
  refreshHistoryBtn: document.getElementById("refresh-history-btn"),
  compareBaseSelect: document.getElementById("compare-base-select"),
  compareTargetSelect: document.getElementById("compare-target-select"),
  runCompareBtn: document.getElementById("run-compare-btn"),
  compareResults: document.getElementById("compare-results"),
  remoteAuthPill: document.getElementById("remote-auth-pill"),
  wsgiPill: document.getElementById("wsgi-pill"),
  changePwForm: document.getElementById("change-pw-form"),
  cpCurrentPw: document.getElementById("cp-current-pw"),
  cpNewPw: document.getElementById("cp-new-pw"),
  cpConfirmPw: document.getElementById("cp-confirm-pw"),
  cpMsg: document.getElementById("cp-msg"),
  lanUrlText: document.getElementById("lan-url-text"),
  refreshAgentsBtn: document.getElementById("refresh-agents-btn"),
  agentEnrollForm: document.getElementById("agent-enroll-form"),
  agentNameInput: document.getElementById("agent-name-input"),
  agentEnrollResult: document.getElementById("agent-enroll-result"),
  agentCliCmd: document.getElementById("agent-cli-cmd"),
  agentCliPosixCmd: document.getElementById("agent-cli-posix-cmd"),
  copyAgentCmdBtn: document.getElementById("copy-agent-cmd-btn"),
  copyAgentPosixBtn: document.getElementById("copy-agent-posix-btn"),
  agentError: document.getElementById("agent-error"),
  agentsTbody: document.getElementById("agents-tbody"),
  currentUserPill: document.getElementById("current-user-pill"),
  createUserForm: document.getElementById("create-user-form"),
  newUserName: document.getElementById("new-user-name"),
  newUserRole: document.getElementById("new-user-role"),
  newUserPassword: document.getElementById("new-user-password"),
  userMsg: document.getElementById("user-msg"),
  usersTbody: document.getElementById("users-tbody"),
  navBadgeIntel: document.getElementById("nav-badge-intel"),
  vtStatusPill: document.getElementById("vt-status-pill"),
  vtLookupForm: document.getElementById("vt-lookup-form"),
  vtIndicatorInput: document.getElementById("vt-indicator-input"),
  vtLookupBtn: document.getElementById("vt-lookup-btn"),
  vtFileInput: document.getElementById("vt-file-input"),
  vtEnrichScanBtn: document.getElementById("vt-enrich-scan-btn"),
  vtError: document.getElementById("vt-error"),
  vtResultBox: document.getElementById("vt-result-box"),
  ollamaStatusPill: document.getElementById("ollama-status-pill"),
  vtModePill: document.getElementById("vt-mode-pill"),
  vtEngineModeTitle: document.getElementById("vt-engine-mode-title"),
  vtEngineModeDesc: document.getElementById("vt-engine-mode-desc"),
  aiProviderPill: document.getElementById("ai-provider-pill"),
  aiActiveModelTitle: document.getElementById("ai-active-model-title"),
  aiProviderDesc: document.getElementById("ai-provider-desc"),
  integrationsSettingsForm: document.getElementById("integrations-settings-form"),
  ollamaModelSelect: document.getElementById("ollama-model-select"),
  ollamaHelpText: document.getElementById("ollama-help-text"),
  integrationsMsg: document.getElementById("integrations-msg"),
  refreshIntegrationsBtn: document.getElementById("refresh-integrations-btn"),
  chatFab: document.getElementById("chat-fab"),
  chatDrawer: document.getElementById("chat-drawer"),
  chatCloseBtn: document.getElementById("chat-close-btn"),
  chatResetBtn: document.getElementById("chat-reset-btn"),
  chatOptionsBtn: document.getElementById("chat-options-btn"),
  chatContextBar: document.getElementById("chat-context-bar"),
  chatModelSub: document.getElementById("chat-model-sub"),
  chatUseContext: document.getElementById("chat-use-context"),
  chatMessages: document.getElementById("chat-messages"),
  chatForm: document.getElementById("chat-form"),
  chatInput: document.getElementById("chat-input"),
  chatSendBtn: document.getElementById("chat-send-btn"),
};

function createNode(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function svgNode(tag, attrs = {}) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  Object.entries(attrs).forEach(([k, v]) => node.setAttribute(k, String(v)));
  return node;
}

function showFormError(msg) {
  if (!msg) {
    el.formError.classList.add("hidden");
    el.formError.textContent = "";
  } else {
    el.formError.classList.remove("hidden");
    el.formError.textContent = msg;
  }
}

async function fetchJson(url, options = {}) {
  const savedToken = localStorage.getItem("ss_session_token") || sessionStorage.getItem("ss_session_token") || "";
  const mergedHeaders = { ...(options.headers || {}) };
  if (savedToken) {
    if (!mergedHeaders.Authorization) mergedHeaders.Authorization = `Bearer ${savedToken}`;
    mergedHeaders["X-Sentinel-Session"] = savedToken;
  }
  const resp = await fetch(url, {
    ...options,
    credentials: "same-origin",
    headers: mergedHeaders,
  });
  const data = await resp.json().catch(() => ({}));
  if (resp.status === 401 && data.auth_required) {
    localStorage.removeItem("ss_session_token");
    sessionStorage.removeItem("ss_session_token");
    const reason = data.reason ? `?why=${encodeURIComponent(`${url}:${data.reason}`)}` : "";
    window.location.href = `/login${reason}`;
    throw new Error("Authentication required.");
  }
  if (!resp.ok) {
    throw new Error(data.error || `Request failed (${resp.status})`);
  }
  return data;
}

const VIEW_TITLES = {
  overview: "Network Overview",
  scan: "Scan & Live Console",
  devices: "Devices & Network Map",
  findings: "Findings & Audit",
  history: "History & Diff",
  remote: "Cloud & LAN Agents",
  intel: "Threat Intel & AI",
  schedules: "Schedules & Alerts",
};

function switchView(viewName) {
  state.activeView = viewName;
  document.querySelectorAll(".nav-item").forEach((btn) => {
    const active = btn.dataset.view === viewName;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", active ? "true" : "false");
  });
  document.querySelectorAll(".view-pane").forEach((pane) => {
    pane.classList.toggle("active", pane.id === `view-${viewName}`);
  });
  if (!state.activeScan && el.activeTargetTitle) {
    el.activeTargetTitle.textContent = VIEW_TITLES[viewName] || "Network Overview";
  }
}

function switchSubtab(subtabName) {
  document.querySelectorAll(".subtab-btn").forEach((b) => {
    b.classList.toggle("active", b.dataset.subtab === subtabName);
  });
  document.querySelectorAll(".subtab-content").forEach((p) => {
    p.classList.toggle("active", p.id === `subtab-${subtabName}`);
  });
}

const CLOUD_AUTHORIZED_NOTICE =
  "Authorized use only. SENTINELSCOPE must be used only on devices and networks that the operator owns or has explicit permission to assess. Obtain approval from the network owner before scanning.";

const CLOUD_SCOPE_LIMITATIONS = [
  "Intended only for networks and systems that the user owns or has explicit permission to assess.",
  "Private LAN scanning executes solely through your authorized LAN Agent (Windows, Linux, or macOS) connecting outbound over HTTPS.",
  "Focuses on selected TCP services and common configuration, TLS, and HTTP security header checks.",
  "An open port or detected service is not automatically a vulnerability; validate findings in context.",
];

async function loadCloudBootstrap() {
  try {
    const authInfo = await fetchJson("/api/auth/status");
    if (!authInfo.authenticated) {
      localStorage.removeItem("ss_session_token");
      sessionStorage.removeItem("ss_session_token");
      window.location.replace("/login?why=status_unauthenticated");
      return;
    }
    state.authInfo = authInfo;

    if (el.osBadge) el.osBadge.textContent = "Netlify Cloud · Functions";
    if (el.authNoticeText) el.authNoticeText.textContent = CLOUD_AUTHORIZED_NOTICE;
    if (el.scopeList) {
      el.scopeList.innerHTML = "";
      CLOUD_SCOPE_LIMITATIONS.forEach((item) => {
        el.scopeList.appendChild(createNode("li", "", item));
      });
    }

    updateRemoteAccessUi(authInfo);
    updateScheduleRoleAccess(authInfo);
    await Promise.all([
      loadAgents(),
      loadUsers(),
      loadIntegrationsStatus(),
      loadHistory(),
      loadSchedules(),
      loadAlerts(),
    ]);
  } catch (err) {
    console.error("Failed to initialize cloud session:", err);
  }
}

async function loadIntegrationsStatus() {
  try {
    const st = await fetchJson("/api/integrations/status");
    const ai = st.ai || {};
    const vt = st.virustotal || {};

    el.ollamaModelSelect.innerHTML = "";
    const modelList = [...(ai.models || ["gpt-4o-mini", "gpt-4o", "claude-3-5-sonnet-latest"])];
    if (ai.selected_model && !modelList.includes(ai.selected_model)) {
      modelList.unshift(ai.selected_model);
    }

    modelList.forEach((m) => {
      const opt = createNode("option", "", m);
      opt.value = m;
      el.ollamaModelSelect.appendChild(opt);
    });
    if (ai.selected_model) {
      el.ollamaModelSelect.value = ai.selected_model;
    }

    const selectedModel = ai.selected_model || modelList[0];

    if (ai.available) {
      el.ollamaStatusPill.textContent = "AI Gateway Ready";
      el.ollamaStatusPill.className = "pill pill-success";
      el.chatModelSub.textContent = `AI Gateway · ${selectedModel}`;
      if (el.aiProviderPill) {
        el.aiProviderPill.textContent = "Cloud Active";
        el.aiProviderPill.className = "pill pill-success";
      }
      if (el.aiActiveModelTitle) el.aiActiveModelTitle.textContent = selectedModel;
      if (el.aiProviderDesc) {
        el.aiProviderDesc.textContent = "Netlify AI Gateway is connected for interactive scan guidance.";
      }
    } else {
      el.ollamaStatusPill.textContent = "Built-in Guide Active";
      el.ollamaStatusPill.className = "pill pill-accent";
      el.chatModelSub.textContent = "Built-in Guide (Link Netlify AI Gateway for LLM)";
      if (el.aiProviderPill) {
        el.aiProviderPill.textContent = "Built-in";
        el.aiProviderPill.className = "pill pill-accent";
      }
      if (el.aiActiveModelTitle) el.aiActiveModelTitle.textContent = selectedModel;
      if (el.aiProviderDesc) {
        el.aiProviderDesc.textContent = "Using built-in plain-English security guidance with active scan context.";
      }
    }

    if (vt.configured) {
      el.vtStatusPill.textContent = "VirusTotal v3 Ready";
      el.vtStatusPill.className = "pill pill-success";
      if (el.vtModePill) {
        el.vtModePill.textContent = "VirusTotal v3";
        el.vtModePill.className = "pill pill-success";
      }
      if (el.vtEngineModeTitle) el.vtEngineModeTitle.textContent = "Automatic API Active";
      if (el.vtEngineModeDesc) {
        el.vtEngineModeDesc.textContent = "Preconfigured VirusTotal v3 integration scans URLs, domains, IPs, and hashes automatically.";
      }
    } else {
      el.vtStatusPill.textContent = "Public Threat Feeds Ready";
      el.vtStatusPill.className = "pill pill-accent";
      if (el.vtModePill) {
        el.vtModePill.textContent = "Public Feeds";
        el.vtModePill.className = "pill pill-accent";
      }
      if (el.vtEngineModeTitle) el.vtEngineModeTitle.textContent = "Shodan, DoH & CIRCL";
      if (el.vtEngineModeDesc) {
        el.vtEngineModeDesc.textContent = "Public threat feeds active for domain, IP, hash, and live HTTP header analysis.";
      }
    }

    const activeCount = (ai.available ? 1 : 0) + (vt.configured ? 1 : 0);
    el.navBadgeIntel.textContent = activeCount ? `${activeCount}/2` : "Ready";
  } catch (err) {
    console.error("Failed to load integrations status:", err);
  }
}

function renderVtResult(res) {
  el.vtResultBox.innerHTML = "";
  if (!res) return;
  const card = createNode("div", "vt-summary-card");
  const head = createNode("div", "vt-summary-head");

  const left = createNode("div", "finding-tags");
  const verdictMap = {
    malicious: "badge-critical",
    suspicious: "badge-high",
    clean: "badge-pass",
    undetected: "badge-informational",
    not_found: "badge-informational",
  };
  left.appendChild(createNode("span", `badge ${verdictMap[res.verdict] || "badge-informational"}`, res.verdict.toUpperCase()));
  left.appendChild(createNode("span", "pill pill-neutral mono", res.indicator_type));
  if (res.label) left.appendChild(createNode("span", "pill pill-neutral", res.label));

  head.appendChild(left);
  head.appendChild(createNode("span", "mono", res.indicator));
  card.appendChild(head);

  const statsRow = createNode("div", "vt-stats-row");
  [
    ["Malicious", res.malicious ?? 0],
    ["Suspicious", res.suspicious ?? 0],
    ["Harmless", res.harmless ?? 0],
    ["Total Engines", res.total_engines ?? 0],
  ].forEach(([lbl, val]) => {
    const box = createNode("div", "detail-panel");
    box.appendChild(createNode("div", "detail-panel-title", lbl));
    box.appendChild(createNode("strong", "mono", String(val)));
    statsRow.appendChild(box);
  });
  card.appendChild(statsRow);

  if (res.message) {
    card.appendChild(createNode("p", "field-help", res.message));
  }

  if (res.flagged_engines && res.flagged_engines.length) {
    const wrap = createNode("div", "table-scroll");
    const tbl = createNode("table", "data-table");
    const thead = createNode("thead");
    const hr = createNode("tr");
    ["Source / Engine", "Status", "Observed Intelligence"].forEach((h) => hr.appendChild(createNode("th", "", h)));
    thead.appendChild(hr);
    tbl.appendChild(thead);

    const tbody = createNode("tbody");
    res.flagged_engines.forEach((eng) => {
      const tr = createNode("tr");
      tr.appendChild(createNode("td", "", eng.engine));
      const catTd = createNode("td");
      const badgeCls = eng.category === "malicious"
        ? "badge-critical"
        : eng.category === "suspicious"
          ? "badge-high"
          : eng.category === "clean"
            ? "badge-pass"
            : "badge-informational";
      catTd.appendChild(createNode("span", `badge ${badgeCls}`, eng.category));
      tr.appendChild(catTd);
      tr.appendChild(createNode("td", "mono", eng.result));
      tbody.appendChild(tr);
    });
    tbl.appendChild(tbody);
    wrap.appendChild(tbl);
    card.appendChild(wrap);
  }

  if (res.vt_link) {
    const link = createNode("a", "link-btn", "View Full Report on VirusTotal");
    link.href = res.vt_link;
    link.target = "_blank";
    link.rel = "noopener noreferrer";
    card.appendChild(link);
  }

  el.vtResultBox.appendChild(card);
}

function appendChatMessage(role, text, isError = false) {
  const group = createNode("div", `chat-msg-group ${role === "user" ? "chat-msg-group-user" : ""}`);
  const cls = isError ? "chat-msg chat-msg-error" : `chat-msg chat-msg-${role}`;
  group.appendChild(createNode("div", cls, text));
  if (role === "assistant" && !isError) {
    group.appendChild(createNode("div", "chat-msg-meta", "SentinelScope Bot · AI Agent · Just now"));
  }
  el.chatMessages.appendChild(group);
  el.chatMessages.scrollTop = el.chatMessages.scrollHeight;
}

function renderTargetHintChips(hints) {
  el.targetHints.innerHTML = "";
  const addHint = (label, value) => {
    const btn = createNode("button", "hint-chip", label);
    btn.type = "button";
    btn.addEventListener("click", () => {
      el.targetInput.value = value;
    });
    el.targetHints.appendChild(btn);
  };
  addHint("127.0.0.1 (This PC)", "127.0.0.1");
  if (hints?.local_ip) addHint(`${hints.local_ip} (LAN IP)`, hints.local_ip);
  if (hints?.local_cidr) addHint(`${hints.local_cidr} (Subnet)`, hints.local_cidr);
}

function updateRemoteAccessUi(info) {
  el.navBadgeAuth.textContent = "Cloud";
  el.navBadgeAuth.className = "nav-pill nav-pill-live";
  if (el.logoutBtn) el.logoutBtn.classList.toggle("hidden", !info.authenticated);
  if (el.remoteAuthPill) {
    el.remoteAuthPill.textContent = "Cloud Auth Active";
    el.remoteAuthPill.className = "pill pill-success";
  }

  if (info.username) {
    el.currentUserPill.textContent = `${info.username} (${info.role || "user"})`;
  } else {
    el.currentUserPill.textContent = "Authenticated Operator";
  }

  if (el.wsgiPill) el.wsgiPill.textContent = "Netlify Cloud Mode · Functions + Postgres";
  if (el.lanUrlText) {
    el.lanUrlText.textContent = "Enroll a LAN agent (Windows, Linux, or macOS) on the left to scan private subnets from Netlify.";
  }
}

async function loadAgents() {
  try {
    const data = await fetchJson("/api/agents");
    const agents = data.agents || [];
    state.agents = agents;
    const onlineCount = agents.filter((a) => a.online).length;
    if (el.nmapBadge) {
      el.nmapBadge.textContent = `LAN Agents: ${onlineCount}/${agents.length} online`;
      el.nmapBadge.classList.toggle("status-ok", onlineCount > 0);
    }
    const primaryAgent = agents.find((a) => a.online) || agents[0];
    if (primaryAgent?.local_ip && el.presetLanTag) {
      el.presetLanTag.textContent = `${primaryAgent.local_ip} · Comprehensive`;
    }
    if (primaryAgent?.local_cidr && el.presetSubnetTag) {
      el.presetSubnetTag.textContent = `${primaryAgent.local_cidr} · Quick`;
    }
    renderAgentsTable(agents);
    populateScannerNodes(agents);
  } catch (err) {
    console.error("Failed to load agents:", err);
  }
}

function populateScannerNodes(agents) {
  const prev = el.scannerNodeSelect.value;
  el.scannerNodeSelect.innerHTML = "";

  if (!agents.length) {
    const emptyOpt = createNode("option", "", "No LAN agent enrolled — enroll one in Cloud & Agents");
    emptyOpt.value = "";
    el.scannerNodeSelect.appendChild(emptyOpt);
  } else {
    agents.forEach((a) => {
      const statusLabel = a.online ? "ONLINE" : "OFFLINE";
      const netLabel = a.local_cidr ? ` · ${a.local_cidr}` : "";
      const opt = createNode("option", "", `LAN Agent: ${a.name} [${statusLabel}${netLabel}]`);
      opt.value = a.agent_id;
      el.scannerNodeSelect.appendChild(opt);
    });

    if (prev && agents.some((a) => a.agent_id === prev)) {
      el.scannerNodeSelect.value = prev;
    } else {
      const onlineAgent = agents.find((a) => a.online) || agents[0];
      el.scannerNodeSelect.value = onlineAgent.agent_id;
    }
  }
  updateSelectedNodeHints();
  populateScheduleAgentSelect(agents);
}

function updateSelectedNodeHints() {
  const selectedId = el.scannerNodeSelect.value;
  const agent = (state.agents || []).find((a) => a.agent_id === selectedId);
  if (agent) {
    renderTargetHintChips({ local_ip: agent.local_ip, local_cidr: agent.local_cidr });
    if (el.nmapCheckbox) {
      el.nmapCheckbox.disabled = !agent.nmap_available;
      if (!agent.nmap_available) el.nmapCheckbox.checked = false;
      el.nmapCheckboxLabel.textContent = agent.nmap_available
        ? "Use Nmap integration on selected LAN Agent"
        : "Use Nmap integration (install Nmap on LAN Agent PC to enable)";
    }
  } else {
    renderTargetHintChips({});
  }
}

function renderAgentsTable(agents) {
  el.agentsTbody.innerHTML = "";
  if (!agents.length) {
    const tr = createNode("tr");
    const td = createNode("td", "empty-muted", "No LAN agents enrolled yet.");
    td.colSpan = 7;
    tr.appendChild(td);
    el.agentsTbody.appendChild(tr);
    return;
  }
  agents.forEach((a) => {
    const tr = createNode("tr");
    const stTd = createNode("td");
    stTd.appendChild(createNode("span", `badge ${a.online ? "badge-pass" : "badge-informational"}`, a.online ? "ONLINE" : "OFFLINE"));
    tr.appendChild(stTd);

    const nameTd = createNode("td");
    nameTd.appendChild(createNode("strong", "", a.name));
    nameTd.appendChild(createNode("div", "field-help mono", a.agent_id));
    tr.appendChild(nameTd);

    tr.appendChild(createNode("td", "", a.os_info || "Waiting for heartbeat..."));
    tr.appendChild(createNode("td", "mono", a.local_cidr || a.local_ip || "—"));
    tr.appendChild(createNode("td", "", a.nmap_available ? "Available" : "Python"));
    tr.appendChild(createNode("td", "mono", a.last_seen_at ? a.last_seen_at.replace("T", " ").slice(0, 19) : "Never"));

    const actTd = createNode("td");
    const delBtn = createNode("button", "btn btn-outline btn-sm", "Revoke");
    delBtn.type = "button";
    delBtn.addEventListener("click", async () => {
      try {
        await fetchJson(`/api/agents/${encodeURIComponent(a.agent_id)}`, { method: "DELETE" });
        await loadAgents();
      } catch (err) {
        el.agentError.textContent = err.message;
        el.agentError.classList.remove("hidden");
      }
    });
    actTd.appendChild(delBtn);
    tr.appendChild(actTd);
    el.agentsTbody.appendChild(tr);
  });
}

async function loadUsers() {
  try {
    const data = await fetchJson("/api/users");
    const users = data.users || [];
    el.usersTbody.innerHTML = "";
    if (!users.length) {
      const tr = createNode("tr");
      const td = createNode("td", "empty-muted", "No user accounts created yet.");
      td.colSpan = 3;
      tr.appendChild(td);
      el.usersTbody.appendChild(tr);
      return;
    }
    users.forEach((u) => {
      const tr = createNode("tr");
      tr.appendChild(createNode("td", "mono", u.username));
      tr.appendChild(createNode("td", "", u.role));
      const actTd = createNode("td");
      const delBtn = createNode("button", "btn btn-outline btn-sm", "Remove");
      delBtn.type = "button";
      delBtn.addEventListener("click", async () => {
        try {
          await fetchJson(`/api/users/${encodeURIComponent(u.username)}`, { method: "DELETE" });
          await loadUsers();
        } catch (err) {
          el.userMsg.className = "error-box";
          el.userMsg.textContent = err.message;
        }
      });
      actTd.appendChild(delBtn);
      tr.appendChild(actTd);
      el.usersTbody.appendChild(tr);
    });
  } catch {
    // Non-admin user cannot list users; keep UI quiet
    el.usersTbody.innerHTML = "";
    const tr = createNode("tr");
    const td = createNode("td", "empty-muted", "Admin account required to manage users.");
    td.colSpan = 3;
    tr.appendChild(td);
    el.usersTbody.appendChild(tr);
  }
}

function showPasscodeMsg(msg, isError = false) {
  if (!msg) {
    el.passcodeMsg.className = "hidden";
    el.passcodeMsg.textContent = "";
    return;
  }
  el.passcodeMsg.className = isError ? "error-box" : "success-box";
  el.passcodeMsg.textContent = msg;
}

async function loadHistory() {
  try {
    const data = await fetchJson("/api/scans");
    const scans = data.scans || [];
    state.history = scans;
    el.navBadgeHistory.textContent = String(scans.length);
    renderHistoryTable(scans);
    populateCompareSelects(scans);
    populateTrendSeriesSelect(scans);
    renderRiskTrendChart(scans);

    if (!state.activeScanId && scans.length > 0) {
      await selectScan(scans[0].scan_id);
    } else if (!scans.length && !state.activeScanId) {
      resetWorkspace();
    }
  } catch (err) {
    console.error("Failed to load history:", err);
  }
}

function renderHistoryTable(scans) {
  el.historyTbody.innerHTML = "";
  if (!scans.length) {
    const tr = createNode("tr");
    const td = createNode("td", "empty-muted", "No assessments recorded yet.");
    td.colSpan = 9;
    tr.appendChild(td);
    el.historyTbody.appendChild(tr);
    return;
  }

  scans.forEach((s) => {
    const tr = createNode("tr");
    const sum = s.summary || {};
    const ts = (s.created_at || "").replace("T", " ").slice(0, 19);

    tr.appendChild(createNode("td", "mono", s.target));
    tr.appendChild(createNode("td", "", s.profile));
    tr.appendChild(createNode("td", "", s.engine));
    tr.appendChild(createNode("td", "", String(sum.devices_reachable ?? 0)));
    tr.appendChild(createNode("td", "", String(sum.findings_total ?? 0)));
    tr.appendChild(createNode("td", "mono", `${sum.risk_score ?? 0}/100`));

    const stTd = createNode("td");
    stTd.appendChild(createNode("span", `badge badge-${s.status}`, s.status));
    tr.appendChild(stTd);

    tr.appendChild(createNode("td", "mono", ts));

    const actTd = createNode("td");
    const btnWrap = createNode("div", "btn-row");
    const loadBtn = createNode("button", "btn btn-secondary btn-sm", "Open");
    loadBtn.type = "button";
    loadBtn.addEventListener("click", async () => {
      await selectScan(s.scan_id);
      switchView("overview");
    });

    const delBtn = createNode("button", "btn btn-outline btn-sm", "Delete");
    delBtn.type = "button";
    delBtn.addEventListener("click", async () => {
      try {
        await fetchJson(`/api/scans/${encodeURIComponent(s.scan_id)}`, { method: "DELETE" });
        if (state.activeScanId === s.scan_id) {
          state.activeScanId = null;
          state.activeScan = null;
        }
        await loadHistory();
      } catch (err) {
        showFormError(err.message);
      }
    });

    btnWrap.appendChild(loadBtn);
    btnWrap.appendChild(delBtn);
    actTd.appendChild(btnWrap);
    tr.appendChild(actTd);
    el.historyTbody.appendChild(tr);
  });
}

function populateCompareSelects(scans) {
  const prevBase = el.compareBaseSelect.value;
  const prevTarget = el.compareTargetSelect.value;
  el.compareBaseSelect.innerHTML = "";
  el.compareTargetSelect.innerHTML = "";

  scans.forEach((s) => {
    const label = `${s.target} · ${s.profile} (${(s.created_at || "").slice(0, 16).replace("T", " ")})`;
    const opt1 = createNode("option", "", label);
    opt1.value = s.scan_id;
    const opt2 = createNode("option", "", label);
    opt2.value = s.scan_id;
    el.compareBaseSelect.appendChild(opt1);
    el.compareTargetSelect.appendChild(opt2);
  });

  if (scans.length >= 2) {
    el.compareBaseSelect.value = prevBase || scans[1].scan_id;
    el.compareTargetSelect.value = prevTarget || scans[0].scan_id;
  } else if (scans.length === 1) {
    el.compareBaseSelect.value = scans[0].scan_id;
    el.compareTargetSelect.value = scans[0].scan_id;
  }
}

function setDemoBannerVisible(visible) {
  if (el.demoBanner) el.demoBanner.classList.toggle("hidden", !visible);
  if (el.loadDemoBtn) el.loadDemoBtn.disabled = Boolean(visible);
  if (el.alertsTopBanner && visible) el.alertsTopBanner.classList.add("hidden");
}

function buildDemoSampleScan() {
  return {
    is_demo: true,
    scan_id: "demo-sample-scan",
    target: "192.168.50.0/24 (Sample LAN)",
    profile: "standard",
    status: "completed",
    created_at: new Date().toISOString(),
    completed_at: new Date().toISOString(),
    duration_seconds: 18.4,
    engine: "demo-static",
    authorization_confirmed: true,
    authorized_owner: "Sample Demonstration",
    progress: 100,
    current_stage: "Sample demonstration loaded (not a real scan).",
    summary: {
      devices_scanned: 16,
      devices_reachable: 3,
      open_ports_total: 7,
      findings_total: 5,
      severity_counts: { critical: 0, high: 2, medium: 2, low: 1, informational: 0 },
      risk_score: 46,
      posture_rating: "Elevated Risk",
    },
    activity_log: [
      { time: "00:00:01", level: "info", stage: "demo", message: "SAMPLE DATA - not a real scan. Loaded static preview telemetry." },
      { time: "00:00:04", level: "success", stage: "discovery", message: "Sample discovery: 3 simulated LAN hosts mapped." },
      { time: "00:00:11", level: "info", stage: "ports", message: "Sample port inventory: 7 simulated open TCP ports loaded." },
      { time: "00:00:18", level: "warn", stage: "analysis", message: "Sample risk score: 46/100 (Elevated Risk). Read-only demonstration." },
    ],
    check_matrix: [
      { check_id: "SVC-SMB", check_name: "SMB Exposure Check", category: "Service Exposure", host_ip: "192.168.50.10", port: 445, status: "fail", detail: "Simulated SMBv2/v3 file sharing reachable on sample workstation." },
      { check_id: "SVC-RDP", check_name: "RDP Scope Check", category: "Remote Admin", host_ip: "192.168.50.10", port: 3389, status: "fail", detail: "Simulated Remote Desktop listener reachable on sample LAN interface." },
      { check_id: "HTTP-HSTS", check_name: "HSTS Header Check", category: "Web Security", host_ip: "192.168.50.25", port: 8443, status: "warn", detail: "Sample web console missing Strict-Transport-Security header." },
      { check_id: "TLS-PROTO", check_name: "TLS Protocol Version", category: "TLS Security", host_ip: "192.168.50.25", port: 8443, status: "pass", detail: "Sample endpoint negotiated TLS 1.3." },
    ],
    devices: [
      {
        ip: "192.168.50.1",
        hostname: "sample-gateway.local",
        mac: "00:1B:21:AA:BB:01",
        vendor: "Sample Network Gateway",
        os_guess: "Linux / Embedded Router (TTL 64)",
        status: "reachable",
        discovery_method: "demo-static",
        latency_ms: 1.8,
        host_risk_score: 7,
        host_posture: "Low Exposure",
        port_state_counts: { open: 2, closed: 46, filtered: 0 },
        ports: [
          { port: 53, protocol: "tcp", state: "open", service: "domain", product: "dnsmasq", version: "2.89", banner: "" },
          { port: 80, protocol: "tcp", state: "open", service: "http", product: "lighttpd", version: "1.4", banner: "HTTP/1.1 200 OK" },
        ],
      },
      {
        ip: "192.168.50.10",
        hostname: "sample-workstation",
        mac: "00:15:5D:10:20:30",
        vendor: "Sample Workstation NIC",
        os_guess: "Windows 11 (Sample)",
        status: "reachable",
        discovery_method: "demo-static",
        latency_ms: 0.9,
        host_risk_score: 30,
        host_posture: "Elevated Risk",
        port_state_counts: { open: 3, closed: 45, filtered: 0 },
        ports: [
          { port: 135, protocol: "tcp", state: "open", service: "msrpc", product: "Microsoft RPC", version: "", banner: "" },
          { port: 445, protocol: "tcp", state: "open", service: "microsoft-ds", product: "SMB", version: "", banner: "" },
          { port: 3389, protocol: "tcp", state: "open", service: "ms-wbt-server", product: "RDP", version: "", banner: "" },
        ],
      },
      {
        ip: "192.168.50.25",
        hostname: "sample-app-host.local",
        mac: "00:50:56:44:55:66",
        vendor: "Sample Hypervisor NIC",
        os_guess: "Linux (Ubuntu Sample)",
        status: "reachable",
        discovery_method: "demo-static",
        latency_ms: 2.3,
        host_risk_score: 9,
        host_posture: "Low Exposure",
        port_state_counts: { open: 2, closed: 46, filtered: 0 },
        ports: [
          { port: 22, protocol: "tcp", state: "open", service: "ssh", product: "OpenSSH", version: "9.6", banner: "SSH-2.0-OpenSSH_9.6" },
          { port: 8443, protocol: "tcp", state: "open", service: "https-alt", product: "nginx", version: "1.24", banner: "HTTP/1.1 200 OK" },
        ],
      },
    ],
    findings: [
      {
        finding_id: "DEMO-0001",
        rule_id: "SVC-SMB-01",
        title: "Windows SMB File Sharing Exposed on LAN (Port 445)",
        severity: "high",
        category: "Service Exposure",
        host_ip: "192.168.50.10",
        port: 445,
        protocol: "tcp",
        service: "microsoft-ds",
        description: "Sample finding: SMB service is reachable across the local subnet.",
        evidence: "Sample TCP 445 open on 192.168.50.10.",
        remediation: "Restrict inbound TCP 445 in Windows Defender Firewall to trusted management hosts or disable unneeded file sharing.",
        context_note: "SAMPLE DATA - not a real scan.",
      },
      {
        finding_id: "DEMO-0002",
        rule_id: "SVC-RDP-01",
        title: "Remote Desktop (RDP) Reachable on Subnet (Port 3389)",
        severity: "high",
        category: "Remote Admin",
        host_ip: "192.168.50.10",
        port: 3389,
        protocol: "tcp",
        service: "ms-wbt-server",
        description: "Sample finding: Remote Desktop is exposed to the entire private subnet.",
        evidence: "Sample TCP 3389 open on 192.168.50.10.",
        remediation: "Enforce Network Level Authentication (NLA) and restrict firewall scope to authorized admin IPs.",
        context_note: "SAMPLE DATA - not a real scan.",
      },
      {
        finding_id: "DEMO-0003",
        rule_id: "SVC-HTTP-01",
        title: "Unencrypted Admin Web Interface (Port 80)",
        severity: "medium",
        category: "Service Exposure",
        host_ip: "192.168.50.1",
        port: 80,
        protocol: "tcp",
        service: "http",
        description: "Sample finding: Router admin portal serves HTTP without HTTPS redirect.",
        evidence: "Sample HTTP/1.1 200 OK on 192.168.50.1:80.",
        remediation: "Enable HTTPS management on the gateway and disable plain HTTP access.",
        context_note: "SAMPLE DATA - not a real scan.",
      },
      {
        finding_id: "DEMO-0004",
        rule_id: "HTTP-HDR-HSTS",
        title: "Missing Strict-Transport-Security (HSTS) Header",
        severity: "medium",
        category: "Web Security",
        host_ip: "192.168.50.25",
        port: 8443,
        protocol: "tcp",
        service: "https-alt",
        description: "Sample finding: Internal HTTPS console does not emit HSTS header.",
        evidence: "Strict-Transport-Security header absent on 192.168.50.25:8443.",
        remediation: "Configure nginx to return Strict-Transport-Security: max-age=31536000; includeSubDomains.",
        context_note: "SAMPLE DATA - not a real scan.",
      },
      {
        finding_id: "DEMO-0005",
        rule_id: "SVC-SSH-01",
        title: "SSH Service Detected (Protocol v2)",
        severity: "low",
        category: "Remote Admin",
        host_ip: "192.168.50.25",
        port: 22,
        protocol: "tcp",
        service: "ssh",
        description: "Sample finding: OpenSSH server reachable on LAN.",
        evidence: "Banner: SSH-2.0-OpenSSH_9.6 on 192.168.50.25:22.",
        remediation: "Disable password authentication in sshd_config and require SSH keys.",
        context_note: "SAMPLE DATA - not a real scan.",
      },
    ],
  };
}

function enterDemoMode() {
  stopPolling();
  if (!state.demoMode && state.activeScanId && state.activeScan && !state.activeScan.is_demo) {
    state.lastRealScanId = state.activeScanId;
  }
  state.demoMode = true;
  state.activeScanId = null;
  setDemoBannerVisible(true);
  renderScan(buildDemoSampleScan());
  renderRiskTrendChart(state.history);
}

async function exitDemoMode() {
  if (!state.demoMode) return;
  state.demoMode = false;
  setDemoBannerVisible(false);
  const targetRealId = state.lastRealScanId || (state.history[0] && state.history[0].scan_id) || null;
  if (targetRealId) {
    await selectScan(targetRealId);
  } else {
    resetWorkspace();
  }
  populateTrendSeriesSelect(state.history);
  renderRiskTrendChart(state.history);
  await loadAlerts();
}

function resetWorkspace() {
  stopPolling();
  state.demoMode = false;
  setDemoBannerVisible(false);
  state.activeScanId = null;
  state.activeScan = null;
  el.navBadgeRunning.classList.add("hidden");
  el.navBadgeDevices.textContent = "0";
  el.navBadgeFindings.textContent = "0";
  el.startScanBtn.disabled = false;
  el.cancelScanBtn.classList.add("hidden");
  el.globalProgress.classList.add("hidden");
  el.activeTargetTitle.textContent = VIEW_TITLES[state.activeView] || "Network Overview";
  el.activeStatusBadge.textContent = "READY";
  el.activeStatusBadge.className = "badge badge-informational";
  el.activeMeta.textContent = "Launch an authorized assessment or select a saved scan from History.";
  if (el.contextActions) el.contextActions.classList.add("hidden");
  el.exportJsonBtn.disabled = true;
  el.exportHtmlBtn.disabled = true;
  if (el.exportPdfBtn) el.exportPdfBtn.disabled = true;
  el.previewHtmlBtn.disabled = true;
  el.kpiDevices.textContent = "0";
  el.kpiDevicesSub.textContent = "0 target(s) scanned";
  el.kpiPorts.textContent = "0";
  el.kpiFindings.textContent = "0";
  el.kpiFindingsSub.textContent = "Evidence-based checks";
  el.kpiRiskScore.textContent = "0";
  el.kpiPosture.textContent = "Minimal Exposure";
  renderDonutChart({}, 0);
  el.categoryBars.innerHTML = "";
  el.categoryBars.appendChild(createNode("div", "empty-muted", "Run or select an assessment to visualize finding categories."));
  el.priorityQueue.innerHTML = "";
  el.priorityQueue.appendChild(createNode("div", "empty-muted", "No findings loaded yet."));
  el.topologyWrap.innerHTML = "";
  el.topologyWrap.appendChild(createNode("div", "empty-muted", "No discovered hosts to map yet."));
  el.devicesContainer.innerHTML = "";
  el.devicesContainer.appendChild(createNode("div", "panel empty-state", "No discovered devices to display yet."));
  el.findingsContainer.innerHTML = "";
  el.findingsContainer.appendChild(createNode("div", "empty-state", "Run an assessment to review findings and remediation."));
  renderCheckMatrix([]);
  populateTrendSeriesSelect(state.history);
  renderRiskTrendChart(state.history);
  loadAlerts();
}

async function selectScan(scanId) {
  stopPolling();
  state.demoMode = false;
  setDemoBannerVisible(false);
  state.activeScanId = scanId;
  state.lastRealScanId = scanId;
  try {
    const data = await fetchJson(`/api/scans/${encodeURIComponent(scanId)}`);
    renderScan(data.scan);
    if (["running", "queued", "cancelling"].includes(data.scan.status)) {
      startPolling(scanId);
    }
  } catch (err) {
    showFormError(err.message);
  }
}

function startPolling(scanId) {
  stopPolling();
  let errorCount = 0;
  let inFlight = false;
  state.pollTimer = setInterval(async () => {
    if (inFlight) return;
    inFlight = true;
    try {
      const data = await fetchJson(`/api/scans/${encodeURIComponent(scanId)}`);
      errorCount = 0;
      renderScan(data.scan);
      if (!["running", "queued", "cancelling"].includes(data.scan.status)) {
        stopPolling();
        await Promise.all([loadHistory(), loadAlerts(), loadSchedules()]);
      }
    } catch (err) {
      errorCount += 1;
      console.error("Polling error:", err);
      if (errorCount >= 8) {
        stopPolling();
      }
    } finally {
      inFlight = false;
    }
  }, 1500);
}

function stopPolling() {
  if (state.pollTimer) {
    clearInterval(state.pollTimer);
    state.pollTimer = null;
  }
}

function renderScan(scan) {
  state.activeScan = scan;
  if (!scan) return;

  const isRunning = ["running", "queued", "cancelling"].includes(scan.status);
  const pct = scan.progress ?? 0;

  el.navBadgeRunning.classList.toggle("hidden", !isRunning);
  el.startScanBtn.disabled = isRunning;
  el.cancelScanBtn.classList.toggle("hidden", !isRunning);
  el.globalProgress.classList.toggle("hidden", !isRunning);

  el.globalProgressStage.textContent = scan.current_stage || scan.status;
  el.globalProgressPct.textContent = `${pct}%`;
  el.globalProgressFill.style.width = `${pct}%`;

  el.consolePct.textContent = `${pct}%`;
  el.progressFill.style.width = `${pct}%`;
  el.progressStage.textContent = scan.current_stage || scan.status;
  updatePipelineStepper(pct, scan.status);
  renderTelemetry(scan.activity_log || []);

  el.activeTargetTitle.textContent = `Target: ${scan.target}`;
  el.activeStatusBadge.textContent = scan.status.toUpperCase();
  el.activeStatusBadge.className = `badge badge-${scan.status}`;

  const durText = scan.duration_seconds !== null && scan.duration_seconds !== undefined
    ? `${scan.duration_seconds}s`
    : "in progress";
  const ownerText = scan.authorized_owner ? ` · Owner: ${scan.authorized_owner}` : "";
  el.activeMeta.textContent = `ID: ${scan.scan_id} · Profile: ${scan.profile} · Engine: ${scan.engine} · Duration: ${durText}${ownerText}`;

  const isDemo = Boolean(state.demoMode && scan.is_demo);
  if (!isDemo && scan.scan_id) {
    state.lastRealScanId = scan.scan_id;
  }
  const canExport = Boolean(scan.scan_id) && !isRunning && !isDemo;
  if (el.contextActions) el.contextActions.classList.toggle("hidden", isRunning || (!scan.scan_id && !isDemo));
  el.exportJsonBtn.disabled = !canExport;
  el.exportHtmlBtn.disabled = !canExport;
  if (el.exportPdfBtn) el.exportPdfBtn.disabled = !canExport;
  el.previewHtmlBtn.disabled = !canExport;
  const exportTitle = isDemo ? "Exports are disabled in Demo Mode" : "";
  el.exportJsonBtn.title = exportTitle;
  el.exportHtmlBtn.title = exportTitle;
  if (el.exportPdfBtn) el.exportPdfBtn.title = exportTitle;
  el.previewHtmlBtn.title = exportTitle;

  const summary = scan.summary || {};
  const counts = summary.severity_counts || {};
  el.navBadgeDevices.textContent = String(summary.devices_reachable ?? 0);
  el.navBadgeFindings.textContent = String(summary.findings_total ?? 0);

  el.kpiDevices.textContent = summary.devices_reachable ?? 0;
  el.kpiDevicesSub.textContent = `${summary.devices_scanned ?? 0} target(s) scanned`;
  el.kpiPorts.textContent = summary.open_ports_total ?? 0;
  el.kpiFindings.textContent = summary.findings_total ?? 0;
  el.kpiFindingsSub.textContent = `${(counts.critical || 0) + (counts.high || 0)} critical/high`;
  el.kpiRiskScore.textContent = summary.risk_score ?? 0;
  el.kpiPosture.textContent = summary.posture_rating || "Minimal Exposure";

  renderDonutChart(counts, summary.findings_total || 0);
  renderCategoryBars(scan.findings || []);
  renderPriorityQueue(scan.findings || []);
  populateCategorySelect(scan.findings || []);
  renderTopology(scan.devices || [], scan.target);
  renderDevices(scan.devices || []);
  renderFindings(scan.findings || []);
  renderCheckMatrix(scan.check_matrix || []);
  if (!isDemo && el.trendSeriesSelect && window.SentinelRiskTrend) {
    const activeKey = window.SentinelRiskTrend.makeSeriesKey(scan.target, scan.profile);
    if ([...el.trendSeriesSelect.options].some((o) => o.value === activeKey)) {
      el.trendSeriesSelect.value = activeKey;
    }
    renderRiskTrendChart(state.history);
  }
}

function updatePipelineStepper(pct, status) {
  const nodes = document.querySelectorAll(".step-node");
  nodes.forEach((n) => {
    const step = Number(n.dataset.step);
    n.classList.remove("active", "done");
    if (status === "completed") {
      n.classList.add("done");
      return;
    }
    const thresholds = { 1: [5, 30], 2: [30, 65], 3: [65, 88], 4: [88, 100] };
    const [low, high] = thresholds[step];
    if (pct >= high) n.classList.add("done");
    else if (pct >= low) n.classList.add("active");
  });
}

function renderTelemetry(logs) {
  el.telemetryLog.innerHTML = "";
  if (!logs.length) {
    el.telemetryLog.appendChild(createNode("div", "log-line log-muted", "[READY] Waiting for scan events..."));
    return;
  }
  logs.forEach((entry) => {
    const lvl = entry.level || "info";
    const line = createNode(
      "div",
      `log-line log-${lvl}`,
      `[${entry.time || "--:--:--"}] [${(entry.stage || "scan").toUpperCase()}] ${entry.message || ""}`
    );
    el.telemetryLog.appendChild(line);
  });
  el.telemetryLog.scrollTop = el.telemetryLog.scrollHeight;
}

function renderDonutChart(counts, total) {
  el.severityDonut.innerHTML = "";
  el.severityLegend.innerHTML = "";

  const r = 64;
  const cx = 90;
  const cy = 90;
  const circ = 2 * Math.PI * r;

  el.severityDonut.appendChild(
    svgNode("circle", { cx, cy, r, fill: "none", stroke: "#e5e7eb", "stroke-width": 20 })
  );

  let offset = 0;
  const sevs = ["critical", "high", "medium", "low", "informational"];
  if (total > 0) {
    sevs.forEach((sev) => {
      const val = counts[sev] || 0;
      if (val > 0) {
        const dash = (val / total) * circ;
        el.severityDonut.appendChild(
          svgNode("circle", {
            cx,
            cy,
            r,
            fill: "none",
            stroke: SEV_COLORS[sev],
            "stroke-width": 20,
            "stroke-dasharray": `${dash} ${circ - dash}`,
            "stroke-dashoffset": -offset,
            transform: `rotate(-90 ${cx} ${cy})`,
          })
        );
        offset += dash;
      }
    });
  }

  const centerVal = svgNode("text", {
    x: cx,
    y: cy + 5,
    "text-anchor": "middle",
    fill: "#111827",
    "font-size": "24",
    "font-weight": "700",
  });
  centerVal.textContent = String(total);
  const centerLbl = svgNode("text", {
    x: cx,
    y: cy + 22,
    "text-anchor": "middle",
    fill: "#6b7280",
    "font-size": "10",
  });
  centerLbl.textContent = "FINDINGS";
  el.severityDonut.appendChild(centerVal);
  el.severityDonut.appendChild(centerLbl);

  sevs.forEach((sev) => {
    const btn = createNode("button", "legend-btn");
    btn.type = "button";
    const left = createNode("span", "legend-left");
    const dot = createNode("span", "legend-dot");
    dot.style.backgroundColor = SEV_COLORS[sev];
    left.appendChild(dot);
    left.appendChild(createNode("span", "", sev.charAt(0).toUpperCase() + sev.slice(1)));
    btn.appendChild(left);
    btn.appendChild(createNode("strong", "mono", String(counts[sev] || 0)));
    btn.addEventListener("click", () => {
      state.severityFilter = sev;
      el.findingSevSelect.value = sev;
      if (state.activeScan) renderFindings(state.activeScan.findings || []);
      switchView("findings");
      switchSubtab("list");
    });
    el.severityLegend.appendChild(btn);
  });
}

function populateTrendSeriesSelect(scans) {
  if (!el.trendSeriesSelect || !window.SentinelRiskTrend) return;
  const groups = window.SentinelRiskTrend.groupCompletedTrendSeries(scans);
  const prevVal = el.trendSeriesSelect.value;
  el.trendSeriesSelect.innerHTML = "";

  if (!groups.length) {
    const opt = createNode("option", "", "No completed scan series yet");
    opt.value = "";
    el.trendSeriesSelect.appendChild(opt);
    el.trendSeriesSelect.disabled = true;
    return;
  }

  el.trendSeriesSelect.disabled = false;
  groups.forEach((g) => {
    const opt = createNode(
      "option",
      "",
      `${g.target} · ${g.profile} (${g.points.length} completed)`
    );
    opt.value = g.key;
    el.trendSeriesSelect.appendChild(opt);
  });

  if (prevVal && groups.some((g) => g.key === prevVal)) {
    el.trendSeriesSelect.value = prevVal;
  } else if (state.activeScan && !state.activeScan.is_demo) {
    const activeKey = window.SentinelRiskTrend.makeSeriesKey(
      state.activeScan.target,
      state.activeScan.profile
    );
    el.trendSeriesSelect.value = groups.some((g) => g.key === activeKey) ? activeKey : groups[0].key;
  } else {
    el.trendSeriesSelect.value = groups[0].key;
  }
}

function formatTrendDateLabel(isoStr, multiDay) {
  if (!isoStr) return "—";
  const d = new Date(isoStr);
  if (Number.isNaN(d.getTime())) return isoStr.slice(0, 10);
  if (multiDay) {
    return d.toLocaleDateString(undefined, { month: "short", day: "numeric" });
  }
  return d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
}

function trendPointColor(score) {
  if (score >= 60) return "#D92D20";
  if (score >= 30) return "#C2410C";
  if (score >= 12) return "#B7791F";
  return "#0F766E";
}

function renderRiskTrendChart(scans) {
  if (!el.riskTrendWrap || !window.SentinelRiskTrend) return;
  el.riskTrendWrap.innerHTML = "";
  if (el.trendDeltaPill) el.trendDeltaPill.classList.add("hidden");

  if (state.demoMode) {
    el.riskTrendWrap.appendChild(
      createNode(
        "div",
        "empty-muted",
        "Sample scan is read-only. Risk Score Trend plots only real completed scans with the same target and profile."
      )
    );
    return;
  }

  const groups = window.SentinelRiskTrend.groupCompletedTrendSeries(scans);
  const selectedKey = (el.trendSeriesSelect && el.trendSeriesSelect.value) || (groups[0] && groups[0].key) || "";
  const selectedGroup = groups.find((g) => g.key === selectedKey) || groups[0] || null;
  const points = selectedGroup ? selectedGroup.points : [];

  if (points.length < 2) {
    const msg =
      points.length === 1
        ? `Only 1 completed scan found for ${selectedGroup.target} (${selectedGroup.profile}). Run 1 more completed scan with the same target and profile to plot the trend.`
        : "Run at least 2 completed scans with the same target and profile to plot risk score trends over time.";
    el.riskTrendWrap.appendChild(createNode("div", "empty-muted", msg));
    return;
  }

  const delta = window.SentinelRiskTrend.computeTrendDelta(points);
  if (el.trendDeltaPill && delta !== null) {
    el.trendDeltaPill.classList.remove("hidden");
    if (delta > 0) {
      el.trendDeltaPill.textContent = `+${delta} pts vs first`;
      el.trendDeltaPill.className = "pill pill-danger";
    } else if (delta < 0) {
      el.trendDeltaPill.textContent = `${delta} pts vs first`;
      el.trendDeltaPill.className = "pill pill-success";
    } else {
      el.trendDeltaPill.textContent = "0 pts change";
      el.trendDeltaPill.className = "pill pill-neutral";
    }
  }

  const width = 720;
  const height = 220;
  const padL = 44;
  const padR = 24;
  const padT = 22;
  const padB = 34;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;

  const svg = svgNode("svg", {
    class: "risk-trend-svg",
    viewBox: `0 0 ${width} ${height}`,
    role: "img",
    "aria-label": `Risk score trend for ${selectedGroup.target} (${selectedGroup.profile})`,
  });

  // Y-axis gridlines (0, 25, 50, 75, 100)
  [0, 25, 50, 75, 100].forEach((val) => {
    const y = padT + plotH - (val / 100) * plotH;
    svg.appendChild(
      svgNode("line", {
        x1: padL,
        y1: y,
        x2: width - padR,
        y2: y,
        stroke: val === 0 ? "#C9D3E0" : "#E1E7EF",
        "stroke-width": 1,
        "stroke-dasharray": val === 0 ? "" : "4 3",
      })
    );
    const lbl = svgNode("text", {
      x: padL - 8,
      y: y + 4,
      "text-anchor": "end",
      fill: "#5B6B80",
      "font-size": "10.5",
    });
    lbl.textContent = String(val);
    svg.appendChild(lbl);
  });

  const coords = points.map((pt, idx) => {
    const x = points.length === 1 ? padL + plotW / 2 : padL + (idx / (points.length - 1)) * plotW;
    const y = padT + plotH - (pt.risk_score / 100) * plotH;
    return { x, y, pt };
  });

  // Soft area under curve
  const areaPoints = [
    `${coords[0].x},${padT + plotH}`,
    ...coords.map((c) => `${c.x.toFixed(1)},${c.y.toFixed(1)}`),
    `${coords[coords.length - 1].x},${padT + plotH}`,
  ].join(" ");
  svg.appendChild(
    svgNode("polygon", {
      points: areaPoints,
      fill: "#E3F5F5",
      opacity: "0.75",
    })
  );

  // Trend line
  svg.appendChild(
    svgNode("polyline", {
      fill: "none",
      stroke: "#0F766E",
      "stroke-width": 2.5,
      "stroke-linecap": "round",
      "stroke-linejoin": "round",
      points: coords.map((c) => `${c.x.toFixed(1)},${c.y.toFixed(1)}`).join(" "),
    })
  );

  const firstDay = new Date(points[0].timestamp).toDateString();
  const lastDay = new Date(points[points.length - 1].timestamp).toDateString();
  const multiDay = firstDay !== lastDay;

  coords.forEach((c, idx) => {
    const color = trendPointColor(c.pt.risk_score);
    const dot = svgNode("circle", {
      cx: c.x.toFixed(1),
      cy: c.y.toFixed(1),
      r: 5,
      fill: "#FFFFFF",
      stroke: color,
      "stroke-width": 2.5,
    });
    const tip = svgNode("title");
    const localTime = c.pt.timestamp ? new Date(c.pt.timestamp).toLocaleString() : "—";
    tip.textContent = `${localTime} · Risk ${c.pt.risk_score}/100 (${c.pt.findings_total} findings)`;
    dot.appendChild(tip);
    svg.appendChild(dot);

    // Score annotation above dot (limit clutter if many points)
    if (points.length <= 12 || idx === 0 || idx === points.length - 1 || idx % 2 === 0) {
      const valTxt = svgNode("text", {
        x: c.x.toFixed(1),
        y: Math.max(12, c.y - 9).toFixed(1),
        "text-anchor": "middle",
        fill: "#0F1B2D",
        "font-size": "10",
        "font-weight": "700",
      });
      valTxt.textContent = String(c.pt.risk_score);
      svg.appendChild(valTxt);
    }

    // X-axis date ticks (start, middle, end or all if <= 6)
    const showTick =
      points.length <= 6 ||
      idx === 0 ||
      idx === points.length - 1 ||
      idx === Math.floor(points.length / 2);
    if (showTick) {
      const xLbl = svgNode("text", {
        x: c.x.toFixed(1),
        y: height - 10,
        "text-anchor": idx === 0 ? "start" : idx === points.length - 1 ? "end" : "middle",
        fill: "#5B6B80",
        "font-size": "10",
      });
      xLbl.textContent = formatTrendDateLabel(c.pt.timestamp, multiDay);
      svg.appendChild(xLbl);
    }
  });

  el.riskTrendWrap.appendChild(svg);
}

function renderCategoryBars(findings) {
  el.categoryBars.innerHTML = "";
  if (!findings.length) {
    el.categoryBars.appendChild(createNode("div", "empty-muted", "No findings recorded for this assessment."));
    return;
  }
  const map = {};
  findings.forEach((f) => {
    map[f.category] = (map[f.category] || 0) + 1;
  });
  const entries = Object.entries(map).sort((a, b) => b[1] - a[1]);
  const maxVal = entries[0][1] || 1;
  entries.slice(0, 6).forEach(([cat, cnt]) => {
    const row = createNode("div", "cat-row");
    const head = createNode("div", "cat-row-head");
    head.appendChild(createNode("span", "", cat));
    head.appendChild(createNode("strong", "mono", String(cnt)));
    const track = createNode("div", "cat-track");
    const fill = createNode("div", "cat-fill");
    fill.style.width = `${(cnt / maxVal) * 100}%`;
    track.appendChild(fill);
    row.appendChild(head);
    row.appendChild(track);
    el.categoryBars.appendChild(row);
  });
}

function renderPriorityQueue(findings) {
  el.priorityQueue.innerHTML = "";
  const actionable = findings.filter((f) => f.severity !== "informational").slice(0, 5);
  const items = actionable.length ? actionable : findings.slice(0, 4);
  if (!items.length) {
    el.priorityQueue.appendChild(createNode("div", "empty-muted", "No exposures detected."));
    return;
  }
  items.forEach((f) => {
    const row = createNode("div", "pq-item");
    const left = createNode("div", "pq-left");
    left.appendChild(createNode("span", `badge badge-${f.severity}`, f.severity));
    left.appendChild(createNode("strong", "", f.title));
    left.appendChild(createNode("span", "pill pill-neutral mono", `${f.host_ip}${f.port ? `:${f.port}` : ""}`));
    row.appendChild(left);

    const btn = createNode("button", "btn btn-secondary btn-sm", "Inspect");
    btn.type = "button";
    btn.addEventListener("click", () => {
      state.searchQuery = f.rule_id;
      el.findingSearch.value = f.rule_id;
      if (state.activeScan) renderFindings(state.activeScan.findings || []);
      switchView("findings");
      switchSubtab("list");
    });
    row.appendChild(btn);
    el.priorityQueue.appendChild(row);
  });
}

function renderTopology(devices, targetLabel) {
  el.topologyWrap.innerHTML = "";
  if (!devices.length) {
    el.topologyWrap.appendChild(createNode("div", "empty-muted", "No reachable devices to map."));
    return;
  }

  const width = 820;
  const height = Math.max(280, Math.min(440, 180 + devices.length * 24));
  const svg = svgNode("svg", {
    class: "topology-svg",
    viewBox: `0 0 ${width} ${height}`,
    role: "img",
    "aria-label": "Discovered network topology",
  });
  svg.style.height = `${height}px`;

  const cx = 130;
  const cy = height / 2;

  // Center scanner node
  const hostStartX = 430;
  const hostSpread = Math.min(devices.length, 10);
  const shown = devices.slice(0, 12);

  shown.forEach((dev, idx) => {
    const col = idx < 6 ? 0 : 1;
    const rowIdx = col === 0 ? idx : idx - 6;
    const colCount = col === 0 ? Math.min(6, shown.length) : shown.length - 6;
    const x = hostStartX + col * 210;
    const stepY = height / (colCount + 1);
    const y = stepY * (rowIdx + 1);

    const postureColor = dev.host_risk_score >= 60
      ? SEV_COLORS.critical
      : dev.host_risk_score >= 30
        ? SEV_COLORS.high
        : dev.host_risk_score >= 12
          ? SEV_COLORS.medium
          : dev.host_risk_score > 0
            ? SEV_COLORS.low
            : "#10b981";

    svg.appendChild(
      svgNode("line", {
        x1: cx + 44,
        y1: cy,
        x2: x - 62,
        y2: y,
        stroke: "#cbd5e1",
        "stroke-width": 2,
      })
    );

    const g = svgNode("g", { class: "topo-node" });
    g.appendChild(
      svgNode("rect", {
        x: x - 62,
        y: y - 22,
        width: 174,
        height: 44,
        rx: 9,
        fill: "#ffffff",
        stroke: postureColor,
        "stroke-width": 2,
      })
    );

    const ipTxt = svgNode("text", {
      x: x - 50,
      y: y - 3,
      fill: "#111827",
      "font-size": 12,
      "font-weight": "700",
      "font-family": "Consolas, monospace",
    });
    ipTxt.textContent = dev.ip;

    const subTxt = svgNode("text", {
      x: x - 50,
      y: y + 13,
      fill: "#4b5563",
      "font-size": 10.5,
    });
    const labelName = dev.hostname || dev.vendor || dev.os_guess || "Host";
    subTxt.textContent = `${labelName.slice(0, 18)} · ${dev.ports.length} port(s)`;

    g.appendChild(ipTxt);
    g.appendChild(subTxt);
    g.addEventListener("click", () => {
      const targetEl = document.getElementById(`device-card-${dev.ip}`);
      if (targetEl) targetEl.scrollIntoView({ behavior: "smooth", block: "center" });
    });
    svg.appendChild(g);
  });

  // Scanner Hub
  svg.appendChild(
    svgNode("circle", {
      cx,
      cy,
      r: 44,
      fill: "#ffffff",
      stroke: "#0f766e",
      "stroke-width": 2.5,
    })
  );
  const hubTitle = svgNode("text", {
    x: cx,
    y: cy - 3,
    "text-anchor": "middle",
    fill: "#111827",
    "font-size": 11,
    "font-weight": "700",
  });
  hubTitle.textContent = "SCANNER";
  const hubSub = svgNode("text", {
    x: cx,
    y: cy + 12,
    "text-anchor": "middle",
    fill: "#4b5563",
    "font-size": 9.5,
  });
  hubSub.textContent = `${devices.length} Host(s)`;
  svg.appendChild(hubTitle);
  svg.appendChild(hubSub);

  el.topologyWrap.appendChild(svg);
  if (devices.length > shown.length) {
    el.topologyWrap.appendChild(
      createNode("div", "empty-muted", `Showing first ${shown.length} of ${devices.length} hosts in map.`)
    );
  }
}

function renderDevices(devices) {
  el.devicesContainer.innerHTML = "";
  if (!devices.length) {
    el.devicesContainer.appendChild(createNode("div", "panel empty-state", "No reachable devices recorded."));
    return;
  }

  devices.forEach((dev) => {
    const card = createNode("div", "device-card");
    card.id = `device-card-${dev.ip}`;

    const head = createNode("div", "device-head");
    const titleWrap = createNode("div");
    titleWrap.appendChild(createNode("strong", "mono", dev.ip));
    if (dev.hostname) titleWrap.appendChild(createNode("span", "panel-hint", ` · ${dev.hostname}`));

    const badges = createNode("div", "finding-tags");
    badges.appendChild(createNode("span", "pill pill-accent", dev.status));
    if (dev.os_guess) badges.appendChild(createNode("span", "pill pill-neutral", dev.os_guess));
    if (dev.vendor) badges.appendChild(createNode("span", "pill pill-neutral", dev.vendor));
    if (dev.mac) badges.appendChild(createNode("span", "pill pill-neutral mono", dev.mac));
    if (dev.latency_ms !== null && dev.latency_ms !== undefined) {
      badges.appendChild(createNode("span", "pill pill-neutral", `${dev.latency_ms} ms`));
    }
    const sc = dev.port_state_counts || {};
    badges.appendChild(
      createNode("span", "pill pill-neutral", `TCP: ${sc.open ?? dev.ports.length} open · ${sc.closed ?? 0} closed · ${sc.filtered ?? 0} filtered`)
    );
    badges.appendChild(
      createNode("span", "pill pill-success", `Risk: ${dev.host_risk_score ?? 0}/100 (${dev.host_posture || "Minimal"})`)
    );

    head.appendChild(titleWrap);
    head.appendChild(badges);
    card.appendChild(head);

    if (!dev.ports || !dev.ports.length) {
      card.appendChild(createNode("div", "empty-muted", "No open TCP ports detected in selected profile."));
    } else {
      const wrap = createNode("div", "table-scroll");
      const table = createNode("table", "data-table");
      const thead = createNode("thead");
      const hr = createNode("tr");
      ["Port", "Service", "Version", "Banner / HTTP / TLS / Protocol Evidence"].forEach((col) => {
        hr.appendChild(createNode("th", "", col));
      });
      thead.appendChild(hr);
      table.appendChild(thead);

      const tbody = createNode("tbody");
      dev.ports.forEach((p) => {
        const tr = createNode("tr");
        tr.appendChild(createNode("td", "mono", `${p.port}/${p.protocol}`));
        tr.appendChild(createNode("td", "", p.service));
        tr.appendChild(createNode("td", "mono", p.version || "—"));

        const obsParts = [];
        if (p.banner) obsParts.push(p.banner);
        if (p.http_info) {
          const methods = (p.http_info.allowed_methods || []).join(",");
          obsParts.push(
            `HTTP ${p.http_info.status_code} (${p.http_info.scheme})` +
              (p.http_info.redirects_to_https ? " -> HTTPS" : "") +
              (methods ? ` [Allow: ${methods}]` : "")
          );
        }
        if (p.tls_info) {
          const exp = p.tls_info.days_until_expiry !== null && p.tls_info.days_until_expiry !== undefined
            ? `, exp ${p.tls_info.days_until_expiry}d`
            : "";
          obsParts.push(
            `TLS ${p.tls_info.protocol_version || "?"} ${p.tls_info.cipher || ""} (${p.tls_info.verified ? "trusted" : "untrusted"}${exp})`
          );
        }
        tr.appendChild(createNode("td", "mono", obsParts.join(" | ") || "—"));
        tbody.appendChild(tr);
      });
      table.appendChild(tbody);
      wrap.appendChild(table);
      card.appendChild(wrap);
    }
    el.devicesContainer.appendChild(card);
  });
}

function populateCategorySelect(findings) {
  const prev = el.findingCatSelect.value;
  const cats = Array.from(new Set(findings.map((f) => f.category))).sort();
  el.findingCatSelect.innerHTML = "";
  const allOpt = createNode("option", "", "All Categories");
  allOpt.value = "all";
  el.findingCatSelect.appendChild(allOpt);
  cats.forEach((c) => {
    const opt = createNode("option", "", c);
    opt.value = c;
    el.findingCatSelect.appendChild(opt);
  });
  el.findingCatSelect.value = cats.includes(prev) ? prev : "all";
  state.categoryFilter = el.findingCatSelect.value;
}

function renderFindings(findings) {
  el.findingsContainer.innerHTML = "";
  const query = state.searchQuery.trim().toLowerCase();
  const sevFilter = state.severityFilter;
  const catFilter = state.categoryFilter;

  const filtered = findings.filter((f) => {
    if (sevFilter !== "all" && f.severity !== sevFilter) return false;
    if (catFilter !== "all" && f.category !== catFilter) return false;
    if (!query) return true;
    const hay = `${f.title} ${f.rule_id} ${f.host_ip} ${f.port || ""} ${f.service} ${f.category} ${f.evidence} ${f.remediation}`.toLowerCase();
    return hay.includes(query);
  });

  if (!filtered.length) {
    el.findingsContainer.appendChild(
      createNode("div", "empty-state", findings.length ? "No findings match the active filters." : "No findings recorded.")
    );
    return;
  }

  filtered.forEach((f) => {
    const card = createNode("article", `finding-card sev-border-${f.severity}`);
    const top = createNode("div", "finding-top");
    const tags = createNode("div", "finding-tags");
    tags.appendChild(createNode("span", `badge badge-${f.severity}`, f.severity));
    tags.appendChild(createNode("span", "pill pill-neutral mono", f.rule_id));
    tags.appendChild(createNode("span", "pill pill-neutral", f.category));

    const targetLabel = `${f.host_ip}${f.port ? `:${f.port}/${f.protocol}` : ""} (${f.service})`;
    top.appendChild(tags);
    top.appendChild(createNode("span", "finding-target mono", targetLabel));
    card.appendChild(top);

    card.appendChild(createNode("h3", "finding-title", f.title));
    card.appendChild(createNode("p", "finding-desc", f.description));

    const split = createNode("div", "detail-split");
    const evPanel = createNode("div", "detail-panel");
    evPanel.appendChild(createNode("div", "detail-panel-title", "Supporting Evidence"));
    evPanel.appendChild(createNode("pre", "evidence-pre", f.evidence));

    const remPanel = createNode("div", "detail-panel");
    remPanel.appendChild(createNode("div", "detail-panel-title", "Recommended Remediation"));
    remPanel.appendChild(createNode("div", "", f.remediation));

    split.appendChild(evPanel);
    split.appendChild(remPanel);
    card.appendChild(split);

    if (f.context_note) {
      card.appendChild(createNode("p", "context-line", `Context: ${f.context_note}`));
    }
    el.findingsContainer.appendChild(card);
  });
}

function renderCheckMatrix(matrix) {
  el.matrixSummary.innerHTML = "";
  el.matrixTbody.innerHTML = "";
  if (!matrix.length) {
    const tr = createNode("tr");
    const td = createNode("td", "empty-muted", "No audit checks recorded yet.");
    td.colSpan = 5;
    tr.appendChild(td);
    el.matrixTbody.appendChild(tr);
    return;
  }

  const counts = { pass: 0, warn: 0, fail: 0, info: 0 };
  matrix.forEach((m) => {
    counts[m.status] = (counts[m.status] || 0) + 1;
  });

  [
    ["pass", "Passed"],
    ["warn", "Warnings"],
    ["fail", "Failed"],
    ["info", "Informational"],
  ].forEach(([st, lbl]) => {
    el.matrixSummary.appendChild(createNode("span", `badge badge-${st}`, `${lbl}: ${counts[st] || 0}`));
  });

  matrix.forEach((m) => {
    const tr = createNode("tr");
    const stTd = createNode("td");
    stTd.appendChild(createNode("span", `badge badge-${m.status}`, m.status));
    tr.appendChild(stTd);
    tr.appendChild(createNode("td", "", m.check_name));
    tr.appendChild(createNode("td", "", m.category));
    tr.appendChild(createNode("td", "mono", `${m.host_ip}${m.port ? `:${m.port}` : ""}`));
    tr.appendChild(createNode("td", "mono", m.detail || "—"));
    el.matrixTbody.appendChild(tr);
  });
}

async function runComparison() {
  const baseId = el.compareBaseSelect.value;
  const targetId = el.compareTargetSelect.value;
  if (!baseId || !targetId) {
    el.compareResults.innerHTML = "";
    const msg = el.compareBaseSelect.options.length < 2
      ? "Run at least two completed assessments before comparing changes."
      : "Select both a Baseline and Target assessment above to compare.";
    el.compareResults.appendChild(createNode("div", "empty-muted", msg));
    return;
  }
  try {
    const data = await fetchJson(
      `/api/scans/compare?base=${encodeURIComponent(baseId)}&target=${encodeURIComponent(targetId)}`
    );
    const c = data.comparison;
    el.compareResults.innerHTML = "";

    const grid = createNode("div", "compare-grid");
    const deltaSign = c.risk_score_delta > 0 ? `+${c.risk_score_delta}` : String(c.risk_score_delta);
    [
      ["Risk Score Delta", deltaSign],
      ["Newly Opened Ports", String(c.opened_ports.length)],
      ["New Findings", String(c.new_findings.length)],
      ["Resolved Findings", String(c.resolved_findings.length)],
    ].forEach(([lbl, val]) => {
      const k = createNode("div", "detail-panel");
      k.appendChild(createNode("div", "detail-panel-title", lbl));
      k.appendChild(createNode("div", "kpi-value", val));
      grid.appendChild(k);
    });
    el.compareResults.appendChild(grid);

    const detail = createNode("div", "detail-split");
    const left = createNode("div", "detail-panel");
    left.appendChild(createNode("div", "detail-panel-title", "New Findings & Opened Ports"));
    if (!c.new_findings.length && !c.opened_ports.length) {
      left.appendChild(createNode("div", "panel-hint", "No new exposures introduced."));
    } else {
      c.opened_ports.forEach((p) => {
        left.appendChild(createNode("div", "mono", `+ Port ${p.ip}:${p.port} (${p.service})`));
      });
      c.new_findings.forEach((f) => {
        left.appendChild(createNode("div", "", `[${f.severity.toUpperCase()}] ${f.title} (${f.host_ip})`));
      });
    }

    const right = createNode("div", "detail-panel");
    right.appendChild(createNode("div", "detail-panel-title", "Resolved Findings & Closed Ports"));
    if (!c.resolved_findings.length && !c.closed_ports.length) {
      right.appendChild(createNode("div", "panel-hint", "No findings or ports resolved between selected scans."));
    } else {
      c.closed_ports.forEach((p) => {
        right.appendChild(createNode("div", "mono", `- Port ${p.ip}:${p.port} (${p.service})`));
      });
      c.resolved_findings.forEach((f) => {
        right.appendChild(createNode("div", "", `[RESOLVED] ${f.title} (${f.host_ip})`));
      });
    }

    detail.appendChild(left);
    detail.appendChild(right);
    el.compareResults.appendChild(detail);
  } catch (err) {
    el.compareResults.innerHTML = "";
    el.compareResults.appendChild(createNode("div", "error-box", err.message));
  }
}

function formatLocalTime(isoStr) {
  if (!isoStr) return "—";
  const d = new Date(isoStr);
  if (Number.isNaN(d.getTime())) return String(isoStr);
  return d.toLocaleString();
}

const WEEKDAY_NAMES = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

function convertLocalScheduleToUtc(freq, localTimeStr, localDayVal) {
  const parts = String(localTimeStr || "02:00").split(":");
  const lh = Math.max(0, Math.min(23, Number(parts[0]) || 0));
  const lm = Math.max(0, Math.min(59, Number(parts[1]) || 0));
  const now = new Date();
  const baseDay = Number(localDayVal);
  const targetLocalDow = Number.isInteger(baseDay) ? baseDay : now.getDay();
  const diffDays = (targetLocalDow - now.getDay() + 7) % 7;
  const localRef = new Date(
    now.getFullYear(),
    now.getMonth(),
    now.getDate() + diffDays,
    lh,
    lm,
    0,
    0
  );
  const utcH = String(localRef.getUTCHours()).padStart(2, "0");
  const utcM = String(localRef.getUTCMinutes()).padStart(2, "0");
  return {
    time_utc: `${utcH}:${utcM}`,
    day_of_week: freq === "weekly" ? localRef.getUTCDay() : null,
  };
}

function formatUtcScheduleInLocal(sched) {
  const parts = String(sched.time_utc || "00:00").split(":");
  const uh = Number(parts[0]) || 0;
  const um = Number(parts[1]) || 0;
  const now = new Date();
  let ref;
  if (sched.frequency === "weekly" && Number.isInteger(sched.day_of_week)) {
    const diff = (sched.day_of_week - now.getUTCDay() + 7) % 7;
    ref = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + diff, uh, um, 0));
    const localTime = ref.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    return `Weekly · ${WEEKDAY_NAMES[ref.getDay()]} ${localTime} (UTC ${sched.time_utc})`;
  }
  ref = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate(), uh, um, 0));
  const localTime = ref.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  return `Daily · ${localTime} (UTC ${sched.time_utc})`;
}

function updateSchedUtcPreview() {
  if (!el.schedUtcPreview || !el.schedFreqSelect || !el.schedTimeInput) return;
  const freq = el.schedFreqSelect.value;
  const conv = convertLocalScheduleToUtc(
    freq,
    el.schedTimeInput.value,
    el.schedDaySelect ? el.schedDaySelect.value : 0
  );
  const utcDayLabel =
    freq === "weekly" && conv.day_of_week !== null ? ` (${WEEKDAY_NAMES[conv.day_of_week]} UTC)` : " UTC";
  el.schedUtcPreview.textContent = `Stored in Postgres as: ${freq.toUpperCase()} ${conv.time_utc}${utcDayLabel}`;
}

function updateScheduleRoleAccess(authInfo) {
  const isAdmin = (authInfo && authInfo.role) === "admin";
  if (el.scheduleRoleNote) {
    el.scheduleRoleNote.classList.toggle("hidden", isAdmin);
    if (!isAdmin) {
      el.scheduleRoleNote.textContent = "Admin role required to create, pause, or delete scan schedules.";
    }
  }
  if (el.createScheduleBtn) el.createScheduleBtn.disabled = !isAdmin;
}

function populateScheduleAgentSelect(agents) {
  if (!el.schedAgentSelect) return;
  const prev = el.schedAgentSelect.value;
  el.schedAgentSelect.innerHTML = "";
  if (!agents.length) {
    const opt = createNode("option", "", "No LAN agent enrolled");
    opt.value = "";
    el.schedAgentSelect.appendChild(opt);
    return;
  }
  agents.forEach((a) => {
    const opt = createNode("option", "", `${a.name} (${a.online ? "ONLINE" : "OFFLINE"})`);
    opt.value = a.agent_id;
    el.schedAgentSelect.appendChild(opt);
  });
  if (prev && agents.some((a) => a.agent_id === prev)) {
    el.schedAgentSelect.value = prev;
  } else {
    el.schedAgentSelect.value = (agents.find((a) => a.online) || agents[0]).agent_id;
  }
}

async function loadSchedules() {
  if (!el.schedulesTbody) return;
  try {
    const data = await fetchJson("/api/schedules");
    renderSchedulesTable(data.schedules || []);
  } catch (err) {
    console.error("Failed to load schedules:", err);
  }
}

function renderSchedulesTable(schedules) {
  if (!el.schedulesTbody) return;
  el.schedulesTbody.innerHTML = "";
  if (!schedules.length) {
    const tr = createNode("tr");
    const td = createNode("td", "empty-muted", "No scheduled scans configured yet.");
    td.colSpan = 7;
    tr.appendChild(td);
    el.schedulesTbody.appendChild(tr);
    return;
  }
  const isAdmin = state.authInfo?.role === "admin";
  schedules.forEach((s) => {
    const tr = createNode("tr");

    const nameTd = createNode("td");
    nameTd.appendChild(createNode("strong", "", s.name));
    nameTd.appendChild(createNode("div", "field-help mono", `${s.target} · ${s.profile}`));
    tr.appendChild(nameTd);

    tr.appendChild(createNode("td", "", s.agent_name || s.agent_id));
    tr.appendChild(createNode("td", "mono", formatUtcScheduleInLocal(s)));

    const confTd = createNode("td");
    confTd.appendChild(createNode("div", "mono", s.confirmed_by || "—"));
    confTd.appendChild(createNode("div", "field-help", formatLocalTime(s.confirmed_at)));
    tr.appendChild(confTd);

    const nextTd = createNode("td");
    nextTd.appendChild(createNode("span", `badge ${s.paused ? "badge-informational" : "badge-pass"}`, s.paused ? "PAUSED" : "ACTIVE"));
    nextTd.appendChild(createNode("div", "field-help mono", s.paused ? "Paused" : formatLocalTime(s.next_run_at)));
    tr.appendChild(nextTd);

    const lastTd = createNode("td");
    lastTd.appendChild(createNode("div", "mono", s.last_run_status || "never"));
    if (s.last_run_at) {
      lastTd.appendChild(createNode("div", "field-help", formatLocalTime(s.last_run_at)));
    }
    if (s.last_error) {
      lastTd.appendChild(createNode("div", "field-help", s.last_error));
    }
    tr.appendChild(lastTd);

    const actTd = createNode("td");
    const wrap = createNode("div", "btn-row");
    const toggleBtn = createNode("button", "btn btn-secondary btn-sm", s.paused ? "Resume" : "Pause");
    toggleBtn.type = "button";
    toggleBtn.disabled = !isAdmin;
    toggleBtn.addEventListener("click", async () => {
      try {
        await fetchJson(`/api/schedules/${encodeURIComponent(s.schedule_id)}`, {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ paused: !s.paused }),
        });
        await loadSchedules();
      } catch (err) {
        if (el.scheduleMsg) {
          el.scheduleMsg.className = "error-box";
          el.scheduleMsg.textContent = err.message;
        }
      }
    });

    const delBtn = createNode("button", "btn btn-outline btn-sm", "Delete");
    delBtn.type = "button";
    delBtn.disabled = !isAdmin;
    delBtn.addEventListener("click", async () => {
      try {
        await fetchJson(`/api/schedules/${encodeURIComponent(s.schedule_id)}`, { method: "DELETE" });
        await loadSchedules();
      } catch (err) {
        if (el.scheduleMsg) {
          el.scheduleMsg.className = "error-box";
          el.scheduleMsg.textContent = err.message;
        }
      }
    });

    wrap.appendChild(toggleBtn);
    wrap.appendChild(delBtn);
    actTd.appendChild(wrap);
    tr.appendChild(actTd);
    el.schedulesTbody.appendChild(tr);
  });
}

async function loadAlerts() {
  if (!el.alertsContainer) return;
  try {
    const data = await fetchJson("/api/alerts");
    renderAlerts(data.alerts || [], data.unread_count || 0);
  } catch (err) {
    console.error("Failed to load alerts:", err);
  }
}

function renderAlerts(alertList, unreadCount) {
  if (el.navBadgeAlerts) {
    el.navBadgeAlerts.textContent = String(unreadCount);
  }
  if (el.alertsTopBanner) {
    const showBanner = unreadCount > 0 && !state.demoMode;
    el.alertsTopBanner.classList.toggle("hidden", !showBanner);
    if (showBanner) {
      const top = alertList.find((a) => !a.acknowledged) || alertList[0];
      if (el.alertsBannerTitle) {
        el.alertsBannerTitle.textContent = `${unreadCount} unread alert(s)`;
      }
      if (el.alertsBannerSub && top) {
        el.alertsBannerSub.textContent = `${top.title} (${formatLocalTime(top.created_at)})`;
      }
    }
  }

  if (!el.alertsContainer) return;
  el.alertsContainer.innerHTML = "";
  if (!alertList.length) {
    el.alertsContainer.appendChild(createNode("div", "empty-muted", "No schedule or delta alerts recorded yet."));
    return;
  }

  alertList.forEach((a) => {
    const sevCls = a.severity === "critical" || a.severity === "high" || a.severity === "medium" ? a.severity : "info";
    const card = createNode("div", `alert-card sev-${sevCls}${a.acknowledged ? "" : " unread"}`);
    const body = createNode("div", "alert-card-body");

    const meta = createNode("div", "alert-card-meta");
    meta.appendChild(createNode("span", `badge badge-${sevCls === "info" ? "informational" : sevCls}`, a.severity));
    meta.appendChild(createNode("span", "pill pill-neutral mono", a.alert_type));
    if (a.target) meta.appendChild(createNode("span", "pill pill-accent mono", a.target));
    meta.appendChild(createNode("span", "field-help", formatLocalTime(a.created_at)));

    body.appendChild(meta);
    body.appendChild(createNode("div", "alert-card-title", a.title));
    body.appendChild(createNode("div", "alert-card-msg", a.message));
    card.appendChild(body);

    const actions = createNode("div", "btn-row");
    if (a.scan_id) {
      const openBtn = createNode("button", "btn btn-secondary btn-sm", "Open Scan");
      openBtn.type = "button";
      openBtn.addEventListener("click", async () => {
        await selectScan(a.scan_id);
        switchView("findings");
      });
      actions.appendChild(openBtn);
    }
    if (!a.acknowledged) {
      const ackBtn = createNode("button", "btn btn-outline btn-sm", "Acknowledge");
      ackBtn.type = "button";
      ackBtn.addEventListener("click", async () => {
        await fetchJson("/api/alerts", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ alert_id: a.alert_id }),
        });
        await loadAlerts();
      });
      actions.appendChild(ackBtn);
    }
    card.appendChild(actions);
    el.alertsContainer.appendChild(card);
  });
}

if (el.schedFreqSelect) {
  el.schedFreqSelect.addEventListener("change", () => {
    const isWeekly = el.schedFreqSelect.value === "weekly";
    if (el.schedDayGroup) el.schedDayGroup.classList.toggle("hidden", !isWeekly);
    updateSchedUtcPreview();
  });
}
if (el.schedProfileSelect) {
  el.schedProfileSelect.addEventListener("change", () => {
    if (el.schedCustomPortsGroup) {
      el.schedCustomPortsGroup.classList.toggle("hidden", el.schedProfileSelect.value !== "custom");
    }
  });
}
if (el.schedTimeInput) el.schedTimeInput.addEventListener("input", updateSchedUtcPreview);
if (el.schedDaySelect) el.schedDaySelect.addEventListener("change", updateSchedUtcPreview);
updateSchedUtcPreview();

if (el.scheduleForm) {
  el.scheduleForm.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    if (el.scheduleMsg) el.scheduleMsg.className = "hidden";
    const freq = el.schedFreqSelect.value;
    const conv = convertLocalScheduleToUtc(
      freq,
      el.schedTimeInput.value,
      el.schedDaySelect ? el.schedDaySelect.value : 0
    );
    const payload = {
      name: el.schedNameInput.value.trim(),
      agent_id: el.schedAgentSelect.value,
      target: el.schedTargetInput.value.trim(),
      profile: el.schedProfileSelect.value,
      custom_ports: el.schedCustomPortsInput ? el.schedCustomPortsInput.value.trim() : "",
      frequency: freq,
      time_utc: conv.time_utc,
      day_of_week: conv.day_of_week,
      authorized_owner: el.schedOwnerInput.value.trim(),
      use_nmap: Boolean(el.schedNmapCheckbox?.checked),
      authorization_confirmed: Boolean(el.schedAuthCheckbox?.checked),
    };
    try {
      await fetchJson("/api/schedules", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      el.schedNameInput.value = "";
      el.schedTargetInput.value = "";
      if (el.schedAuthCheckbox) el.schedAuthCheckbox.checked = false;
      if (el.scheduleMsg) {
        el.scheduleMsg.className = "success-box";
        el.scheduleMsg.textContent = "Schedule saved (times stored in UTC).";
      }
      await loadSchedules();
    } catch (err) {
      if (el.scheduleMsg) {
        el.scheduleMsg.className = "error-box";
        el.scheduleMsg.textContent = err.message;
      }
    }
  });
}

if (el.refreshSchedulesBtn) el.refreshSchedulesBtn.addEventListener("click", () => loadSchedules());
if (el.refreshAlertsBtn) el.refreshAlertsBtn.addEventListener("click", () => loadAlerts());
if (el.openAlertsViewBtn) {
  el.openAlertsViewBtn.addEventListener("click", () => switchView("schedules"));
}
const ackAllHandler = async () => {
  await fetchJson("/api/alerts", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ action: "acknowledge_all" }),
  }).catch(() => ({}));
  await loadAlerts();
};
if (el.ackAllAlertsBtn) el.ackAllAlertsBtn.addEventListener("click", ackAllHandler);
if (el.ackAllBannerBtn) el.ackAllBannerBtn.addEventListener("click", ackAllHandler);

// Navigation & UI Event Wiring
document.querySelectorAll(".nav-item").forEach((btn) => {
  btn.addEventListener("click", () => {
    switchView(btn.dataset.view);
    if (el.navRail) el.navRail.classList.remove("mobile-open");
  });
});

if (el.mobileMenuBtn && el.navRail) {
  el.mobileMenuBtn.addEventListener("click", () => {
    el.navRail.classList.toggle("mobile-open");
  });
}

if (el.logoutBtn) {
  el.logoutBtn.addEventListener("click", async () => {
    localStorage.removeItem("ss_session_token");
    sessionStorage.removeItem("ss_session_token");
    await fetchJson("/api/auth/logout", { method: "POST" }).catch(() => ({}));
    window.location.href = "/login";
  });
}

document.querySelectorAll(".pw-toggle-btn[data-toggle-target]").forEach((btn) => {
  btn.addEventListener("click", () => {
    const target = document.getElementById(btn.dataset.toggleTarget);
    if (!target) return;
    const showing = target.type === "text";
    target.type = showing ? "password" : "text";
    btn.textContent = showing ? "Show" : "Hide";
  });
});

if (el.changePwForm) {
  el.changePwForm.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    el.cpMsg.className = "hidden";
    if (el.cpNewPw.value !== el.cpConfirmPw.value) {
      el.cpMsg.className = "error-box";
      el.cpMsg.textContent = "New password and confirmation do not match.";
      return;
    }
    try {
      await fetchJson("/api/users/change-password", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          current_password: el.cpCurrentPw.value,
          new_password: el.cpNewPw.value,
        }),
      });
      el.cpCurrentPw.value = "";
      el.cpNewPw.value = "";
      el.cpConfirmPw.value = "";
      el.cpMsg.className = "success-box";
      el.cpMsg.textContent = "Password updated.";
    } catch (err) {
      el.cpMsg.className = "error-box";
      el.cpMsg.textContent = err.message;
    }
  });
}

if (el.scannerNodeSelect) {
  el.scannerNodeSelect.addEventListener("change", () => updateSelectedNodeHints());
}

if (el.refreshAgentsBtn) {
  el.refreshAgentsBtn.addEventListener("click", () => loadAgents());
}

if (el.agentEnrollForm) {
  el.agentEnrollForm.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    el.agentError.classList.add("hidden");
    el.agentEnrollResult.classList.add("hidden");
    try {
      const res = await fetchJson("/api/agents", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name: el.agentNameInput.value.trim() }),
      });
      const ag = res.agent;
      el.agentNameInput.value = "";
      const baseArgs = `agent.py --server ${window.location.origin} --agent-id ${ag.agent_id} --token ${ag.token}`;
      el.agentCliCmd.textContent = `python ${baseArgs}`;
      if (el.agentCliPosixCmd) {
        el.agentCliPosixCmd.textContent = `python3 ${baseArgs}`;
      }
      el.agentEnrollResult.classList.remove("hidden");
      await loadAgents();
    } catch (err) {
      el.agentError.textContent = err.message;
      el.agentError.classList.remove("hidden");
    }
  });
}

function wireCopyBtn(btn, sourceEl) {
  if (!btn || !sourceEl) return;
  btn.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(sourceEl.textContent || "");
      btn.textContent = "Copied";
      setTimeout(() => { btn.textContent = "Copy"; }, 1500);
    } catch {
      btn.textContent = "Select & Ctrl+C";
    }
  });
}

wireCopyBtn(el.copyAgentCmdBtn, el.agentCliCmd);
wireCopyBtn(el.copyAgentPosixBtn, el.agentCliPosixCmd);

if (el.createUserForm) {
  el.createUserForm.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    el.userMsg.className = "hidden";
    try {
      await fetchJson("/api/users", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username: el.newUserName.value.trim(),
          role: el.newUserRole.value,
          password: el.newUserPassword.value,
        }),
      });
      el.newUserName.value = "";
      el.newUserPassword.value = "";
      el.userMsg.className = "success-box";
      el.userMsg.textContent = "User account created.";
      await loadUsers();
    } catch (err) {
      el.userMsg.className = "error-box";
      el.userMsg.textContent = err.message;
    }
  });
}

document.querySelectorAll(".subtab-btn").forEach((btn) => {
  btn.addEventListener("click", () => switchSubtab(btn.dataset.subtab));
});

document.querySelectorAll(".preset-card").forEach((card) => {
  card.addEventListener("click", () => {
    const kind = card.dataset.preset;
    const selectedId = el.scannerNodeSelect?.value;
    const agent = (state.agents || []).find((a) => a.agent_id === selectedId)
      || (state.agents || []).find((a) => a.online)
      || (state.agents || [])[0]
      || {};
    if (kind === "localhost") {
      el.targetInput.value = "127.0.0.1";
      el.profileSelect.value = "standard";
      el.customPortsGroup.classList.add("hidden");
    } else if (kind === "lan-ip") {
      el.targetInput.value = agent.local_ip || "127.0.0.1";
      el.profileSelect.value = "comprehensive";
      el.customPortsGroup.classList.add("hidden");
    } else if (kind === "subnet") {
      el.targetInput.value = agent.local_cidr || "192.168.1.0/24";
      el.profileSelect.value = "quick";
      el.customPortsGroup.classList.add("hidden");
    } else if (kind === "web-custom") {
      el.targetInput.value = agent.local_ip || "127.0.0.1";
      el.profileSelect.value = "custom";
      el.customPortsGroup.classList.remove("hidden");
      el.customPortsInput.value = "80, 443, 3000, 5000, 5050, 8000, 8080, 8443";
    }
    switchView("scan");
  });
});

el.viewAllFindingsBtn.addEventListener("click", () => {
  switchView("findings");
  switchSubtab("list");
});

el.profileSelect.addEventListener("change", () => {
  el.customPortsGroup.classList.toggle("hidden", el.profileSelect.value !== "custom");
});

el.scanForm.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  showFormError("");

  const payload = {
    agent_id: el.scannerNodeSelect.value,
    target: el.targetInput.value.trim(),
    profile: el.profileSelect.value,
    custom_ports: el.customPortsInput.value.trim(),
    authorized_owner: el.ownerInput.value.trim(),
    use_nmap: el.nmapCheckbox.checked,
    authorization_confirmed: el.authConfirmCheckbox.checked,
  };

  try {
    state.demoMode = false;
    setDemoBannerVisible(false);
    const data = await fetchJson("/api/scans", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    state.activeScanId = data.scan.scan_id;
    renderScan(data.scan);
    startPolling(data.scan.scan_id);
    await loadHistory();
  } catch (err) {
    showFormError(err.message);
  }
});

el.cancelScanBtn.addEventListener("click", async () => {
  if (!state.activeScanId) return;
  try {
    await fetchJson(`/api/scans/${encodeURIComponent(state.activeScanId)}/cancel`, { method: "POST" });
    await selectScan(state.activeScanId);
    await loadHistory();
  } catch (err) {
    showFormError(err.message);
  }
});

if (el.trendSeriesSelect) {
  el.trendSeriesSelect.addEventListener("change", () => renderRiskTrendChart(state.history));
}

el.refreshHistoryBtn.addEventListener("click", () => loadHistory());
el.runCompareBtn.addEventListener("click", () => runComparison());

if (el.loadDemoBtn) {
  el.loadDemoBtn.addEventListener("click", () => enterDemoMode());
}
if (el.exitDemoBtn) {
  el.exitDemoBtn.addEventListener("click", () => exitDemoMode());
}

el.exportJsonBtn.addEventListener("click", () => {
  if (state.demoMode || !state.activeScanId) return;
  window.location.href = `/api/scans/${encodeURIComponent(state.activeScanId)}/export/json`;
});
el.exportHtmlBtn.addEventListener("click", () => {
  if (state.demoMode || !state.activeScanId) return;
  window.location.href = `/api/scans/${encodeURIComponent(state.activeScanId)}/export/html`;
});
if (el.exportPdfBtn) {
  el.exportPdfBtn.addEventListener("click", () => {
    if (state.demoMode || !state.activeScanId) return;
    window.location.href = `/api/scans/${encodeURIComponent(state.activeScanId)}/export/pdf`;
  });
}
el.previewHtmlBtn.addEventListener("click", () => {
  if (state.demoMode || !state.activeScanId) return;
  window.open(`/api/scans/${encodeURIComponent(state.activeScanId)}/export/html?inline=1`, "_blank", "noopener");
});

el.findingSearch.addEventListener("input", () => {
  state.searchQuery = el.findingSearch.value;
  if (state.activeScan) renderFindings(state.activeScan.findings || []);
});
el.findingSevSelect.addEventListener("change", () => {
  state.severityFilter = el.findingSevSelect.value;
  if (state.activeScan) renderFindings(state.activeScan.findings || []);
});
el.findingCatSelect.addEventListener("change", () => {
  state.categoryFilter = el.findingCatSelect.value;
  if (state.activeScan) renderFindings(state.activeScan.findings || []);
});

// Initialize
loadCloudBootstrap();

// VirusTotal & Ollama Guidance Handlers
if (el.vtLookupForm) {
  el.vtLookupForm.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    el.vtError.classList.add("hidden");
    el.vtLookupBtn.disabled = true;
    el.vtLookupBtn.textContent = "Checking...";
    try {
      const data = await fetchJson("/api/threat-intel/lookup", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ indicator: el.vtIndicatorInput.value.trim() }),
      });
      renderVtResult(data.result);
    } catch (err) {
      el.vtError.textContent = err.message;
      el.vtError.classList.remove("hidden");
    } finally {
      el.vtLookupBtn.disabled = false;
      el.vtLookupBtn.textContent = "Check Threat Intel";
    }
  });
}

if (el.vtFileInput) {
  el.vtFileInput.addEventListener("change", async () => {
    const file = el.vtFileInput.files?.[0];
    if (!file) return;
    el.vtError.classList.add("hidden");
    try {
      const buf = await file.arrayBuffer();
      const digest = await crypto.subtle.digest("SHA-256", buf);
      const hex = Array.from(new Uint8Array(digest))
        .map((b) => b.toString(16).padStart(2, "0"))
        .join("");
      el.vtIndicatorInput.value = hex;
      el.vtLookupForm.dispatchEvent(new Event("submit"));
    } catch (err) {
      el.vtError.textContent = `Could not compute file hash: ${err.message}`;
      el.vtError.classList.remove("hidden");
    } finally {
      el.vtFileInput.value = "";
    }
  });
}

if (el.vtEnrichScanBtn) {
  el.vtEnrichScanBtn.addEventListener("click", async () => {
    el.vtError.classList.add("hidden");
    if (state.demoMode) {
      el.vtError.textContent = "External Threat Intel enrichment is disabled in Demo Mode.";
      el.vtError.classList.remove("hidden");
      return;
    }
    if (!state.activeScanId) {
      el.vtError.textContent = "Load or run an assessment first to inspect its external IOCs.";
      el.vtError.classList.remove("hidden");
      return;
    }
    el.vtEnrichScanBtn.disabled = true;
    el.vtEnrichScanBtn.textContent = "Scanning IOCs...";
    try {
      const data = await fetchJson(`/api/scans/${encodeURIComponent(state.activeScanId)}/virustotal-enrich`, {
        method: "POST",
      });
      if (data.scan) renderScan(data.scan);
      if (data.results && data.results.length) {
        renderVtResult(data.results[0]);
      } else {
        el.vtResultBox.innerHTML = "";
        el.vtResultBox.appendChild(
          createNode("div", "empty-muted", data.message || "No external public domains or URLs found in the active scan.")
        );
      }
    } catch (err) {
      el.vtError.textContent = err.message;
      el.vtError.classList.remove("hidden");
    } finally {
      el.vtEnrichScanBtn.disabled = false;
      el.vtEnrichScanBtn.textContent = "Scan Active Assessment IOCs";
    }
  });
}

if (el.integrationsSettingsForm) {
  el.integrationsSettingsForm.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    el.integrationsMsg.className = "hidden";
    const payload = {
      ai_model: el.ollamaModelSelect.value,
    };
    try {
      await fetchJson("/api/integrations/settings", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      el.integrationsMsg.className = "success-box";
      el.integrationsMsg.textContent = "AI model preference saved.";
      await loadIntegrationsStatus();
    } catch (err) {
      el.integrationsMsg.className = "error-box";
      el.integrationsMsg.textContent = err.message;
    }
  });
}

if (el.refreshIntegrationsBtn) {
  el.refreshIntegrationsBtn.addEventListener("click", () => loadIntegrationsStatus());
}

function toggleChatDrawer(forceOpen) {
  const open = forceOpen !== undefined ? forceOpen : el.chatDrawer.classList.contains("hidden");
  el.chatDrawer.classList.toggle("hidden", !open);
  if (open && el.chatInput) el.chatInput.focus();
}

if (el.chatFab) el.chatFab.addEventListener("click", () => toggleChatDrawer());
if (el.chatCloseBtn) el.chatCloseBtn.addEventListener("click", () => toggleChatDrawer(false));
if (el.chatOptionsBtn && el.chatContextBar) {
  el.chatOptionsBtn.addEventListener("click", () => {
    el.chatContextBar.classList.toggle("hidden");
  });
}
if (el.chatResetBtn) {
  el.chatResetBtn.addEventListener("click", () => {
    state.chatHistory = [];
    el.chatMessages.querySelectorAll(".chat-msg-group.dynamic-msg").forEach((n) => n.remove());
  });
}

document.querySelectorAll(".chat-quick-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    el.chatInput.value = btn.dataset.prompt || "";
    el.chatForm.dispatchEvent(new Event("submit"));
  });
});

function renderFormattedChatText(container, text) {
  const tokenRe = /(\*\*[^*]+\*\*|`[^`]+`)/g;
  let lastIdx = 0;
  for (const match of String(text || "").matchAll(tokenRe)) {
    if (match.index > lastIdx) {
      container.appendChild(document.createTextNode(text.slice(lastIdx, match.index)));
    }
    const raw = match[0];
    if (raw.startsWith("**") && raw.endsWith("**")) {
      const strong = document.createElement("strong");
      strong.textContent = raw.slice(2, -2);
      container.appendChild(strong);
    } else if (raw.startsWith("`") && raw.endsWith("`")) {
      const code = document.createElement("code");
      code.textContent = raw.slice(1, -1);
      container.appendChild(code);
    }
    lastIdx = match.index + raw.length;
  }
  if (lastIdx < String(text || "").length) {
    container.appendChild(document.createTextNode(String(text).slice(lastIdx)));
  }
}

if (el.chatForm) {
  el.chatForm.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const msg = el.chatInput.value.trim();
    if (!msg) return;
    el.chatInput.value = "";

    const userGroup = createNode("div", "chat-msg-group chat-msg-group-user dynamic-msg");
    userGroup.appendChild(createNode("div", "chat-msg chat-msg-user", msg));
    el.chatMessages.appendChild(userGroup);

    const typingGroup = createNode("div", "chat-msg-group dynamic-msg");
    typingGroup.appendChild(createNode("div", "chat-msg chat-msg-assistant chat-msg-typing", "Thinking..."));
    el.chatMessages.appendChild(typingGroup);
    el.chatMessages.scrollTop = el.chatMessages.scrollHeight;

    el.chatSendBtn.disabled = true;

    try {
      const payload = {
        message: msg,
        history: state.chatHistory.slice(-8),
        scan_id: !state.demoMode && el.chatUseContext.checked ? (state.activeScanId || "") : "",
        model: el.ollamaModelSelect.value || "",
      };
      const res = await fetchJson("/api/assistant/chat", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      typingGroup.remove();
      state.chatHistory.push({ role: "user", content: msg });
      state.chatHistory.push({ role: "assistant", content: res.reply });
      const botGroup = createNode("div", "chat-msg-group dynamic-msg");
      const botBubble = createNode("div", "chat-msg chat-msg-assistant");
      renderFormattedChatText(botBubble, res.reply);
      botGroup.appendChild(botBubble);
      botGroup.appendChild(createNode("div", "chat-msg-meta", `SentinelScope Bot · ${res.model || "AI Agent"} · Just now`));
      el.chatMessages.appendChild(botGroup);
      el.chatMessages.scrollTop = el.chatMessages.scrollHeight;
    } catch (err) {
      typingGroup.remove();
      const errGroup = createNode("div", "chat-msg-group dynamic-msg");
      errGroup.appendChild(createNode("div", "chat-msg chat-msg-error", err.message));
      el.chatMessages.appendChild(errGroup);
      el.chatMessages.scrollTop = el.chatMessages.scrollHeight;
    } finally {
      el.chatSendBtn.disabled = false;
    }
  });
}
