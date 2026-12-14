(() => {
  "use strict";

  const ACCESS_KEY_STORAGE = "reconlens_access_key";
  const SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Info"];
  const SEVERITY_RANK = {
    Critical: 0,
    High: 1,
    Medium: 2,
    Low: 3,
    Info: 4,
  };
  const RISKY_PORTS = new Set([
    21, 22, 23, 25, 445, 1433, 3306, 3389, 5432, 6379, 9200, 27017,
  ]);
  const CRITICAL_PORTS = new Set([23, 445, 3389, 6379, 9200, 27017]);

  const state = {
    authRequired: false,
    currentReport: null,
    history: [],
    activeTab: "findings",
    severityFilter: "All",
    sortOrder: "severity-desc",
    expandedFindings: new Set(),
    allExpanded: false,
    subdomainQuery: "",
    waybackQuery: "",
    githubQuery: "",
    isScanning: false,
    scanTimerId: null,
    scanStartedAt: 0,
    pendingRetryFn: null,
  };

  // Cached DOM references
  const dom = {
    healthBadge: document.getElementById("health-badge"),
    healthText: document.getElementById("health-text"),
    authKeyBtn: document.getElementById("auth-key-btn"),
    authKeyBtnLabel: document.getElementById("auth-key-btn-label"),
    historyToggleBtn: document.getElementById("history-toggle-btn"),
    historyCountBadge: document.getElementById("history-count-badge"),
    workspaceLayout: document.getElementById("workspace-layout"),

    reconForm: document.getElementById("recon-form"),
    domainInput: document.getElementById("domain-input"),
    refreshCheckbox: document.getElementById("refresh-checkbox"),
    runReconBtn: document.getElementById("run-recon-btn"),
    loadingBanner: document.getElementById("loading-banner"),
    loadingStatus: document.getElementById("loading-status"),
    loadingTimer: document.getElementById("loading-timer"),
    errorBanner: document.getElementById("error-banner"),
    errorTitle: document.getElementById("error-title"),
    errorMessage: document.getElementById("error-message"),
    errorDismissBtn: document.getElementById("error-dismiss-btn"),

    emptyState: document.getElementById("empty-state"),
    reportContainer: document.getElementById("report-container"),

    reportDomain: document.getElementById("report-domain"),
    reportCacheBadge: document.getElementById("report-cache-badge"),
    reportScannedAt: document.getElementById("report-scanned-at"),
    reportScanId: document.getElementById("report-scan-id"),
    exportJsonBtn: document.getElementById("export-json-btn"),
    exportMdBtn: document.getElementById("export-md-btn"),
    printReportBtn: document.getElementById("print-report-btn"),

    riskGaugeArc: document.getElementById("risk-gauge-arc"),
    reportRiskScore: document.getElementById("report-risk-score"),
    reportGradeBadge: document.getElementById("report-grade-badge"),
    reportScoreFormula: document.getElementById("report-score-formula"),
    severityPillsContainer: document.getElementById("severity-pills-container"),
    techStackList: document.getElementById("tech-stack-list"),
    collectorStatuses: document.getElementById("collector-statuses"),

    diffBanner: document.getElementById("diff-banner"),
    diffPrevId: document.getElementById("diff-prev-id"),
    diffPrevTime: document.getElementById("diff-prev-time"),
    diffScoreDelta: document.getElementById("diff-score-delta"),
    diffDetails: document.getElementById("diff-details"),

    tabBtns: Array.from(document.querySelectorAll(".tab-btn")),
    tabPanels: {
      findings: document.getElementById("tab-panel-findings"),
      infra: document.getElementById("tab-panel-infra"),
      surface: document.getElementById("tab-panel-surface"),
      github: document.getElementById("tab-panel-github"),
    },
    tabCountFindings: document.getElementById("tab-count-findings"),
    tabCountInfra: document.getElementById("tab-count-infra"),
    tabCountSurface: document.getElementById("tab-count-surface"),
    tabCountGithub: document.getElementById("tab-count-github"),

    findingsFilterGroup: document.getElementById("findings-filter-group"),
    findingsSort: document.getElementById("findings-sort"),
    toggleExpandFindingsBtn: document.getElementById("toggle-expand-findings-btn"),
    findingsList: document.getElementById("findings-list"),

    dnsStatusPill: document.getElementById("dns-status-pill"),
    infraEmailSecurity: document.getElementById("infra-email-security"),
    infraDnsGrid: document.getElementById("infra-dns-grid"),
    ipIntelStatusPill: document.getElementById("ip-intel-status-pill"),
    infraIpIntel: document.getElementById("infra-ip-intel"),
    tlsExpiryBadge: document.getElementById("tls-expiry-badge"),
    infraTlsCard: document.getElementById("infra-tls-card"),
    rdapStatusPill: document.getElementById("rdap-status-pill"),
    infraRdapCard: document.getElementById("infra-rdap-card"),
    surfaceStatusPill: document.getElementById("surface-status-pill"),
    infraHttpMeta: document.getElementById("infra-http-meta"),
    infraHeadersTbody: document.getElementById("infra-headers-tbody"),
    infraCookiesTbody: document.getElementById("infra-cookies-tbody"),

    subdomainCount: document.getElementById("subdomain-count"),
    subdomainStatusPill: document.getElementById("subdomain-status-pill"),
    subdomainSearch: document.getElementById("subdomain-search"),
    copySubdomainsBtn: document.getElementById("copy-subdomains-btn"),
    subdomainList: document.getElementById("subdomain-list"),

    waybackCount: document.getElementById("wayback-count"),
    waybackStatusPill: document.getElementById("wayback-status-pill"),
    waybackSearch: document.getElementById("wayback-search"),
    waybackTbody: document.getElementById("wayback-tbody"),

    robotsStatus: document.getElementById("robots-status"),
    robotsPreview: document.getElementById("robots-preview"),
    securityTxtStatus: document.getElementById("security-txt-status"),
    securityTxtPreview: document.getElementById("security-txt-preview"),

    githubStatusPill: document.getElementById("github-status-pill"),
    githubModePill: document.getElementById("github-mode-pill"),
    githubModeHint: document.getElementById("github-mode-hint"),
    githubWarningBanner: document.getElementById("github-warning-banner"),
    githubWarningBadge: document.getElementById("github-warning-badge"),
    githubNotesList: document.getElementById("github-notes-list"),
    githubDorkLinks: document.getElementById("github-dork-links"),
    githubCodeDorksCount: document.getElementById("github-code-dorks-count"),
    githubCodeDorks: document.getElementById("github-code-dorks"),
    githubSearch: document.getElementById("github-search"),
    githubReposCount: document.getElementById("github-repos-count"),
    githubReposTbody: document.getElementById("github-repos-tbody"),
    githubIssuesCount: document.getElementById("github-issues-count"),
    githubIssuesTbody: document.getElementById("github-issues-tbody"),
    githubOrgsCount: document.getElementById("github-orgs-count"),
    githubOrgsList: document.getElementById("github-orgs-list"),

    historySidebar: document.getElementById("history-sidebar"),
    refreshHistoryBtn: document.getElementById("refresh-history-btn"),
    historyCloseBtn: document.getElementById("history-close-btn"),
    historyEmpty: document.getElementById("history-empty"),
    historyList: document.getElementById("history-list"),
    drawerBackdrop: document.getElementById("drawer-backdrop"),

    authModal: document.getElementById("auth-modal"),
    authModalClose: document.getElementById("auth-modal-close"),
    authModalForm: document.getElementById("auth-modal-form"),
    authKeyInput: document.getElementById("auth-key-input"),
    authKeyToggle: document.getElementById("auth-key-toggle"),
    authModalError: document.getElementById("auth-modal-error"),
    authKeyClear: document.getElementById("auth-key-clear"),
    authModalCancel: document.getElementById("auth-modal-cancel"),
  };

  // Safe DOM construction helpers (strictly zero innerHTML)
  function clearNode(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) {
      node.className = className;
    }
    if (text !== undefined && text !== null) {
      node.textContent = String(text);
    }
    return node;
  }

  function createChevronSvg() {
    const svgNS = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(svgNS, "svg");
    svg.setAttribute("class", "finding-chevron");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "2");
    svg.setAttribute("aria-hidden", "true");
    const polyline = document.createElementNS(svgNS, "polyline");
    polyline.setAttribute("points", "6 9 12 15 18 9");
    svg.appendChild(polyline);
    return svg;
  }

  function createTrashSvg() {
    const svgNS = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(svgNS, "svg");
    svg.setAttribute("class", "icon");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "2");
    svg.setAttribute("aria-hidden", "true");

    const poly = document.createElementNS(svgNS, "polyline");
    poly.setAttribute("points", "3 6 5 6 21 6");
    const path = document.createElementNS(svgNS, "path");
    path.setAttribute(
      "d",
      "M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6m5 0V4a1 1 0 0 1 1-1h2a1 1 0 0 1 1 1v2"
    );
    svg.appendChild(poly);
    svg.appendChild(path);
    return svg;
  }

  function createSafeHttpsNode(rawUrl) {
    if (!rawUrl || typeof rawUrl !== "string") {
      return el("span", "muted-note", "—");
    }
    try {
      const parsed = new URL(rawUrl);
      if (parsed.protocol === "https:") {
        const anchor = el("a", "safe-link mono", rawUrl);
        anchor.href = parsed.href;
        anchor.target = "_blank";
        anchor.rel = "noopener noreferrer";
        return anchor;
      }
    } catch (_err) {
      // Fall through to plain safe text rendering
    }
    return el("span", "mono", rawUrl);
  }

  function isSafeGitHubUrl(rawUrl) {
    if (!rawUrl || typeof rawUrl !== "string") {
      return false;
    }
    try {
      const parsed = new URL(rawUrl);
      if (parsed.protocol !== "https:" || parsed.username || parsed.password) {
        return false;
      }
      if (parsed.hostname !== "github.com" && parsed.hostname !== "gist.github.com") {
        return false;
      }
      return (
        parsed.href.startsWith("https://github.com/") ||
        parsed.href.startsWith("https://gist.github.com/")
      );
    } catch (_err) {
      return false;
    }
  }

  function createSafeGitHubNode(rawUrl, displayText, className = "safe-link mono") {
    const label = displayText !== undefined && displayText !== null ? String(displayText) : String(rawUrl || "—");
    if (isSafeGitHubUrl(rawUrl)) {
      const parsed = new URL(rawUrl);
      const anchor = el("a", className, label);
      anchor.href = parsed.href;
      anchor.target = "_blank";
      anchor.rel = "noopener noreferrer";
      return anchor;
    }
    return el("span", "mono", label);
  }

  function formatTimestamp(isoString) {
    if (!isoString) {
      return "—";
    }
    const parsed = new Date(isoString);
    if (Number.isNaN(parsed.getTime())) {
      return String(isoString);
    }
    return parsed.toLocaleString(undefined, {
      year: "numeric",
      month: "short",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  }

  function formatWaybackTimestamp(rawTs) {
    if (!rawTs || typeof rawTs !== "string") {
      return "—";
    }
    const clean = rawTs.trim();
    if (/^\d{14}$/.test(clean)) {
      return (
        clean.slice(0, 4) +
        "-" +
        clean.slice(4, 6) +
        "-" +
        clean.slice(6, 8) +
        " " +
        clean.slice(8, 10) +
        ":" +
        clean.slice(10, 12) +
        ":" +
        clean.slice(12, 14)
      );
    }
    return clean;
  }

  function setCollectorPill(node, collectorStatus) {
    if (!node) {
      return;
    }
    if (!collectorStatus) {
      node.textContent = "—";
      node.className = "badge badge-neutral";
      node.removeAttribute("title");
      return;
    }
    const status = collectorStatus.status || "error";
    const ms = Number.isFinite(collectorStatus.duration_ms)
      ? `${collectorStatus.duration_ms}ms`
      : "";
    node.textContent = ms ? `${status.toUpperCase()} • ${ms}` : status.toUpperCase();
    node.className = "badge";
    if (status === "ok") {
      node.classList.add("badge-ok");
    } else if (status === "partial") {
      node.classList.add("badge-warn");
    } else {
      node.classList.add("badge-critical");
    }
    if (collectorStatus.error) {
      node.title = collectorStatus.error;
    } else {
      node.removeAttribute("title");
    }
  }

  function getStoredAccessKey() {
    try {
      return sessionStorage.getItem(ACCESS_KEY_STORAGE) || "";
    } catch (_err) {
      return "";
    }
  }

  function setStoredAccessKey(key) {
    try {
      if (key) {
        sessionStorage.setItem(ACCESS_KEY_STORAGE, key);
      } else {
        sessionStorage.removeItem(ACCESS_KEY_STORAGE);
      }
    } catch (_err) {
      // Ignore storage failures
    }
    updateAuthKeyButton();
  }

  function updateAuthKeyButton() {
    const hasKey = Boolean(getStoredAccessKey());
    if (state.authRequired || hasKey) {
      dom.authKeyBtn.classList.remove("hidden");
      dom.authKeyBtnLabel.textContent = hasKey ? "Key Configured" : "Access Key Required";
      dom.authKeyBtn.classList.toggle("badge-warn", state.authRequired && !hasKey);
    } else {
      dom.authKeyBtn.classList.add("hidden");
    }
  }

  function buildAuthHeaders(extraHeaders = {}) {
    const headers = Object.assign({}, extraHeaders);
    const key = getStoredAccessKey();
    if (key) {
      headers["X-Recon-Key"] = key;
    }
    return headers;
  }

  async function extractErrorMessage(response, fallback) {
    try {
      const contentType = response.headers.get("content-type") || "";
      if (contentType.includes("application/json")) {
        const data = await response.json();
        if (typeof data.detail === "string") {
          return data.detail;
        }
        if (Array.isArray(data.detail) && data.detail.length > 0) {
          return data.detail
            .map((item) => (item && item.msg ? item.msg : JSON.stringify(item)))
            .join("; ");
        }
        if (typeof data.error === "string") {
          return data.error;
        }
      } else {
        const txt = await response.text();
        if (txt) {
          return txt.slice(0, 300);
        }
      }
    } catch (_err) {
      // Fall back to default message
    }
    return fallback;
  }

  function showError(title, message) {
    dom.errorTitle.textContent = title || "Request Failed";
    dom.errorMessage.textContent = message || "An unexpected error occurred.";
    dom.errorBanner.classList.remove("hidden");
  }

  function hideError() {
    dom.errorBanner.classList.add("hidden");
    dom.errorMessage.textContent = "";
  }

  function setScanningState(active, domain = "") {
    state.isScanning = active;
    dom.runReconBtn.disabled = active;
    dom.domainInput.disabled = active;
    dom.refreshCheckbox.disabled = active;

    if (active) {
      hideError();
      dom.loadingStatus.textContent = `Running passive reconnaissance for ${domain}...`;
      dom.loadingTimer.textContent = "0.0s";
      dom.loadingBanner.classList.remove("hidden");
      state.scanStartedAt = performance.now();
      clearInterval(state.scanTimerId);
      state.scanTimerId = setInterval(() => {
        const elapsed = (performance.now() - state.scanStartedAt) / 1000;
        dom.loadingTimer.textContent = `${elapsed.toFixed(1)}s`;
      }, 100);
    } else {
      clearInterval(state.scanTimerId);
      state.scanTimerId = null;
      dom.loadingBanner.classList.add("hidden");
    }
  }

  function openAuthModal(errorMessage = "", retryFn = null) {
    state.pendingRetryFn = retryFn;
    dom.authKeyInput.value = getStoredAccessKey();
    dom.authKeyInput.type = "password";
    dom.authKeyToggle.textContent = "Show";
    if (errorMessage) {
      dom.authModalError.textContent = errorMessage;
      dom.authModalError.classList.remove("hidden");
    } else {
      dom.authModalError.textContent = "";
      dom.authModalError.classList.add("hidden");
    }
    dom.authModal.classList.remove("hidden");
    dom.authKeyInput.focus();
  }

  function closeAuthModal(clearRetry = true) {
    dom.authModal.classList.add("hidden");
    dom.authModalError.classList.add("hidden");
    if (clearRetry) {
      state.pendingRetryFn = null;
    }
  }

  function isDrawerViewport() {
    return window.matchMedia("(max-width: 1120px)").matches;
  }

  function setHistoryOpen(open) {
    if (open) {
      dom.workspaceLayout.classList.remove("history-collapsed");
      dom.historyToggleBtn.setAttribute("aria-expanded", "true");
      if (isDrawerViewport()) {
        dom.drawerBackdrop.classList.remove("hidden");
      }
    } else {
      dom.workspaceLayout.classList.add("history-collapsed");
      dom.historyToggleBtn.setAttribute("aria-expanded", "false");
      dom.drawerBackdrop.classList.add("hidden");
    }
  }

  // API calls
  async function checkHealth() {
    try {
      const resp = await fetch("/api/health");
      if (!resp.ok) {
        throw new Error(`HTTP ${resp.status}`);
      }
      const data = await resp.json();
      state.authRequired = Boolean(data.auth_required);
      updateAuthKeyButton();

      const dbHealthy = data.db_status === "ok" || data.db_status === "connected";
      dom.healthBadge.className = `status-pill ${dbHealthy ? "status-ok" : "status-error"}`;
      dom.healthText.textContent =
        `API ${data.status || "ok"} • DB ${data.db_status || "unknown"}` +
        (state.authRequired ? " • Key Auth" : "");
    } catch (_err) {
      dom.healthBadge.className = "status-pill status-error";
      dom.healthText.textContent = "API unreachable";
    }
  }

  async function loadHistory() {
    try {
      const resp = await fetch("/api/history", {
        headers: buildAuthHeaders(),
      });
      if (!resp.ok) {
        return;
      }
      const items = await resp.json();
      state.history = Array.isArray(items) ? items : [];
      renderHistory();
    } catch (_err) {
      // Non-fatal on startup
    }
  }

  async function loadReportById(scanId) {
    if (!scanId) {
      return;
    }
    hideError();
    try {
      const resp = await fetch(`/api/history/${encodeURIComponent(scanId)}`, {
        headers: buildAuthHeaders(),
      });
      if (!resp.ok) {
        const msg = await extractErrorMessage(resp, `Unable to load scan ${scanId}.`);
        showError(`Load Failed (${resp.status})`, msg);
        return;
      }
      const report = await resp.json();
      renderReport(report);
      if (isDrawerViewport()) {
        setHistoryOpen(false);
      }
    } catch (_err) {
      showError("Network Error", "Failed to fetch saved scan report from the server.");
    }
  }

  async function deleteHistoryScan(scanId) {
    if (!scanId) {
      return;
    }
    hideError();
    if (state.authRequired && !getStoredAccessKey()) {
      openAuthModal("Enter the instance Access Key to delete scans.", () =>
        deleteHistoryScan(scanId)
      );
      return;
    }

    try {
      const resp = await fetch(`/api/history/${encodeURIComponent(scanId)}`, {
        method: "DELETE",
        headers: buildAuthHeaders(),
      });
      if (resp.status === 401) {
        openAuthModal("Invalid or missing Access Key (401 Unauthorized).", () =>
          deleteHistoryScan(scanId)
        );
        return;
      }
      if (!resp.ok) {
        const msg = await extractErrorMessage(resp, "Could not delete scan.");
        showError(`Delete Failed (${resp.status})`, msg);
        return;
      }

      state.history = state.history.filter((item) => item.scan_id !== scanId);
      if (state.currentReport && state.currentReport.scan_id === scanId) {
        state.currentReport = null;
        dom.reportContainer.classList.add("hidden");
        dom.emptyState.classList.remove("hidden");
      }
      renderHistory();
    } catch (_err) {
      showError("Network Error", "Failed to delete scan from history.");
    }
  }

  async function runRecon(domain, refresh) {
    const cleaned = (domain || "").trim();
    if (!cleaned) {
      showError("Invalid Input", "Please enter a domain name such as example.com.");
      dom.domainInput.focus();
      return;
    }

    if (state.authRequired && !getStoredAccessKey()) {
      openAuthModal("Enter the instance Access Key to run a reconnaissance scan.", () =>
        runRecon(cleaned, refresh)
      );
      return;
    }

    setScanningState(true, cleaned);
    try {
      const resp = await fetch("/api/recon", {
        method: "POST",
        headers: buildAuthHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ domain: cleaned, refresh: Boolean(refresh) }),
      });

      if (resp.status === 401) {
        setScanningState(false);
        openAuthModal("Invalid or missing Access Key (401 Unauthorized).", () =>
          runRecon(cleaned, refresh)
        );
        showError("Authentication Required", "Provide a valid X-Recon-Key to run scans.");
        return;
      }

      if (resp.status === 429) {
        const retryAfter = resp.headers.get("Retry-After");
        const detail = await extractErrorMessage(
          resp,
          "Too many live scans requested from this IP."
        );
        const suffix = retryAfter ? ` Retry after ${retryAfter}s.` : "";
        setScanningState(false);
        showError("Rate Limit Exceeded (429)", `${detail}${suffix}`);
        return;
      }

      if (!resp.ok) {
        const detail = await extractErrorMessage(resp, "Domain reconnaissance failed.");
        setScanningState(false);
        showError(`Validation / Scan Error (${resp.status})`, detail);
        return;
      }

      const report = await resp.json();
      setScanningState(false);
      renderReport(report);
      await loadHistory();
    } catch (_err) {
      setScanningState(false);
      showError("Connection Error", "Unable to reach the ReconLens API.");
    }
  }

  // Rendering helpers
  function renderHistory() {
    clearNode(dom.historyList);
    dom.historyCountBadge.textContent = String(state.history.length);

    if (state.history.length === 0) {
      dom.historyEmpty.classList.remove("hidden");
      return;
    }
    dom.historyEmpty.classList.add("hidden");

    const activeScanId = state.currentReport ? state.currentReport.scan_id : null;

    for (const item of state.history) {
      const li = el(
        "li",
        `history-item${item.scan_id === activeScanId ? " active" : ""}`
      );

      const selectBtn = el("button", "history-select-btn");
      selectBtn.type = "button";
      selectBtn.addEventListener("click", () => loadReportById(item.scan_id));

      const domainSpan = el("span", "history-domain", item.domain);
      const metaDiv = el("div", "history-meta");
      const timeSpan = el("span", "", formatTimestamp(item.scanned_at));
      metaDiv.appendChild(timeSpan);

      const fc = item.finding_counts || {};
      const critHigh = (Number(fc.Critical) || 0) + (Number(fc.High) || 0);
      const totalF = SEVERITY_ORDER.reduce((sum, s) => sum + (Number(fc[s]) || 0), 0);
      if (totalF > 0) {
        metaDiv.appendChild(
          el(
            "span",
            `badge ${critHigh > 0 ? "badge-high" : "badge-neutral"}`,
            `${totalF} findings`
          )
        );
      }

      selectBtn.appendChild(domainSpan);
      selectBtn.appendChild(metaDiv);

      const rightBox = el("div", "history-score");
      const gradeKey = String(item.grade || "F").toLowerCase();
      const scoreBadge = el(
        "span",
        `badge grade-${gradeKey}`,
        `${item.risk_score ?? 0} • ${item.grade || "—"}`
      );
      rightBox.appendChild(scoreBadge);

      const delBtn = el("button", "btn btn-danger-ghost");
      delBtn.type = "button";
      delBtn.setAttribute("aria-label", `Delete scan for ${item.domain}`);
      delBtn.title = "Delete scan";
      delBtn.appendChild(createTrashSvg());
      delBtn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        deleteHistoryScan(item.scan_id);
      });
      rightBox.appendChild(delBtn);

      li.appendChild(selectBtn);
      li.appendChild(rightBox);
      dom.historyList.appendChild(li);
    }
  }

  function renderReport(report) {
    state.currentReport = report;
    state.expandedFindings.clear();
    state.allExpanded = false;
    state.severityFilter = "All";
    state.subdomainQuery = "";
    state.waybackQuery = "";
    state.githubQuery = "";
    dom.subdomainSearch.value = "";
    dom.waybackSearch.value = "";
    dom.githubSearch.value = "";
    dom.findingsSort.value = "severity-desc";
    state.sortOrder = "severity-desc";
    dom.toggleExpandFindingsBtn.textContent = "Expand All";

    dom.emptyState.classList.add("hidden");
    dom.reportContainer.classList.remove("hidden");
    if (report && report.domain && !state.isScanning) {
      dom.domainInput.value = report.domain;
    }

    renderExecutiveSummary(report);
    renderDiffBanner(report.diff);
    renderFindingsTab(report);
    renderInfrastructureTab(report);
    renderAttackSurfaceTab(report);
    renderGitHubTab(report);
    renderHistory();

    updateTabCounts(report);
  }

  function updateTabCounts(report) {
    const findingsCount = Array.isArray(report.findings) ? report.findings.length : 0;
    const ipCount =
      report.ip_intel && Array.isArray(report.ip_intel.items)
        ? report.ip_intel.items.length
        : 0;
    const subCount =
      report.subdomains && Number.isFinite(report.subdomains.total_count)
        ? report.subdomains.total_count
        : 0;
    const wbCount =
      report.wayback && Number.isFinite(report.wayback.total_count)
        ? report.wayback.total_count
        : 0;
    const gh = report.github_osint || {};
    const ghRepoCount = Array.isArray(gh.repositories) ? gh.repositories.length : 0;
    const ghIssueCount = Array.isArray(gh.issues) ? gh.issues.length : 0;
    const ghOrgCount = Array.isArray(gh.orgs) ? gh.orgs.length : 0;
    const ghDorkHits = Array.isArray(gh.code_dorks)
      ? gh.code_dorks.reduce((sum, d) => sum + (Number(d.total_count) || 0), 0)
      : 0;

    dom.tabCountFindings.textContent = String(findingsCount);
    dom.tabCountInfra.textContent = String(ipCount);
    dom.tabCountSurface.textContent = String(subCount + wbCount);
    dom.tabCountGithub.textContent = String(
      ghRepoCount + ghIssueCount + ghOrgCount + ghDorkHits
    );
  }

  function renderExecutiveSummary(report) {
    dom.reportDomain.textContent = report.domain || "—";
    dom.reportScanId.textContent = report.scan_id || "—";
    dom.reportScannedAt.textContent = formatTimestamp(report.scanned_at);
    dom.reportScannedAt.title = report.scanned_at || "";

    dom.reportCacheBadge.textContent = report.cached ? "Cached (15m TTL)" : "Live Scan";
    dom.reportCacheBadge.className = `badge ${report.cached ? "badge-warn" : "badge-ok"}`;

    const safeScanId = encodeURIComponent(report.scan_id || "");
    dom.exportJsonBtn.href = `/api/export/${safeScanId}?format=json`;
    dom.exportMdBtn.href = `/api/export/${safeScanId}?format=markdown`;

    // Risk score gauge
    const risk = report.risk || {};
    const score = Math.max(0, Math.min(100, Number(risk.risk_score) || 0));
    const grade = String(risk.grade || "A").toUpperCase();
    const circumference = 2 * Math.PI * 50; // r=50 -> 314.159
    const offset = circumference - (score / 100) * circumference;

    dom.reportRiskScore.textContent = String(score);
    dom.riskGaugeArc.style.strokeDasharray = circumference.toFixed(2);
    dom.riskGaugeArc.style.strokeDashoffset = offset.toFixed(2);
    dom.riskGaugeArc.style.stroke = getGradeColor(grade);

    dom.reportGradeBadge.textContent = grade;
    dom.reportGradeBadge.className = `grade-badge grade-${grade.toLowerCase()}`;
    dom.reportScoreFormula.textContent =
      risk.score_formula || "Weighted passive posture score (0 = lowest risk, 100 = critical)";

    // Severity counts
    clearNode(dom.severityPillsContainer);
    const counts = risk.counts || {};
    for (const sev of SEVERITY_ORDER) {
      const countVal = Number(counts[sev] ?? 0);
      const pillBtn = el("button", `sev-pill-btn sev-${sev}`);
      pillBtn.type = "button";
      pillBtn.title = `Filter findings by ${sev}`;
      pillBtn.appendChild(el("span", "", sev));
      pillBtn.appendChild(el("span", "count", String(countVal)));
      pillBtn.addEventListener("click", () => {
        switchTab("findings");
        setSeverityFilter(sev);
      });
      dom.severityPillsContainer.appendChild(pillBtn);
    }

    // Detected Tech Stack
    clearNode(dom.techStackList);
    const techs =
      report.surface && Array.isArray(report.surface.technologies)
        ? report.surface.technologies
        : [];
    if (techs.length === 0) {
      dom.techStackList.appendChild(el("span", "muted-note", "No specific stack fingerprints detected"));
    } else {
      for (const tech of techs) {
        dom.techStackList.appendChild(el("span", "badge badge-info", tech));
      }
    }

    // Collector telemetry
    clearNode(dom.collectorStatuses);
    const collectors = [
      report.dns && report.dns.status,
      report.subdomains && report.subdomains.status,
      report.ip_intel && report.ip_intel.status,
      report.rdap && report.rdap.status,
      report.wayback && report.wayback.status,
      report.surface && report.surface.status,
      report.github_osint && report.github_osint.status,
    ].filter(Boolean);

    for (const c of collectors) {
      const item = el("div", "collector-item");
      item.appendChild(el("span", "collector-name", c.name));
      const meta = el("div", "collector-meta");
      const badge = el("span", "badge");
      setCollectorPill(badge, c);
      meta.appendChild(badge);
      item.appendChild(meta);
      dom.collectorStatuses.appendChild(item);
    }
  }

  function getGradeColor(grade) {
    switch (grade) {
      case "A":
        return "#34d399";
      case "B":
        return "#38bdf8";
      case "C":
        return "#facc15";
      case "D":
        return "#fb923c";
      default:
        return "#fb7185";
    }
  }

  function renderDiffBanner(diff) {
    if (!diff || !diff.has_changes) {
      dom.diffBanner.classList.add("hidden");
      clearNode(dom.diffDetails);
      return;
    }

    dom.diffBanner.classList.remove("hidden");
    dom.diffPrevId.textContent = diff.previous_scan_id || "—";
    dom.diffPrevTime.textContent = formatTimestamp(diff.previous_scanned_at);

    const delta = Number(diff.score_delta || 0);
    if (delta > 0) {
      dom.diffScoreDelta.textContent = `Risk Score +${delta}`;
      dom.diffScoreDelta.className = "badge badge-critical";
    } else if (delta < 0) {
      dom.diffScoreDelta.textContent = `Risk Score ${delta}`;
      dom.diffScoreDelta.className = "badge badge-ok";
    } else {
      dom.diffScoreDelta.textContent = "Score Delta 0";
      dom.diffScoreDelta.className = "badge badge-neutral";
    }

    clearNode(dom.diffDetails);

    const sections = [
      { label: "New Subdomains", items: diff.new_subdomains, tone: "badge-warn" },
      { label: "Removed Subdomains", items: diff.removed_subdomains, tone: "badge-neutral" },
      { label: "New Ports", items: diff.new_ports, tone: "badge-high" },
      { label: "Removed Ports", items: diff.removed_ports, tone: "badge-ok" },
      { label: "New CVEs", items: diff.new_cves, tone: "badge-critical" },
      { label: "Removed CVEs", items: diff.removed_cves, tone: "badge-ok" },
      { label: "New Findings", items: diff.new_findings, tone: "badge-high" },
      { label: "Resolved Findings", items: diff.resolved_findings, tone: "badge-ok" },
      { label: "New GitHub Repos", items: diff.new_github_repos, tone: "badge-info" },
      {
        label: "New GitHub Dork Categories",
        items: diff.new_github_dork_categories,
        tone: "badge-high",
      },
    ];

    for (const sec of sections) {
      const arr = Array.isArray(sec.items) ? sec.items : [];
      if (arr.length === 0) {
        continue;
      }
      const card = el("div", "diff-card");
      card.appendChild(el("h4", "", `${sec.label} (${arr.length})`));
      const chips = el("div", "diff-chip-list");
      for (const val of arr) {
        chips.appendChild(el("span", `badge mono ${sec.tone}`, val));
      }
      card.appendChild(chips);
      dom.diffDetails.appendChild(card);
    }
  }

  function setSeverityFilter(severity) {
    state.severityFilter = severity;
    const buttons = dom.findingsFilterGroup.querySelectorAll(".filter-btn");
    for (const btn of buttons) {
      btn.classList.toggle("active", btn.dataset.severity === severity);
    }
    if (state.currentReport) {
      renderFindingsList(state.currentReport);
    }
  }

  function renderFindingsTab(report) {
    const findings = Array.isArray(report.findings) ? report.findings : [];
    const counts = { All: findings.length };
    for (const sev of SEVERITY_ORDER) {
      counts[sev] = 0;
    }
    for (const f of findings) {
      if (counts[f.severity] !== undefined) {
        counts[f.severity] += 1;
      }
    }

    const buttons = dom.findingsFilterGroup.querySelectorAll(".filter-btn");
    for (const btn of buttons) {
      const sev = btn.dataset.severity;
      btn.classList.toggle("active", sev === state.severityFilter);
      btn.textContent = `${sev} (${counts[sev] ?? 0})`;
    }

    renderFindingsList(report);
  }

  function renderFindingsList(report) {
    clearNode(dom.findingsList);
    const findings = Array.isArray(report.findings) ? report.findings : [];

    let filtered =
      state.severityFilter === "All"
        ? findings.slice()
        : findings.filter((f) => f.severity === state.severityFilter);

    filtered.sort((a, b) => {
      if (state.sortOrder === "severity-asc") {
        const diff =
          (SEVERITY_RANK[b.severity] ?? 99) - (SEVERITY_RANK[a.severity] ?? 99);
        return diff !== 0 ? diff : String(a.title).localeCompare(String(b.title));
      }
      if (state.sortOrder === "title-asc") {
        return String(a.title).localeCompare(String(b.title));
      }
      const diff =
        (SEVERITY_RANK[a.severity] ?? 99) - (SEVERITY_RANK[b.severity] ?? 99);
      return diff !== 0 ? diff : String(a.title).localeCompare(String(b.title));
    });

    if (filtered.length === 0) {
      const emptyCard = el("div", "card");
      emptyCard.appendChild(
        el(
          "p",
          "muted-note",
          findings.length === 0
            ? "No security findings flagged across passive checks."
            : `No findings match the "${state.severityFilter}" severity filter.`
        )
      );
      dom.findingsList.appendChild(emptyCard);
      return;
    }

    for (const finding of filtered) {
      const findingKey = finding.id || finding.title;
      const isExpanded = state.expandedFindings.has(findingKey);
      const card = el("article", `finding-card${isExpanded ? " expanded" : ""}`);

      const summaryBtn = el("button", "finding-summary");
      summaryBtn.type = "button";
      summaryBtn.setAttribute("aria-expanded", isExpanded ? "true" : "false");

      const left = el("div", "finding-summary-left");
      left.appendChild(el("span", `badge sev-${finding.severity}`, finding.severity));
      left.appendChild(el("span", "finding-title", finding.title));

      const right = el("div", "finding-summary-right");
      if (finding.confidence) {
        right.appendChild(el("span", "badge badge-warn", finding.confidence));
      }
      if (finding.cwe) {
        right.appendChild(el("span", "badge badge-neutral mono", finding.cwe));
      }
      right.appendChild(createChevronSvg());

      summaryBtn.appendChild(left);
      summaryBtn.appendChild(right);

      const body = el("div", "finding-body");

      const metaRow = el("div", "finding-meta-row");
      if (finding.id) {
        metaRow.appendChild(el("span", "badge badge-neutral mono", `ID: ${finding.id}`));
      }
      if (finding.confidence) {
        metaRow.appendChild(el("span", "badge badge-warn", finding.confidence));
      }
      if (finding.cwe) {
        metaRow.appendChild(el("span", "badge badge-info mono", finding.cwe));
      }
      if (finding.owasp_category) {
        metaRow.appendChild(el("span", "badge badge-neutral", finding.owasp_category));
      }
      body.appendChild(metaRow);

      const detailGrid = el("div", "finding-detail-grid");

      const evidenceBox = el("div", "finding-detail-box");
      evidenceBox.appendChild(el("h4", "", "Observed Evidence"));
      evidenceBox.appendChild(el("pre", "", finding.evidence || "No evidence recorded."));

      const remBox = el("div", "finding-detail-box");
      remBox.appendChild(el("h4", "", "Recommended Remediation"));
      remBox.appendChild(el("p", "", finding.remediation || "No remediation notes provided."));

      detailGrid.appendChild(evidenceBox);
      detailGrid.appendChild(remBox);
      body.appendChild(detailGrid);

      summaryBtn.addEventListener("click", () => {
        const nowExpanded = card.classList.toggle("expanded");
        summaryBtn.setAttribute("aria-expanded", nowExpanded ? "true" : "false");
        if (nowExpanded) {
          state.expandedFindings.add(findingKey);
        } else {
          state.expandedFindings.delete(findingKey);
        }
      });

      card.appendChild(summaryBtn);
      card.appendChild(body);
      dom.findingsList.appendChild(card);
    }
  }

  function renderInfrastructureTab(report) {
    renderDnsAndEmail(report.dns);
    renderIpIntel(report.ip_intel);
    renderTlsAndRdap(report.surface, report.rdap);
    renderHttpHeadersAndCookies(report.surface);
  }

  function renderDnsAndEmail(dns) {
    setCollectorPill(dom.dnsStatusPill, dns && dns.status);
    clearNode(dom.infraEmailSecurity);
    clearNode(dom.infraDnsGrid);

    const email = (dns && dns.email_security) || {};
    const postureGrid = el("div", "email-posture-grid");

    // SPF Posture
    const spfItem = el("div", "posture-item");
    spfItem.appendChild(el("div", "posture-label", "SPF Posture"));
    spfItem.appendChild(
      el(
        "span",
        `badge ${email.has_spf ? "badge-ok" : "badge-high"}`,
        email.has_spf ? "SPF Present" : "Missing SPF"
      )
    );
    if (Array.isArray(email.spf_records) && email.spf_records.length > 0) {
      const list = el("ul", "record-list mt-md");
      for (const rec of email.spf_records) {
        list.appendChild(el("li", "", rec));
      }
      spfItem.appendChild(list);
    }
    postureGrid.appendChild(spfItem);

    // DMARC Posture
    const dmarcItem = el("div", "posture-item");
    dmarcItem.appendChild(el("div", "posture-label", "DMARC Posture"));
    const dmarcPolicy = email.dmarc_policy ? ` (p=${email.dmarc_policy})` : "";
    const dmarcTone =
      email.has_dmarc &&
      (email.dmarc_policy === "reject" || email.dmarc_policy === "quarantine")
        ? "badge-ok"
        : email.has_dmarc
          ? "badge-warn"
          : "badge-high";
    dmarcItem.appendChild(
      el(
        "span",
        `badge ${dmarcTone}`,
        email.has_dmarc ? `DMARC Present${dmarcPolicy}` : "Missing DMARC"
      )
    );
    if (Array.isArray(email.dmarc_records) && email.dmarc_records.length > 0) {
      const list = el("ul", "record-list mt-md");
      for (const rec of email.dmarc_records) {
        list.appendChild(el("li", "", rec));
      }
      dmarcItem.appendChild(list);
    }
    postureGrid.appendChild(dmarcItem);

    // Spoofing Risk
    const riskItem = el("div", "posture-item");
    riskItem.appendChild(el("div", "posture-label", "Email Spoofing Risk"));
    const riskStr = String(email.spoofing_risk || "unknown").toLowerCase();
    const riskTone =
      riskStr === "low"
        ? "badge-ok"
        : riskStr === "medium"
          ? "badge-warn"
          : "badge-critical";
    riskItem.appendChild(el("span", `badge ${riskTone}`, riskStr.toUpperCase()));
    postureGrid.appendChild(riskItem);

    dom.infraEmailSecurity.appendChild(postureGrid);

    // DNS Record cards
    const records = (dns && dns.records) || {};
    const recordDefs = [
      { key: "a", label: "A Records" },
      { key: "aaaa", label: "AAAA Records" },
      { key: "mx", label: "MX Records" },
      { key: "ns", label: "NS Records" },
      { key: "txt", label: "TXT Records" },
      { key: "dmarc_txt", label: "_dmarc TXT" },
    ];

    for (const def of recordDefs) {
      const values = Array.isArray(records[def.key]) ? records[def.key] : [];
      const card = el("article", "dns-card");
      const head = el("div", "dns-card-head");
      head.appendChild(el("h4", "", def.label));
      head.appendChild(el("span", "count-chip", String(values.length)));
      card.appendChild(head);

      if (values.length === 0) {
        card.appendChild(el("p", "muted-note", "No records observed"));
      } else {
        const ul = el("ul", "record-list");
        for (const val of values) {
          ul.appendChild(el("li", "", val));
        }
        card.appendChild(ul);
      }
      dom.infraDnsGrid.appendChild(card);
    }
  }

  function renderIpIntel(ipIntel) {
    setCollectorPill(dom.ipIntelStatusPill, ipIntel && ipIntel.status);
    clearNode(dom.infraIpIntel);

    const items = (ipIntel && Array.isArray(ipIntel.items) && ipIntel.items) || [];
    if (items.length === 0) {
      const empty = el("div", "card");
      empty.appendChild(
        el("p", "muted-note", "No public IPv4 A records available for Shodan InternetDB lookup.")
      );
      dom.infraIpIntel.appendChild(empty);
      return;
    }

    for (const item of items) {
      const card = el("article", "ip-card");
      const header = el("div", "ip-card-header");
      header.appendChild(el("span", "ip-address", item.ip));
      const vulnCount = Array.isArray(item.vulns) ? item.vulns.length : 0;
      header.appendChild(
        el(
          "span",
          `badge ${vulnCount > 0 ? "badge-critical" : "badge-ok"}`,
          vulnCount > 0 ? `${vulnCount} CVE(s)` : "0 Known CVEs"
        )
      );
      card.appendChild(header);

      if (item.error) {
        card.appendChild(el("p", "muted-note", item.error));
      }

      // Ports
      const portsSec = el("div", "ip-section");
      portsSec.appendChild(el("div", "ip-section-label", "Open Ports"));
      const portsList = el("div", "badge-list");
      const ports = Array.isArray(item.ports) ? item.ports : [];
      if (ports.length === 0) {
        portsList.appendChild(el("span", "muted-note", "None reported"));
      } else {
        for (const port of ports) {
          const pNum = Number(port);
          const tone = CRITICAL_PORTS.has(pNum)
            ? "badge-critical"
            : RISKY_PORTS.has(pNum)
              ? "badge-warn"
              : "badge-info";
          portsList.appendChild(el("span", `badge mono ${tone}`, String(port)));
        }
      }
      portsSec.appendChild(portsList);
      card.appendChild(portsSec);

      // CVEs
      if (vulnCount > 0) {
        const cveSec = el("div", "ip-section");
        cveSec.appendChild(el("div", "ip-section-label", "Known CVEs"));
        const cveList = el("div", "badge-list");
        for (const cve of item.vulns) {
          cveList.appendChild(el("span", "badge mono badge-critical", cve));
        }
        cveSec.appendChild(cveList);
        card.appendChild(cveSec);
      }

      // Hostnames, Tags, CPEs
      const hostnames = Array.isArray(item.hostnames) ? item.hostnames : [];
      if (hostnames.length > 0) {
        const sec = el("div", "ip-section");
        sec.appendChild(el("div", "ip-section-label", "Hostnames"));
        const list = el("div", "badge-list");
        for (const h of hostnames) {
          list.appendChild(el("span", "badge mono badge-neutral", h));
        }
        sec.appendChild(list);
        card.appendChild(sec);
      }

      const tags = Array.isArray(item.tags) ? item.tags : [];
      if (tags.length > 0) {
        const sec = el("div", "ip-section");
        sec.appendChild(el("div", "ip-section-label", "Tags"));
        const list = el("div", "badge-list");
        for (const t of tags) {
          list.appendChild(el("span", "badge badge-info", t));
        }
        sec.appendChild(list);
        card.appendChild(sec);
      }

      const cpes = Array.isArray(item.cpes) ? item.cpes : [];
      if (cpes.length > 0) {
        const sec = el("div", "ip-section");
        sec.appendChild(el("div", "ip-section-label", "CPEs"));
        const list = el("div", "badge-list");
        for (const cpe of cpes) {
          list.appendChild(el("span", "badge mono badge-neutral", cpe));
        }
        sec.appendChild(list);
        card.appendChild(sec);
      }

      dom.infraIpIntel.appendChild(card);
    }
  }

  function addKvRow(container, label, valueNodeOrText) {
    const row = el("div", "kv-row");
    row.appendChild(el("div", "kv-key", label));
    const valCell = el("div", "kv-val");
    if (valueNodeOrText instanceof Node) {
      valCell.appendChild(valueNodeOrText);
    } else {
      valCell.textContent =
        valueNodeOrText !== undefined && valueNodeOrText !== null && valueNodeOrText !== ""
          ? String(valueNodeOrText)
          : "—";
    }
    row.appendChild(valCell);
    container.appendChild(row);
  }

  function renderTlsAndRdap(surface, rdap) {
    // TLS
    clearNode(dom.infraTlsCard);
    const tls = (surface && surface.tls) || {};
    if (!tls.available) {
      dom.tlsExpiryBadge.textContent = "Unavailable";
      dom.tlsExpiryBadge.className = "badge badge-critical";
      addKvRow(dom.infraTlsCard, "Status", "TLS handshake unavailable");
      if (tls.error) {
        addKvRow(dom.infraTlsCard, "Error", tls.error);
      }
    } else {
      const days = tls.days_remaining;
      if (typeof days === "number") {
        if (days <= 0) {
          dom.tlsExpiryBadge.textContent = `Expired (${days}d)`;
          dom.tlsExpiryBadge.className = "badge badge-critical";
        } else if (days < 30) {
          dom.tlsExpiryBadge.textContent = `Expiring in ${days}d`;
          dom.tlsExpiryBadge.className = "badge badge-warn";
        } else {
          dom.tlsExpiryBadge.textContent = `${days}d remaining`;
          dom.tlsExpiryBadge.className = "badge badge-ok";
        }
      } else {
        dom.tlsExpiryBadge.textContent = "Available";
        dom.tlsExpiryBadge.className = "badge badge-ok";
      }

      addKvRow(dom.infraTlsCard, "Protocol", el("span", "mono", tls.protocol_version || "—"));
      addKvRow(dom.infraTlsCard, "Subject", el("span", "mono", tls.subject || "—"));
      addKvRow(dom.infraTlsCard, "Issuer", el("span", "mono", tls.issuer || "—"));
      addKvRow(
        dom.infraTlsCard,
        "Expires At",
        el("span", "mono", formatTimestamp(tls.expires_at))
      );

      const sans = Array.isArray(tls.sans) ? tls.sans : [];
      if (sans.length === 0) {
        addKvRow(dom.infraTlsCard, "SANs", "None");
      } else {
        const list = el("div", "badge-list");
        for (const san of sans.slice(0, 25)) {
          list.appendChild(el("span", "badge mono badge-neutral", san));
        }
        if (sans.length > 25) {
          list.appendChild(el("span", "badge badge-info", `+${sans.length - 25} more`));
        }
        addKvRow(dom.infraTlsCard, `SANs (${sans.length})`, list);
      }
    }

    // RDAP
    setCollectorPill(dom.rdapStatusPill, rdap && rdap.status);
    clearNode(dom.infraRdapCard);
    const rdapData = rdap || {};
    addKvRow(dom.infraRdapCard, "Registrar", rdapData.registrar || "—");
    addKvRow(
      dom.infraRdapCard,
      "Registered",
      el("span", "mono", formatTimestamp(rdapData.registration_date))
    );
    addKvRow(
      dom.infraRdapCard,
      "Expires",
      el("span", "mono", formatTimestamp(rdapData.expiration_date))
    );

    if (typeof rdapData.days_until_expiry === "number") {
      const d = rdapData.days_until_expiry;
      const badge = el(
        "span",
        `badge mono ${d <= 30 ? "badge-warn" : "badge-ok"}`,
        `${d} days`
      );
      addKvRow(dom.infraRdapCard, "Expiry Countdown", badge);
    } else {
      addKvRow(dom.infraRdapCard, "Expiry Countdown", "—");
    }

    const statuses = Array.isArray(rdapData.statuses) ? rdapData.statuses : [];
    if (statuses.length > 0) {
      const list = el("div", "badge-list");
      for (const st of statuses) {
        list.appendChild(el("span", "badge badge-neutral", st));
      }
      addKvRow(dom.infraRdapCard, "Statuses", list);
    } else {
      addKvRow(dom.infraRdapCard, "Statuses", "—");
    }

    const ns = Array.isArray(rdapData.nameservers) ? rdapData.nameservers : [];
    if (ns.length > 0) {
      const list = el("div", "badge-list");
      for (const n of ns) {
        list.appendChild(el("span", "badge mono badge-neutral", n));
      }
      addKvRow(dom.infraRdapCard, "Nameservers", list);
    } else {
      addKvRow(dom.infraRdapCard, "Nameservers", "—");
    }
  }

  function renderHttpHeadersAndCookies(surface) {
    setCollectorPill(dom.surfaceStatusPill, surface && surface.status);
    clearNode(dom.infraHttpMeta);
    clearNode(dom.infraHeadersTbody);
    clearNode(dom.infraCookiesTbody);

    const s = surface || {};
    const kv = el("div", "kv-container");
    addKvRow(kv, "Final URL", createSafeHttpsNode(s.final_url));
    addKvRow(
      kv,
      "HTTP Status",
      s.status_code !== null && s.status_code !== undefined
        ? el("span", "badge mono badge-info", String(s.status_code))
        : "—"
    );
    addKvRow(kv, "Page Title", s.title || "—");

    const redirects = Array.isArray(s.redirect_chain) ? s.redirect_chain : [];
    if (redirects.length > 0) {
      const chainWrap = el("div", "badge-list");
      for (const hop of redirects) {
        chainWrap.appendChild(el("span", "badge mono badge-neutral", hop));
      }
      addKvRow(kv, "Redirect Chain", chainWrap);
    }

    const banners = s.server_banners && typeof s.server_banners === "object"
      ? Object.entries(s.server_banners)
      : [];
    if (banners.length > 0) {
      const bannerList = el("div", "badge-list");
      for (const [k, v] of banners) {
        bannerList.appendChild(el("span", "badge mono badge-warn", `${k}: ${v}`));
      }
      addKvRow(kv, "Server Banners", bannerList);
    } else {
      addKvRow(kv, "Server Banners", "None exposed");
    }

    // CORS summary
    const corsList = el("div", "badge-list");
    corsList.appendChild(
      el(
        "span",
        `badge mono ${s.cors_reflected_untrusted ? "badge-critical" : "badge-neutral"}`,
        `ACAO: ${s.cors_acao || "none"}`
      )
    );
    if (s.cors_acac) {
      corsList.appendChild(el("span", "badge mono badge-neutral", `ACAC: ${s.cors_acac}`));
    }
    if (s.cors_reflected_untrusted) {
      corsList.appendChild(
        el("span", "badge badge-critical", "Reflected Untrusted Origin")
      );
    }
    addKvRow(kv, "CORS Inspection", corsList);
    dom.infraHttpMeta.appendChild(kv);

    // Security Headers Table
    const headers = Array.isArray(s.security_headers) ? s.security_headers : [];
    if (headers.length === 0) {
      const tr = document.createElement("tr");
      const td = el("td", "muted-note", "No HTTP response headers collected.");
      td.colSpan = 3;
      tr.appendChild(td);
      dom.infraHeadersTbody.appendChild(tr);
    } else {
      for (const h of headers) {
        const tr = document.createElement("tr");
        tr.appendChild(el("td", "mono", h.name));

        const statusTd = document.createElement("td");
        statusTd.appendChild(
          el(
            "span",
            `badge ${h.present ? "badge-ok" : "badge-warn"}`,
            h.present ? "Present" : "Missing"
          )
        );
        tr.appendChild(statusTd);

        tr.appendChild(el("td", "mono", h.value || "—"));
        dom.infraHeadersTbody.appendChild(tr);
      }
    }

    // Cookies Table
    const cookies = Array.isArray(s.cookies) ? s.cookies : [];
    if (cookies.length === 0) {
      const tr = document.createElement("tr");
      const td = el("td", "muted-note", "No Set-Cookie headers observed.");
      td.colSpan = 5;
      tr.appendChild(td);
      dom.infraCookiesTbody.appendChild(tr);
    } else {
      for (const c of cookies) {
        const tr = document.createElement("tr");
        tr.appendChild(el("td", "mono", c.name));

        const httpTd = document.createElement("td");
        httpTd.appendChild(
          el(
            "span",
            `badge ${c.missing_httponly ? "badge-warn" : "badge-ok"}`,
            c.missing_httponly ? "Missing" : "OK"
          )
        );
        tr.appendChild(httpTd);

        const secTd = document.createElement("td");
        secTd.appendChild(
          el(
            "span",
            `badge ${c.missing_secure ? "badge-high" : "badge-ok"}`,
            c.missing_secure ? "Missing" : "OK"
          )
        );
        tr.appendChild(secTd);

        const ssTd = document.createElement("td");
        ssTd.appendChild(
          el(
            "span",
            `badge ${c.missing_samesite ? "badge-warn" : "badge-ok"}`,
            c.missing_samesite ? "Missing" : "OK"
          )
        );
        tr.appendChild(ssTd);

        const flags = Array.isArray(c.raw_flags) && c.raw_flags.length > 0
          ? c.raw_flags.join("; ")
          : "—";
        tr.appendChild(el("td", "mono", flags));

        dom.infraCookiesTbody.appendChild(tr);
      }
    }
  }

  function renderAttackSurfaceTab(report) {
    renderSubdomains(report);
    renderWayback(report);
    renderDiscoveryFiles(report.surface && report.surface.discovery_files);
  }

  function renderSubdomains(report) {
    const sub = report.subdomains || {};
    setCollectorPill(dom.subdomainStatusPill, sub.status);
    clearNode(dom.subdomainList);

    const all = Array.isArray(sub.subdomains) ? sub.subdomains : [];
    const sources = sub.sources && typeof sub.sources === "object" ? sub.sources : {};
    const subSources =
      sub.subdomain_sources && typeof sub.subdomain_sources === "object"
        ? sub.subdomain_sources
        : {};
    const q = state.subdomainQuery.trim().toLowerCase();
    const filtered = q
      ? all.filter((host) => String(host).toLowerCase().includes(q))
      : all;

    dom.subdomainCount.textContent = q
      ? `${filtered.length} / ${all.length}`
      : String(all.length);
    dom.copySubdomainsBtn.disabled = all.length === 0;

    if (filtered.length === 0) {
      dom.subdomainList.appendChild(
        el(
          "p",
          "muted-note",
          all.length === 0
            ? "No subdomains discovered via passive sources."
            : "No subdomains match the current search filter."
        )
      );
      return;
    }

    for (const host of filtered) {
      const item = el("div", "subdomain-item");
      item.appendChild(el("span", "subdomain-host", host));
      const hostSources = Array.isArray(subSources[host]) ? subSources[host] : [];
      if (hostSources.length > 0) {
        const srcWrap = el("div", "subdomain-sources");
        for (const src of hostSources) {
          const tone = src === "github" ? "badge-info" : "badge-neutral";
          srcWrap.appendChild(el("span", `badge ${tone}`, src));
        }
        item.appendChild(srcWrap);
      } else if (sources[host]) {
        item.appendChild(el("span", "badge badge-neutral", sources[host]));
      }
      dom.subdomainList.appendChild(item);
    }
  }

  function renderWayback(report) {
    const wb = report.wayback || {};
    setCollectorPill(dom.waybackStatusPill, wb.status);
    clearNode(dom.waybackTbody);

    const entries = Array.isArray(wb.entries) ? wb.entries : [];
    const q = state.waybackQuery.trim().toLowerCase();
    const filtered = q
      ? entries.filter((entry) => {
          const hay = [
            entry.original || "",
            entry.statuscode || "",
            entry.mimetype || "",
            entry.timestamp || "",
            formatWaybackTimestamp(entry.timestamp),
          ]
            .join(" ")
            .toLowerCase();
          return hay.includes(q);
        })
      : entries;

    dom.waybackCount.textContent = q
      ? `${filtered.length} / ${entries.length}`
      : String(entries.length);

    if (filtered.length === 0) {
      const tr = document.createElement("tr");
      const td = el(
        "td",
        "muted-note",
        entries.length === 0
          ? "No Wayback Machine snapshots returned."
          : "No Wayback URLs match the current filter."
      );
      td.colSpan = 4;
      tr.appendChild(td);
      dom.waybackTbody.appendChild(tr);
      return;
    }

    for (const entry of filtered) {
      const tr = document.createElement("tr");
      tr.appendChild(el("td", "mono", formatWaybackTimestamp(entry.timestamp)));

      const codeTd = document.createElement("td");
      const code = entry.statuscode || "—";
      const codeTone = code.startsWith("2")
        ? "badge-ok"
        : code.startsWith("3")
          ? "badge-info"
          : code.startsWith("4") || code.startsWith("5")
            ? "badge-warn"
            : "badge-neutral";
      codeTd.appendChild(el("span", `badge mono ${codeTone}`, code));
      tr.appendChild(codeTd);

      tr.appendChild(el("td", "mono", entry.mimetype || "—"));

      const urlTd = document.createElement("td");
      urlTd.appendChild(createSafeHttpsNode(entry.original));
      tr.appendChild(urlTd);

      dom.waybackTbody.appendChild(tr);
    }
  }

  function renderDiscoveryFiles(discovery) {
    const df = discovery || {};

    if (df.robots_txt_status !== null && df.robots_txt_status !== undefined) {
      dom.robotsStatus.textContent = `HTTP ${df.robots_txt_status}`;
      dom.robotsStatus.className = `badge mono ${
        df.robots_txt_status === 200 ? "badge-ok" : "badge-neutral"
      }`;
    } else {
      dom.robotsStatus.textContent = "Unavailable";
      dom.robotsStatus.className = "badge badge-neutral";
    }
    dom.robotsPreview.textContent = df.robots_txt_preview || "No robots.txt content retrieved.";

    if (df.security_txt_status !== null && df.security_txt_status !== undefined) {
      dom.securityTxtStatus.textContent = `HTTP ${df.security_txt_status}`;
      dom.securityTxtStatus.className = `badge mono ${
        df.security_txt_status === 200 ? "badge-ok" : "badge-neutral"
      }`;
    } else {
      dom.securityTxtStatus.textContent = "Unavailable";
      dom.securityTxtStatus.className = "badge badge-neutral";
    }
    dom.securityTxtPreview.textContent =
      df.security_txt_preview || "No /.well-known/security.txt content retrieved.";
  }

  function renderGitHubTab(report) {
    const gh = report.github_osint || {};
    setCollectorPill(dom.githubStatusPill, gh.status);

    const isEnhanced = gh.mode === "enhanced_token";
    if (isEnhanced) {
      dom.githubModePill.textContent = "Enhanced Token Mode";
      dom.githubModePill.className = "badge badge-ok";
      dom.githubModeHint.textContent =
        "Authenticated GitHub code search active (metadata-only: repo, path, SHA, and links; raw contents are never fetched).";
    } else {
      dom.githubModePill.textContent = "Zero-Key Basic Mode";
      dom.githubModePill.className = "badge badge-info";
      dom.githubModeHint.textContent =
        "Optional: set free read-only GITHUB_TOKEN to unlock live code dorks. Repositories, issues/PRs, profiles, and manual dork links run with zero token required.";
    }

    // Warning / notes banner
    const notes = Array.isArray(gh.notes) ? gh.notes.filter(Boolean) : [];
    clearNode(dom.githubNotesList);
    if (gh.rate_limited || notes.length > 0) {
      dom.githubWarningBanner.classList.remove("hidden");
      dom.githubWarningBadge.textContent = gh.rate_limited ? "Rate Limited" : "Notice";
      dom.githubWarningBadge.className = `badge ${gh.rate_limited ? "badge-critical" : "badge-warn"}`;

      if (gh.rate_limited && notes.length === 0) {
        dom.githubNotesList.appendChild(
          el("li", "", "GitHub API rate limit reached; partial results are shown.")
        );
      } else {
        for (const note of notes) {
          dom.githubNotesList.appendChild(el("li", "", note));
        }
      }
    } else {
      dom.githubWarningBanner.classList.add("hidden");
    }

    // One-Click GitHub Dork Launcher
    clearNode(dom.githubDorkLinks);
    const dorkLinks = Array.isArray(gh.dork_links) ? gh.dork_links : [];
    if (dorkLinks.length === 0) {
      dom.githubDorkLinks.appendChild(
        el("p", "muted-note", "No manual GitHub dork links available for this scan.")
      );
    } else {
      for (const link of dorkLinks) {
        if (isSafeGitHubUrl(link.url)) {
          const parsed = new URL(link.url);
          const anchor = el("a", "dork-link-btn");
          anchor.href = parsed.href;
          anchor.target = "_blank";
          anchor.rel = "noopener noreferrer";
          anchor.appendChild(el("span", "", link.label || link.category));
          anchor.appendChild(
            el("span", "badge badge-neutral mono", link.search_type || "search")
          );
          dom.githubDorkLinks.appendChild(anchor);
        } else {
          const fallback = el("div", "dork-link-btn");
          fallback.appendChild(el("span", "", link.label || link.category));
          fallback.appendChild(el("span", "badge badge-warn", "Blocked non-GitHub URL"));
          dom.githubDorkLinks.appendChild(fallback);
        }
      }
    }

    // Live Code Dork Hits
    clearNode(dom.githubCodeDorks);
    const codeDorks = Array.isArray(gh.code_dorks) ? gh.code_dorks : [];
    const totalDorkHits = codeDorks.reduce(
      (sum, d) => sum + (Number(d.total_count) || 0),
      0
    );
    dom.githubCodeDorksCount.textContent = String(totalDorkHits);

    if (codeDorks.length === 0) {
      const msg = isEnhanced
        ? "No code search dork categories were returned."
        : "Zero-Key Basic Mode active: live GitHub /search/code dorks require a read-only GITHUB_TOKEN. Use the One-Click GitHub Dork Launcher above to run manual queries safely in your browser.";
      dom.githubCodeDorks.appendChild(el("p", "muted-note", msg));
    } else {
      for (const cat of codeDorks) {
        const card = el("article", "dork-card");
        const head = el("div", "dork-card-head");
        head.appendChild(el("h4", "dork-card-title", cat.label || cat.category));

        const badges = el("div", "badge-list");
        const sev = cat.severity || "Low";
        badges.appendChild(el("span", `badge sev-${sev}`, sev));
        badges.appendChild(
          el(
            "span",
            `badge mono ${(Number(cat.total_count) || 0) > 0 ? "badge-warn" : "badge-neutral"}`,
            `${Number(cat.total_count) || 0} hits`
          )
        );
        head.appendChild(badges);
        card.appendChild(head);

        const matches = Array.isArray(cat.matches) ? cat.matches : [];
        if (matches.length === 0) {
          card.appendChild(el("p", "muted-note", "No matching code files reported."));
        } else {
          const ul = el("ul", "dork-matches-list");
          for (const m of matches) {
            const li = el("li", "dork-match-item");
            const linkLabel = `${m.repo || "repo"} — ${m.path || "file"}`;
            li.appendChild(createSafeGitHubNode(m.html_url, linkLabel, "safe-link mono"));
            const meta = el("div", "dork-match-meta");
            meta.appendChild(el("span", "mono", `repo: ${m.repo || "—"}`));
            if (m.sha) {
              meta.appendChild(el("span", "mono", `sha: ${String(m.sha).slice(0, 10)}`));
            }
            li.appendChild(meta);
            ul.appendChild(li);
          }
          card.appendChild(ul);
        }
        dom.githubCodeDorks.appendChild(card);
      }
    }

    renderGitHubMetadataTables(report);
  }

  function renderGitHubMetadataTables(report) {
    const gh = report.github_osint || {};
    const q = state.githubQuery.trim().toLowerCase();

    // 1. Repositories
    clearNode(dom.githubReposTbody);
    const allRepos = Array.isArray(gh.repositories) ? gh.repositories : [];
    const filteredRepos = q
      ? allRepos.filter((r) =>
          [r.full_name || "", r.description || "", r.language || ""]
            .join(" ")
            .toLowerCase()
            .includes(q)
        )
      : allRepos;

    dom.githubReposCount.textContent = q
      ? `${filteredRepos.length} / ${allRepos.length}`
      : String(allRepos.length);

    if (filteredRepos.length === 0) {
      const tr = document.createElement("tr");
      const td = el(
        "td",
        "muted-note",
        allRepos.length === 0
          ? "No matching public GitHub repositories found."
          : "No repositories match the current filter."
      );
      td.colSpan = 5;
      tr.appendChild(td);
      dom.githubReposTbody.appendChild(tr);
    } else {
      for (const repo of filteredRepos) {
        const tr = document.createElement("tr");
        const nameTd = document.createElement("td");
        nameTd.appendChild(createSafeGitHubNode(repo.html_url, repo.full_name));
        tr.appendChild(nameTd);

        tr.appendChild(el("td", "", repo.description || "—"));
        tr.appendChild(el("td", "mono", repo.language || "—"));
        tr.appendChild(el("td", "mono", String(repo.stargazers_count ?? 0)));
        tr.appendChild(el("td", "mono", formatTimestamp(repo.updated_at)));
        dom.githubReposTbody.appendChild(tr);
      }
    }

    // 2. Issues & PRs
    clearNode(dom.githubIssuesTbody);
    const allIssues = Array.isArray(gh.issues) ? gh.issues : [];
    const filteredIssues = q
      ? allIssues.filter((it) =>
          [
            it.title || "",
            it.repository_name || "",
            it.state || "",
            it.is_pull_request ? "pr pull request" : "issue",
          ]
            .join(" ")
            .toLowerCase()
            .includes(q)
        )
      : allIssues;

    dom.githubIssuesCount.textContent = q
      ? `${filteredIssues.length} / ${allIssues.length}`
      : String(allIssues.length);

    if (filteredIssues.length === 0) {
      const tr = document.createElement("tr");
      const td = el(
        "td",
        "muted-note",
        allIssues.length === 0
          ? "No public GitHub issues or pull requests mentioning this domain."
          : "No issues or pull requests match the current filter."
      );
      td.colSpan = 5;
      tr.appendChild(td);
      dom.githubIssuesTbody.appendChild(tr);
    } else {
      for (const issue of filteredIssues) {
        const tr = document.createElement("tr");

        const typeTd = document.createElement("td");
        typeTd.appendChild(
          el(
            "span",
            `badge ${issue.is_pull_request ? "badge-info" : "badge-neutral"}`,
            issue.is_pull_request ? "PR" : "Issue"
          )
        );
        tr.appendChild(typeTd);

        const stateTd = document.createElement("td");
        const isOpen = String(issue.state || "").toLowerCase() === "open";
        stateTd.appendChild(
          el("span", `badge ${isOpen ? "badge-warn" : "badge-ok"}`, issue.state || "—")
        );
        tr.appendChild(stateTd);

        const titleTd = document.createElement("td");
        titleTd.appendChild(createSafeGitHubNode(issue.html_url, issue.title, "safe-link"));
        tr.appendChild(titleTd);

        tr.appendChild(el("td", "mono", issue.repository_name || "—"));
        tr.appendChild(el("td", "mono", formatTimestamp(issue.updated_at)));
        dom.githubIssuesTbody.appendChild(tr);
      }
    }

    // 3. Related Orgs & Users
    clearNode(dom.githubOrgsList);
    const allOrgs = Array.isArray(gh.orgs) ? gh.orgs : [];
    const filteredOrgs = q
      ? allOrgs.filter((org) =>
          [org.login || "", org.type || ""].join(" ").toLowerCase().includes(q)
        )
      : allOrgs;

    dom.githubOrgsCount.textContent = q
      ? `${filteredOrgs.length} / ${allOrgs.length}`
      : String(allOrgs.length);

    if (filteredOrgs.length === 0) {
      dom.githubOrgsList.appendChild(
        el(
          "p",
          "muted-note",
          allOrgs.length === 0
            ? "No related GitHub organizations or users found."
            : "No profiles match the current filter."
        )
      );
    } else {
      for (const org of filteredOrgs) {
        const card = el("div", "org-card");
        card.appendChild(createSafeGitHubNode(org.html_url, org.login));
        const isOrg = String(org.type || "").toLowerCase() === "organization";
        card.appendChild(
          el("span", `badge ${isOrg ? "badge-info" : "badge-neutral"}`, org.type || "User")
        );
        dom.githubOrgsList.appendChild(card);
      }
    }
  }

  function switchTab(tabName) {
    state.activeTab = tabName;
    for (const btn of dom.tabBtns) {
      const isMatch = btn.dataset.tab === tabName;
      btn.classList.toggle("active", isMatch);
      btn.setAttribute("aria-selected", isMatch ? "true" : "false");
    }
    for (const [key, panel] of Object.entries(dom.tabPanels)) {
      const isMatch = key === tabName;
      panel.classList.toggle("active", isMatch);
      panel.classList.toggle("hidden", !isMatch);
    }
  }

  async function copyAllSubdomains() {
    if (!state.currentReport || !state.currentReport.subdomains) {
      return;
    }
    const list = state.currentReport.subdomains.subdomains || [];
    if (list.length === 0) {
      return;
    }
    const text = list.join("\n");
    const originalLabel = "Copy All Subdomains";
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
      } else {
        const ta = document.createElement("textarea");
        ta.value = text;
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.select();
        document.execCommand("copy");
        document.body.removeChild(ta);
      }
      dom.copySubdomainsBtn.textContent = `Copied ${list.length}!`;
      setTimeout(() => {
        dom.copySubdomainsBtn.textContent = originalLabel;
      }, 1800);
    } catch (_err) {
      showError("Clipboard Error", "Unable to write subdomains to clipboard.");
    }
  }

  function bindEvents() {
    dom.reconForm.addEventListener("submit", (ev) => {
      ev.preventDefault();
      if (!state.isScanning) {
        runRecon(dom.domainInput.value, dom.refreshCheckbox.checked);
      }
    });

    dom.errorDismissBtn.addEventListener("click", hideError);

    document.querySelectorAll(".quick-domain-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        dom.domainInput.value = btn.dataset.domain || "";
        dom.domainInput.focus();
      });
    });

    dom.printReportBtn.addEventListener("click", () => {
      window.print();
    });

    for (const btn of dom.tabBtns) {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    }

    dom.findingsFilterGroup.addEventListener("click", (ev) => {
      const btn = ev.target.closest(".filter-btn");
      if (!btn || !btn.dataset.severity) {
        return;
      }
      setSeverityFilter(btn.dataset.severity);
    });

    dom.findingsSort.addEventListener("change", () => {
      state.sortOrder = dom.findingsSort.value;
      if (state.currentReport) {
        renderFindingsList(state.currentReport);
      }
    });

    dom.toggleExpandFindingsBtn.addEventListener("click", () => {
      if (!state.currentReport || !Array.isArray(state.currentReport.findings)) {
        return;
      }
      state.allExpanded = !state.allExpanded;
      state.expandedFindings.clear();
      if (state.allExpanded) {
        for (const f of state.currentReport.findings) {
          state.expandedFindings.add(f.id || f.title);
        }
        dom.toggleExpandFindingsBtn.textContent = "Collapse All";
      } else {
        dom.toggleExpandFindingsBtn.textContent = "Expand All";
      }
      renderFindingsList(state.currentReport);
    });

    dom.subdomainSearch.addEventListener("input", () => {
      state.subdomainQuery = dom.subdomainSearch.value;
      if (state.currentReport) {
        renderSubdomains(state.currentReport);
      }
    });

    dom.copySubdomainsBtn.addEventListener("click", copyAllSubdomains);

    dom.waybackSearch.addEventListener("input", () => {
      state.waybackQuery = dom.waybackSearch.value;
      if (state.currentReport) {
        renderWayback(state.currentReport);
      }
    });

    dom.githubSearch.addEventListener("input", () => {
      state.githubQuery = dom.githubSearch.value;
      if (state.currentReport) {
        renderGitHubMetadataTables(state.currentReport);
      }
    });

    dom.refreshHistoryBtn.addEventListener("click", loadHistory);

    dom.historyToggleBtn.addEventListener("click", () => {
      const collapsed = dom.workspaceLayout.classList.contains("history-collapsed");
      setHistoryOpen(collapsed);
    });

    dom.historyCloseBtn.addEventListener("click", () => setHistoryOpen(false));
    dom.drawerBackdrop.addEventListener("click", () => setHistoryOpen(false));

    // Auth modal events
    dom.authKeyBtn.addEventListener("click", () => openAuthModal(""));
    dom.authModalClose.addEventListener("click", () => closeAuthModal(true));
    dom.authModalCancel.addEventListener("click", () => closeAuthModal(true));
    dom.authKeyToggle.addEventListener("click", () => {
      const show = dom.authKeyInput.type === "password";
      dom.authKeyInput.type = show ? "text" : "password";
      dom.authKeyToggle.textContent = show ? "Hide" : "Show";
    });
    dom.authKeyClear.addEventListener("click", () => {
      setStoredAccessKey("");
      dom.authKeyInput.value = "";
      closeAuthModal(true);
    });
    dom.authModalForm.addEventListener("submit", (ev) => {
      ev.preventDefault();
      const entered = dom.authKeyInput.value.trim();
      if (!entered) {
        dom.authModalError.textContent = "Please enter a non-empty access key.";
        dom.authModalError.classList.remove("hidden");
        return;
      }
      setStoredAccessKey(entered);
      const retry = state.pendingRetryFn;
      closeAuthModal(false);
      state.pendingRetryFn = null;
      if (typeof retry === "function") {
        retry();
      }
    });

    document.addEventListener("keydown", (ev) => {
      if (ev.key === "Escape") {
        if (!dom.authModal.classList.contains("hidden")) {
          closeAuthModal(true);
        } else if (
          isDrawerViewport() &&
          !dom.workspaceLayout.classList.contains("history-collapsed")
        ) {
          setHistoryOpen(false);
        }
      }
    });

    window.addEventListener("resize", () => {
      if (!isDrawerViewport()) {
        dom.drawerBackdrop.classList.add("hidden");
      }
    });
  }

  function init() {
    if (isDrawerViewport()) {
      setHistoryOpen(false);
    }
    bindEvents();
    updateAuthKeyButton();
    checkHealth();
    loadHistory();
  }

  init();
})();
