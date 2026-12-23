// ProofTrail web UI: thin client over the JSON API in prooftrail/server.py.
// The session token lives in sessionStorage only, so closing the tab
// signs the browser out. No document content is ever rendered on the
// Verify tab: that view shows hashes, actors and timestamps only.
"use strict";

const $ = (id) => document.getElementById(id);

function token() {
  return sessionStorage.getItem("pt-token");
}

function setToken(value) {
  if (value) {
    sessionStorage.setItem("pt-token", value);
  } else {
    sessionStorage.removeItem("pt-token");
    sessionStorage.removeItem("pt-demo-request");
    currentProjectId = null;
    demoGeneration += 1;
    $("guided-demo-panel").hidden = true;
    clearAgentReport();
  }
  refreshAuthState();
}

function setStatus(message) {
  $("status").textContent = message;
}

function showError(error) {
  setStatus("Error: " + (error.message || error));
}

async function api(path, options) {
  const opts = options || {};
  const headers = { "Content-Type": "application/json" };
  const current = token();
  if (current) {
    headers["Authorization"] = "Bearer " + current;
  }
  const response = await fetch(path, {
    method: opts.method || "GET",
    headers: headers,
    body: opts.body ? JSON.stringify(opts.body) : undefined,
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(data.error || ("request failed: " + response.status));
  }
  return data;
}

const SECTIONS = [
  "auth", "projects", "versions", "verify", "agents",
  "diff", "declarations", "export", "bundle",
];

function showSection(name) {
  if (name !== "agents") stopActivityFeed();
  for (const section of SECTIONS) {
    $("section-" + section).hidden = section !== name;
  }
}

function refreshAuthState() {
  const signedIn = Boolean(token());
  $("auth-state").textContent = signedIn ? "Signed in." : "Not signed in.";
  $("button-logout").hidden = !signedIn;
  // The second-factor form is only ever shown by the login handler
  // itself, so any token change (sign-in or sign-out) hides it again.
  $("form-totp").hidden = true;
}

// The pending second-factor token lives in memory only: it expires in
// five minutes and must never survive in storage.
let pendingTotpToken = null;

function onSubmit(id, handler) {
  $(id).addEventListener("submit", async (event) => {
    event.preventDefault();
    try {
      await handler();
    } catch (error) {
      showError(error);
    }
  });
}

function initAuth() {
  onSubmit("form-register", async () => {
    await api("/api/users", {
      method: "POST",
      body: {
        username: $("register-username").value,
        name: $("register-name").value,
        password: $("register-password").value,
      },
    });
    $("register-password").value = "";
    setStatus("Registered. Sign in to continue.");
  });

  onSubmit("form-login", async () => {
    const result = await api("/api/sessions", {
      method: "POST",
      body: {
        username: $("login-username").value,
        password: $("login-password").value,
      },
    });
    $("login-password").value = "";
    if (result.totp_required) {
      pendingTotpToken = result.pending_token;
      $("form-totp").hidden = false;
      setStatus("Second factor required.");
      return;
    }
    pendingTotpToken = null;
    setToken(result.token);
    setStatus("Signed in.");
  });

  onSubmit("form-totp", async () => {
    const result = await api("/api/sessions/totp", {
      method: "POST",
      body: {
        pending_token: pendingTotpToken,
        code: $("totp-code").value,
      },
    });
    $("totp-code").value = "";
    pendingTotpToken = null;
    setToken(result.token);
    setStatus("Signed in.");
  });

  onSubmit("form-change-password", async () => {
    await api("/api/users/password", {
      method: "POST",
      body: {
        old_password: $("password-old").value,
        new_password: $("password-new").value,
      },
    });
    $("password-old").value = "";
    $("password-new").value = "";
    setStatus("Password changed. Your other sessions were signed out.");
  });

  $("button-logout").addEventListener("click", async () => {
    try {
      await api("/api/sessions/revoke", { method: "POST" });
    } catch (error) {
      showError(error);
    }
    pendingTotpToken = null;
    setToken(null);
    setStatus("Signed out.");
  });
}

// The project every other tab acts on. It is set only by picking a
// project from the list, never guessed from a URL or a stored id.
let currentProjectId = null;

async function loadSection(section) {
  if (section === "projects") {
    await loadProjects();
  } else if (section === "versions") {
    await loadVersions();
  } else if (section === "verify") {
    await loadVerify();
  } else if (section === "agents") {
    await loadAgents();
  } else if (section === "diff") {
    await loadDiffOptions();
  } else if (section === "declarations") {
    await loadDeclarations();
  } else if (section === "export") {
    await loadExportSection();
  }
}

function renderList(elementId, items, render) {
  const list = $(elementId);
  list.innerHTML = "";
  for (const item of items) {
    const entry = document.createElement("li");
    entry.textContent = render(item);
    list.appendChild(entry);
  }
  if (items.length === 0) {
    const entry = document.createElement("li");
    entry.textContent = "None.";
    list.appendChild(entry);
  }
}

function fillVersionSelect(selectId, versions, includeBlank) {
  const select = $(selectId);
  select.innerHTML = "";
  if (includeBlank !== false) {
    const blank = document.createElement("option");
    blank.value = "";
    blank.textContent = "(latest vs parent)";
    select.appendChild(blank);
  }
  for (const version of versions) {
    const option = document.createElement("option");
    option.value = version.content_id;
    option.textContent = (version.label || version.content_id)
      + " — " + version.timestamp;
    select.appendChild(option);
  }
}

async function loadExportSection() {
  const [mine, trail] = await Promise.all([
    api("/api/sessions"),
    api("/api/sessions/audit?limit=50&offset=0"),
  ]);
  const sessionList = $("session-list");
  sessionList.innerHTML = "";
  for (const session of mine.sessions) {
    let line = session.session_id + (session.current ? " (this session)" : "");
    const extras = [];
    if (session.remote_addr) {
      extras.push(session.remote_addr);
    }
    if (session.user_agent) {
      extras.push(session.user_agent);
    }
    // Sessions expire after 24 hours and after 30 idle minutes, so
    // the list shows when each one was created, last seen and when
    // it stops working — otherwise a stale session looks live.
    if (session.created_at) {
      extras.push("created " + session.created_at);
    }
    if (session.last_seen) {
      extras.push("last seen " + session.last_seen);
    }
    if (session.expires_at) {
      extras.push("expires " + session.expires_at);
    }
    if (extras.length) {
      line += " — " + extras.join(" — ");
    }
    const item = document.createElement("li");
    item.textContent = line + " ";
    // The current session is revoked by signing out instead: revoking
    // it here would leave a dead token in this tab's storage.
    if (!session.current) {
      const revoke = document.createElement("button");
      revoke.type = "button";
      revoke.textContent = "Revoke";
      revoke.addEventListener("click", async () => {
        try {
          await api("/api/sessions/revoke-one", {
            method: "POST",
            body: { session_id: session.session_id },
          });
          setStatus("Session revoked.");
          await loadExportSection();
        } catch (error) {
          showError(error);
        }
      });
      item.appendChild(revoke);
    }
    sessionList.appendChild(item);
  }
  if (mine.sessions.length === 0) {
    const item = document.createElement("li");
    item.textContent = "None.";
    sessionList.appendChild(item);
  }
  // Audit events carry their kind in "event", not "type": the old
  // render read event.type and showed "undefined" for every row.
  renderList("audit-list", trail.events, (event) =>
    event.event + " — " + event.timestamp
    + (event.detail ? " — " + event.detail : ""));
}

function initExport() {
  onSubmit("form-export", async () => {
    if (!currentProjectId) {
      setStatus("Pick a project on the Projects tab first.");
      return;
    }
    const claim = $("export-claim").value;
    const query = claim ? "?claim=" + encodeURIComponent(claim) : "";
    const bundle = await api(
      "/api/projects/" + currentProjectId + "/export" + query);
    $("export-output").textContent = JSON.stringify(bundle, null, 2);
    setStatus("Evidence bundle built. Copy or save the JSON above.");
  });
}

async function loadDeclarations() {
  if (!currentProjectId) {
    setStatus("Pick a project on the Projects tab first.");
    return;
  }
  const base = "/api/projects/" + currentProjectId;
  const [versions, decls, cmap] = await Promise.all([
    api(base + "/versions"),
    api(base + "/declarations?limit=50&offset=0"),
    api(base + "/contributions?limit=50&offset=0"),
  ]);
  fillVersionSelect("declare-version", versions.versions, false);
  renderList("declaration-list", decls.declarations, (decl) =>
    decl.version_label + " — " + decl.tool + " — by " + decl.actor_id
    + (decl.prompt_summary ? " — " + decl.prompt_summary : ""));
  const coverage = Object.entries(cmap.coverage_pct)
    .map(([source, pct]) => source + ": " + pct + "%").join(", ");
  $("contribution-coverage").textContent = "Coverage over "
    + cmap.total_segments + " segments: " + coverage
    + (cmap.caveat ? " (" + cmap.caveat + ")" : "");
  renderList("contribution-segments", cmap.segments, (segment) =>
    segment.source + " — first seen in " + segment.first_seen_version
    + " — " + segment.text);
}

function initDeclarations() {
  onSubmit("form-declare", async () => {
    if (!currentProjectId) {
      setStatus("Pick a project on the Projects tab first.");
      return;
    }
    await api("/api/projects/" + currentProjectId + "/declarations", {
      method: "POST",
      body: {
        content_id: $("declare-version").value,
        tool: $("declare-tool").value,
        prompt_summary: $("declare-summary").value,
      },
    });
    $("declare-tool").value = "";
    $("declare-summary").value = "";
    setStatus("AI use declared.");
    await loadDeclarations();
  });
}

async function loadDiffOptions() {
  if (!currentProjectId) {
    setStatus("Pick a project on the Projects tab first.");
    return;
  }
  const data = await api("/api/projects/" + currentProjectId + "/versions");
  fillVersionSelect("diff-from", data.versions);
  fillVersionSelect("diff-to", data.versions);
}

function initDiff() {
  $("button-diff").addEventListener("click", async () => {
    if (!currentProjectId) {
      setStatus("Pick a project on the Projects tab first.");
      return;
    }
    try {
      const params = new URLSearchParams();
      if ($("diff-from").value) {
        params.set("from", $("diff-from").value);
      }
      if ($("diff-to").value) {
        params.set("to", $("diff-to").value);
      }
      const query = params.toString();
      const data = await api("/api/projects/" + currentProjectId + "/diff"
        + (query ? "?" + query : ""));
      $("diff-summary").textContent = data.summary;
      renderList("diff-added", data.added, (line) => line);
      renderList("diff-removed", data.removed, (line) => line);
      setStatus("Diff shown.");
    } catch (error) {
      showError(error);
    }
  });
}

// Paging state for the ledger events on the Verify tab. Opening the
// tab resets to the first page; Load more appends the next page.
let eventOffset = 0;
const EVENT_PAGE = 20;

function renderEvents(events) {
  const list = $("verify-events");
  for (const event of events) {
    const entry = document.createElement("li");
    entry.textContent = event.type + " — " + (event.actor || "?")
      + " — " + event.timestamp;
    list.appendChild(entry);
  }
}

async function loadMoreEvents() {
  if (!currentProjectId) {
    setStatus("Pick a project on the Projects tab first.");
    return;
  }
  const data = await api("/api/projects/" + currentProjectId
    + "/events?limit=" + EVENT_PAGE + "&offset=" + eventOffset);
  renderEvents(data.events);
  eventOffset += data.events.length;
  $("button-events-more").hidden = eventOffset >= data.total;
}

function initVerify() {
  $("button-events-more").addEventListener("click", async () => {
    try {
      await loadMoreEvents();
    } catch (error) {
      showError(error);
    }
  });
}

async function loadVerify() {
  if (!currentProjectId) {
    setStatus("Pick a project on the Projects tab first.");
    return;
  }
  const base = "/api/projects/" + currentProjectId;
  const [page, people, recent] = await Promise.all([
    api(base + "/verify"),
    api(base + "/collaborators"),
    api(base + "/events?limit=" + EVENT_PAGE + "&offset=0"),
  ]);
  eventOffset = 0;
  $("verify-valid").textContent = page.ledger_valid
    ? "Ledger valid: every version hash and signature checks out."
    : "Ledger problems: " + page.ledger_problems.join("; ");
  renderList("verify-chain", page.versions, (version) => {
    let line = (version.label || version.content_id) + " — "
      + version.content_id + " — by " + version.actor + " at "
      + version.timestamp;
    if (version.change) {
      line += " — " + JSON.stringify(version.change);
    }
    return line;
  });
  renderList("verify-self-approvals", page.self_approvals, (entry) =>
    (entry.approver || entry.actor || "?") + " approved own version "
    + (entry.content_id || ""));
  renderList("verify-contributors", people.collaborators, (person) =>
    person.name + (person.is_creator ? " (creator)" : ""));
  $("verify-events").innerHTML = "";
  renderEvents(recent.events);
  eventOffset = recent.events.length;
  $("button-events-more").hidden = eventOffset >= recent.total;
  setStatus("Verification for " + page.title + " (" + recent.total
    + " ledger events).");
}

const AGENT_NAMES = {
  orchestrator: "Trailboss",
  verifier: "Verity",
  detective: "Sleuth",
  cartographer: "Mapper",
  narrator: "Scribe",
};

function agentDisplayName(agentId) {
  return AGENT_NAMES[agentId] || agentId;
}

function renderAgentReport(report) {
  $("agent-report-verdict").textContent = "Run " + report.run_id
    + " — " + report.task_kind + " — verdict: " + report.verdict + ".";
  renderList("agent-report-summaries",
    Object.entries(report.summaries), ([agentId, summary]) =>
      agentDisplayName(agentId) + ": " + summary);
  renderList("agent-report-findings", report.findings, (finding) =>
    "[" + finding.severity + "] " + agentDisplayName(finding.agent_id)
    + ": " + finding.message
    + (finding.evidence.length
      ? " (" + finding.evidence.join("; ") + ")" : ""));
}

async function loadAgents() {
  if (!currentProjectId) {
    setStatus("Pick a project on the Projects tab first.");
    return;
  }
  const projectId = currentProjectId;
  const runToken = token();
  const data = await api("/api/projects/" + projectId
    + "/agents/runs?limit=20&offset=0");
  if (projectId !== currentProjectId || runToken !== token()) return;
  $("agent-project").textContent = "Project: " + currentProjectId;
  renderList("agent-runs-list", data.runs, (run) =>
    run.run_id + " — " + run.task_kind + " — " + run.status
    + " — " + run.findings_count + " finding(s) — started "
    + run.started_at);
  startActivityFeed();
}

async function runAgentTeam(kind) {
  if (demoBusy || manualAgentBusy) return;
  const projectId = currentProjectId;
  const runToken = token();
  if (!currentProjectId) {
    setStatus("Pick a project on the Projects tab first.");
    return;
  }
  manualAgentBusy = true;
  setDemoControls();
  $("agent-run-status").textContent = "Running the agent team…";
  try {
    const report = await api("/api/projects/" + currentProjectId
      + "/agents/run", { method: "POST", body: { kind } });
    if (projectId !== currentProjectId || runToken !== token()) return;
    renderAgentReport(report);
    $("agent-run-status").textContent = "Run finished: verdict "
      + report.verdict + ".";
    await loadAgents();
  } catch (error) {
    $("agent-run-status").textContent = "";
    if (projectId === currentProjectId && runToken === token()) showError(error);
  } finally {
    manualAgentBusy = false;
    setDemoControls();
  }
}

let demoBusy = false;
let manualAgentBusy = false;
let demoGeneration = 0;

function clearAgentReport() {
  $("agent-report-verdict").textContent = "No report in this view yet.";
  $("agent-run-status").textContent = "";
  for (const id of ["agent-report-summaries", "agent-report-findings",
    "agent-runs-list", "activity-list"]) $(id).textContent = "";
}

function setDemoControls() {
  const busy = demoBusy || manualAgentBusy;
  for (const id of ["button-guided-demo", "button-resume-demo", "button-fresh-demo",
    "button-run-verify", "button-run-dispute"]) $(id).disabled = busy;
  $("guided-demo-panel").setAttribute("aria-busy", String(demoBusy));
}

function demoStep(id, state) {
  $("demo-step-" + id).dataset.state = state;
}

async function startFreshDemo() {
  // Do not drop a pending request's idempotency key or replace its project.
  if (demoBusy || manualAgentBusy) return;
  if (!token()) return runGuidedDemo();
  sessionStorage.removeItem("pt-demo-request");
  await runGuidedDemo();
}

async function runGuidedDemo() {
  if (demoBusy || manualAgentBusy) return;
  if (!token()) {
    showSection("auth");
    setStatus("Sign in or register, then choose Run guided demo on Projects.");
    return;
  }
  const runToken = token();
  const generation = ++demoGeneration;
  let projectId = null;
  const previousProjectId = currentProjectId;
  function stillCurrent() {
    if (runToken !== token() || generation !== demoGeneration ||
      (projectId ? currentProjectId !== projectId : currentProjectId !== previousProjectId)) throw new Error("Demo paused: the account or selected project changed.");
  }
  demoBusy = true;
  setDemoControls();
  clearAgentReport();
  $("guided-demo-panel").hidden = false;
  $("button-resume-demo").hidden = true;
  for (const step of ["sample", "verify", "dispute", "ledger"]) demoStep(step, "pending");
  showSection("agents");
  try {
    let requestId = sessionStorage.getItem("pt-demo-request");
    if (!requestId || !/^[0-9a-f]{32}$/.test(requestId)) {
      requestId = crypto.randomUUID().replaceAll("-", "");
      sessionStorage.setItem("pt-demo-request", requestId);
    }
    demoStep("sample", "running");
    $("guided-demo-status").textContent = "Preparing signed sample history…";
    const sample = await api("/api/demo/projects", {method: "POST", body: {request_id: requestId}});
    stillCurrent();
    projectId = sample.project_id;
    currentProjectId = projectId;
    $("versions-project").textContent = "Selected: " + sample.title;
    await loadAgents();
    await loadActivity();
    stillCurrent();
    if (sample.matches_scenario !== true) {
      demoStep("sample", "paused");
      $("guided-demo-status").textContent = "This sample has been edited. Your changes are preserved. Choose Start fresh sample to run the original scenario, or inspect this project in Versions and Verify.";
      setStatus("Guided demo paused: the saved sample changed. Your edits and prior runs are preserved.");
      return;
    }
    demoStep("sample", "done");
    for (const [step, kind, label] of [
      ["verify", "verify_project", "Verifying hashes, signatures and anomalies…"],
      ["dispute", "build_dispute_case", "Mapping contributions and building the dispute case…"],
    ]) {
      stillCurrent();
      demoStep(step, "running");
      $("guided-demo-status").textContent = label;
      const history = await api("/api/projects/" + projectId + "/agents/runs?limit=200&offset=0");
      stillCurrent();
      if (!history.runs.some(run => run.task_kind === kind && run.status === "finished")) {
        const report = await api("/api/projects/" + projectId + "/agents/run", {method: "POST", body: {kind}});
        stillCurrent();
        renderAgentReport(report);
      }
      demoStep(step, "done");
      await loadAgents();
      await loadActivity();
    }
    stillCurrent();
    demoStep("ledger", "running");
    $("guided-demo-status").textContent = "Checking that the signed ledger still verifies…";
    const verification = await api("/api/projects/" + projectId + "/verify");
    stillCurrent();
    if (!verification.ledger_valid) throw new Error("Ledger verification failed. Review Verify before continuing.");
    demoStep("ledger", "done");
    $("guided-demo-status").textContent = "Demo complete — three versions, two finished agent tasks, ledger valid. Explore Findings, Past runs, Activity, Versions and Verify.";
    if (!$("agent-report-findings").textContent) $("agent-report-verdict").textContent = "Tasks completed previously. See Past runs; run a task manually for a fresh report.";
    setStatus("Guided demo complete. This is synthetic sample history, not evidence of real authorship.");
  } catch (error) {
    if (runToken === token() && generation === demoGeneration) {
      for (const step of ["sample", "verify", "dispute", "ledger"]) {
        if ($("demo-step-" + step).dataset.state === "running") demoStep(step, "paused");
      }
      $("guided-demo-status").textContent = "Demo paused. " + error.message + " Resume checks saved history before repeating a task.";
      $("button-resume-demo").hidden = false;
      showError(error);
    }
  } finally {
    demoBusy = false;
    setDemoControls();
  }
}

function initAgents() {
  $("button-fresh-demo").addEventListener("click", startFreshDemo);
  $("button-guided-demo").addEventListener("click", runGuidedDemo);
  $("button-resume-demo").addEventListener("click", runGuidedDemo);
  $("button-run-verify").addEventListener("click", async () => {
    await runAgentTeam("verify_project");
  });
  $("button-run-dispute").addEventListener("click", async () => {
    await runAgentTeam("build_dispute_case");
  });
  $("button-activity-refresh").addEventListener("click", async () => {
    try { await loadActivity(); } catch (error) { showError(error); }
  });
}

// Live activity feed: the project's newest ledger events and agent
// runs merged into one timeline, newest first. The server has no
// push channel, so the feed polls every 10 seconds while the Agent
// team tab is open and stops itself once the tab is left.
let activityTimer = null;
const ACTIVITY_REFRESH_MS = 10000;

function mergeActivity(events, runs) {
  const entries = [];
  for (const event of events) {
    entries.push({
      when: event.timestamp || "",
      text: event.type + " — " + (event.actor || "?"),
    });
  }
  for (const run of runs) {
    entries.push({
      when: run.finished_at || run.started_at || "",
      text: "Agent run " + run.run_id + " — " + run.task_kind
        + " — " + run.status + " — " + run.findings_count
        + " finding(s)",
    });
  }
  entries.sort((a, b) => (a.when < b.when ? 1 : a.when > b.when ? -1 : 0));
  return entries.slice(0, 20);
}

async function loadActivity() {
  if (!currentProjectId) {
    return;
  }
  const projectId = currentProjectId;
  const runToken = token();
  const [recent, runs] = await Promise.all([
    api("/api/projects/" + projectId
      + "/events?limit=20&offset=0"),
    api("/api/projects/" + projectId
      + "/agents/runs?limit=10&offset=0"),
  ]);
  if (projectId !== currentProjectId || runToken !== token()) return;
  renderList("activity-list",
    mergeActivity(recent.events, runs.runs),
    (entry) => entry.when + " — " + entry.text);
}

function stopActivityFeed() {
  if (activityTimer !== null) {
    clearInterval(activityTimer);
    activityTimer = null;
  }
}

function startActivityFeed() {
  stopActivityFeed();
  loadActivity().catch(showError);
  activityTimer = setInterval(() => {
    if ($("section-agents").hidden) {
      stopActivityFeed();
      return;
    }
    loadActivity().catch(showError);
  }, ACTIVITY_REFRESH_MS);
}

// Paging state for the versions list. A fresh load (project select,
// upload) resets to the first page; Load more appends the next page.
let versionOffset = 0;
const VERSION_PAGE = 50;
let versionsGeneration = 0;
let versionsOwner = null;
let versionRequest = null;

function versionsRequestIsCurrent(request) {
  return request.generation === versionsGeneration
    && request.projectId === currentProjectId
    && request.sessionToken === token();
}

async function loadVersions(reset) {
  const list = $("version-list");
  const more = $("button-versions-more");
  const projectId = currentProjectId;
  const sessionToken = token();
  const ownerChanged = !versionsOwner || versionsOwner.projectId !== projectId
    || versionsOwner.sessionToken !== sessionToken;
  const fresh = reset !== false || ownerChanged || !projectId || !sessionToken;
  if (fresh) {
    versionsGeneration += 1;
    versionsOwner = {projectId, sessionToken};
    versionRequest = null;
    versionOffset = 0;
    list.innerHTML = "";
    more.hidden = true;
    more.disabled = false;
  }
  if (!projectId || !sessionToken) {
    setStatus("Sign in and pick a project on the Projects tab first.");
    return;
  }
  // Only one page may be in flight for the current history. A reset supersedes
  // any earlier read, including a page request for the same project/session.
  if (!fresh && (versionRequest || more.hidden)) return;
  const request = {projectId, sessionToken, generation: versionsGeneration, offset: versionOffset};
  versionRequest = request;
  more.disabled = true;
  let data;
  try {
    data = await api("/api/projects/" + projectId
      + "/versions?limit=" + VERSION_PAGE + "&offset=" + request.offset);
  } catch (error) {
    if (versionsRequestIsCurrent(request)) throw error;
    return;
  } finally {
    // An obsolete completion must not unlock a newer request's control.
    if (versionRequest === request) {
      versionRequest = null;
      more.disabled = false;
    }
  }
  if (!versionsRequestIsCurrent(request)) return;
  for (const version of data.versions) {
    const item = document.createElement("li");
    item.textContent = (version.label || version.content_id) + " — "
      + version.timestamp + " — " + version.content_id
      + " (" + version.size + " bytes) ";
    const approve = document.createElement("button");
    approve.type = "button";
    approve.textContent = "Approve";
    approve.addEventListener("click", async () => {
      if (!versionsRequestIsCurrent(request)) return;
      try {
        await api("/api/projects/" + request.projectId + "/approvals", {
          method: "POST",
          body: { content_id: version.content_id },
        });
        if (versionsRequestIsCurrent(request)) setStatus("Version approved.");
      } catch (error) {
        if (versionsRequestIsCurrent(request)) showError(error);
      }
    });
    item.appendChild(approve);
    // Download uses the stored filename, so the file a reviewer
    // saves is the file that was uploaded, not a bare hash.
    const download = document.createElement("button");
    download.type = "button";
    download.textContent = "Download";
    download.addEventListener("click", async () => {
      if (!versionsRequestIsCurrent(request)) return;
      try {
        const data = await api("/api/projects/" + request.projectId
          + "/versions/content?content_id=" + encodeURIComponent(version.content_id));
        // Account/project changes invalidate a pending download. Do not create
        // a file from a response belonging to a previous signed-in identity.
        if (!versionsRequestIsCurrent(request)) return;
        const binary = atob(data.content_base64);
        const bytes = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i++) {
          bytes[i] = binary.charCodeAt(i);
        }
        const blob = new Blob([bytes], {
          // Never interpret contributor-selected MIME as executable content.
          type: "application/octet-stream",
        });
        const url = URL.createObjectURL(blob);
        const anchor = document.createElement("a");
        anchor.href = url;
        anchor.download = version.filename || version.content_id;
        anchor.click();
        URL.revokeObjectURL(url);
        setStatus("Version downloaded.");
      } catch (error) {
        if (versionsRequestIsCurrent(request)) showError(error);
      }
    });
    item.appendChild(download);
    list.appendChild(item);
  }
  versionOffset = request.offset + data.versions.length;
  $("button-versions-more").hidden = versionOffset >= data.total;
  if (versionOffset === 0) {
    const item = document.createElement("li");
    item.textContent = "No versions yet. Upload one above.";
    list.appendChild(item);
  }
}

function toBase64(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode.apply(
      null, bytes.subarray(i, i + 0x8000));
  }
  return btoa(binary);
}

function initVersions() {
  $("button-versions-more").addEventListener("click", async () => {
    try {
      await loadVersions(false);
    } catch (error) {
      showError(error);
    }
  });
  onSubmit("form-upload", async () => {
    if (!currentProjectId) {
      setStatus("Pick a project on the Projects tab first.");
      return;
    }
    const file = $("upload-file").files[0];
    if (!file) {
      setStatus("Choose a file to upload.");
      return;
    }
    const result = await api(
      "/api/projects/" + currentProjectId + "/uploads", {
        method: "POST",
        body: {
          content_base64: toBase64(await file.arrayBuffer()),
          label: $("upload-label").value,
          filename: file.name,
          content_type: file.type || "application/octet-stream",
        },
      });
    $("upload-label").value = "";
    $("upload-file").value = "";
    setStatus(result.duplicate
      ? "Already the latest version: no duplicate was recorded."
      : "Version uploaded.");
    await loadVersions();
  });
  onSubmit("form-upload-text", async () => {
    if (!currentProjectId) {
      setStatus("Pick a project on the Projects tab first.");
      return;
    }
    const text = $("upload-text").value;
    if (!text) {
      setStatus("Paste some text first.");
      return;
    }
    // btoa only takes Latin-1, so text is UTF-8 encoded first:
    // pasted text with any characters must survive the round trip.
    const result = await api(
      "/api/projects/" + currentProjectId + "/uploads", {
        method: "POST",
        body: {
          content_base64: btoa(unescape(encodeURIComponent(text))),
          label: $("upload-text-label").value,
          filename: "",
          content_type: "text/plain",
        },
      });
    $("upload-text-label").value = "";
    $("upload-text").value = "";
    setStatus(result.duplicate
      ? "Already the latest version: no duplicate was recorded."
      : "Text version uploaded.");
    await loadVersions();
  });
}

// The project whose collaborators the Projects tab is managing.
// Separate from currentProjectId, which is the project other tabs act
// on, so managing collaborators never retargets the other tabs.
let manageProjectId = null;
let manageProjectTitle = null;

async function loadCollaborators() {
  const list = $("collaborator-list");
  list.innerHTML = "";
  if (!manageProjectId) {
    $("collaborator-project").textContent = "No project selected.";
    return;
  }
  $("collaborator-project").textContent = "Collaborators of "
    + manageProjectTitle + ":";
  const data = await api("/api/projects/" + manageProjectId
    + "/collaborators");
  for (const person of data.collaborators) {
    const item = document.createElement("li");
    item.textContent = person.name + (person.is_creator ? " (creator)" : "")
      + " ";
    if (!person.is_creator) {
      const remove = document.createElement("button");
      remove.type = "button";
      remove.textContent = "Remove";
      remove.addEventListener("click", async () => {
        try {
          await api("/api/projects/" + manageProjectId
            + "/collaborators/remove", {
              method: "POST",
              body: { username: person.actor_id },
            });
          setStatus("Collaborator removed.");
          await loadCollaborators();
        } catch (error) {
          showError(error);
        }
      });
      item.appendChild(remove);
    }
    list.appendChild(item);
  }
}

function initCollaborators() {
  onSubmit("form-add-collaborator", async () => {
    if (!manageProjectId) {
      setStatus("Pick a project's Collaborators button first.");
      return;
    }
    await api("/api/projects/" + manageProjectId + "/collaborators", {
      method: "POST",
      body: { username: $("collaborator-username").value },
    });
    $("collaborator-username").value = "";
    setStatus("Collaborator added.");
    await loadCollaborators();
  });
}

async function loadProjects() {
  const query = $("project-search").value.trim();
  const params = new URLSearchParams({ limit: "50", offset: "0" });
  if (query) {
    params.set("q", query);
  }
  if ($("project-show-archived").checked) {
    params.set("include_archived", "true");
  }
  const data = await api("/api/projects?" + params.toString());
  const list = $("project-list");
  list.innerHTML = "";
  for (const project of data.projects) {
    const item = document.createElement("li");
    item.textContent = project.title + " (" + project.versions
      + " versions, " + project.collaborators.length + " collaborators)"
      + (project.archived ? " (archived)" : "") + " ";
    const select = document.createElement("button");
    select.type = "button";
    select.textContent = "Select";
    select.addEventListener("click", () => {
      currentProjectId = project.project_id;
      clearAgentReport();
      $("guided-demo-panel").hidden = true;
      $("versions-project").textContent = "Selected: " + project.title;
      showSection("versions");
      loadVersions().catch(showError);
    });
    item.appendChild(select);
    const manage = document.createElement("button");
    manage.type = "button";
    manage.textContent = "Collaborators";
    manage.addEventListener("click", () => {
      manageProjectId = project.project_id;
      manageProjectTitle = project.title;
      loadCollaborators().catch(showError);
    });
    item.appendChild(manage);
    const rename = document.createElement("button");
    rename.type = "button";
    rename.textContent = "Rename";
    rename.addEventListener("click", async () => {
      const title = prompt("New title for this project:", project.title);
      if (title === null || title.trim() === "") {
        return;
      }
      try {
        await api("/api/projects/" + project.project_id + "/rename", {
          method: "POST",
          body: { title: title.trim() },
        });
        setStatus("Project renamed.");
        await loadProjects();
      } catch (error) {
        showError(error);
      }
    });
    item.appendChild(rename);
    const archive = document.createElement("button");
    archive.type = "button";
    archive.textContent = project.archived ? "Unarchive" : "Archive";
    archive.addEventListener("click", async () => {
      try {
        await api("/api/projects/" + project.project_id
          + (project.archived ? "/unarchive" : "/archive"), {
            method: "POST",
          });
        setStatus(project.archived
          ? "Project unarchived." : "Project archived.");
        await loadProjects();
      } catch (error) {
        showError(error);
      }
    });
    item.appendChild(archive);
    list.appendChild(item);
  }
  if (data.projects.length === 0) {
    const item = document.createElement("li");
    item.textContent = "No projects yet. Create one above.";
    list.appendChild(item);
  }
}

function initProjects() {
  onSubmit("form-search-projects", async () => {
    await loadProjects();
  });
  $("project-show-archived").addEventListener("change", () => {
    loadProjects().catch(showError);
  });
  onSubmit("form-create-project", async () => {
    const result = await api("/api/projects", {
      method: "POST",
      body: { title: $("project-title").value },
    });
    $("project-title").value = "";
    setStatus("Project created.");
    await loadProjects();
    currentProjectId = result.project_id;
    clearAgentReport();
    $("guided-demo-panel").hidden = true;
  });
}

function initBundle() {
  onSubmit("form-bundle", async () => {
    let bundle;
    try {
      bundle = JSON.parse($("bundle-json").value);
    } catch (error) {
      setStatus("That is not valid JSON.");
      return;
    }
    const result = await api("/api/bundles/verify", {
      method: "POST",
      body: bundle,
    });
    $("bundle-result").textContent = result.valid
      ? "Bundle valid: its signatures and hashes check out."
      : "Bundle problems: " + result.problems.join("; ");
    setStatus(result.valid ? "Bundle verified." : "Bundle failed verification.");
  });
}

function initNav() {
  for (const section of SECTIONS) {
    $("nav-" + section).addEventListener("click", () => {
      showSection(section);
      loadSection(section).catch(showError);
    });
  }
}

document.addEventListener("DOMContentLoaded", () => {
  initNav();
  initAuth();
  initProjects();
  initCollaborators();
  initVerify();
  initAgents();
  initBundle();
  initVersions();
  initDiff();
  initDeclarations();
  initExport();
  refreshAuthState();
  showSection("auth");
});
