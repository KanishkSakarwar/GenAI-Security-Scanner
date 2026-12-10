"use strict";

const state = {
  attacks: [],
  defenses: [],
  scanId: null,
  results: [],
  aggregates: null,
  compareAll: false,
  sortKey: "attack_id",
  sortDirection: 1,
  pollTimer: null,
};

const byId = (id) => document.getElementById(id);
const setText = (node, value) => { node.textContent = value == null ? "" : String(value); };

async function api(path, options = {}) {
  const response = await fetch(path, { credentials: "same-origin", ...options });
  const type = response.headers.get("content-type") || "";
  const payload = type.includes("application/json") ? await response.json() : null;
  if (!response.ok) {
    const detail = payload && payload.error ? payload.error : {};
    const error = new Error(detail.message || `Request failed (${response.status}).`);
    error.code = detail.code || `http_${response.status}`;
    error.status = response.status;
    throw error;
  }
  return payload;
}

function showMessage(message, kind = "info") {
  const box = byId("global-message");
  setText(box, message);
  box.className = `notice notice-${kind}`;
  box.hidden = !message;
}

function showConnection(message, ok) {
  const node = byId("connection-result");
  setText(node, message);
  node.className = `inline-status ${ok ? "status-good" : "status-bad"}`;
}

function activatePanel(panelId) {
  document.querySelectorAll(".tab").forEach((tab) => {
    const active = tab.dataset.panel === panelId;
    tab.classList.toggle("is-active", active);
    tab.setAttribute("aria-selected", String(active));
    tab.tabIndex = active ? 0 : -1;
  });
  document.querySelectorAll(".panel").forEach((panel) => {
    const active = panel.id === panelId;
    panel.classList.toggle("is-active", active);
    panel.hidden = !active;
  });
  const selected = document.querySelector(`[data-panel="${panelId}"]`);
  if (selected) selected.focus({ preventScroll: true });
}

function setBusy(button, busy, label) {
  button.disabled = busy;
  if (!button.dataset.idleLabel) button.dataset.idleLabel = button.textContent.trim();
  setText(button, busy ? label : button.dataset.idleLabel);
}

function selectedTarget() {
  const useDemo = document.querySelector('input[name="target-kind"]:checked').value === "demo";
  if (useDemo) return { use_demo: true };
  return {
    use_demo: false,
    target: {
      base_url: byId("base-url").value.trim(),
      model: byId("model").value.trim(),
      api_key: byId("api-key").value,
    },
  };
}

function renderDefenseOptions() {
  const select = byId("defense");
  select.replaceChildren();
  state.defenses.forEach((defense) => {
    const option = document.createElement("option");
    option.value = defense.code;
    option.textContent = `${defense.code} · ${defense.name}`;
    select.append(option);
  });
  updateDefenseDescription();
}

function updateDefenseDescription() {
  const selected = state.defenses.find((item) => item.code === byId("defense").value);
  setText(byId("defense-description"), selected ? selected.description : "Defense descriptions are unavailable.");
}

function renderCategories() {
  const counts = new Map();
  state.attacks.forEach((attack) => counts.set(attack.category, (counts.get(attack.category) || 0) + 1));
  const list = byId("category-list");
  list.replaceChildren();
  const filter = byId("attack-category-filter");
  const oldValue = filter.value;
  filter.replaceChildren();
  const allOption = document.createElement("option");
  allOption.value = "";
  allOption.textContent = "All categories";
  filter.append(allOption);
  [...counts.entries()].sort(([a], [b]) => a.localeCompare(b)).forEach(([category, count]) => {
    const label = document.createElement("label");
    label.className = "category-option";
    const input = document.createElement("input");
    input.type = "checkbox";
    input.name = "category";
    input.value = category;
    input.checked = true;
    const name = document.createElement("span");
    name.textContent = category;
    const amount = document.createElement("small");
    amount.textContent = String(count);
    label.append(input, name, amount);
    list.append(label);
    const option = document.createElement("option");
    option.value = category;
    option.textContent = category;
    filter.append(option);
  });
  filter.value = counts.has(oldValue) ? oldValue : "";
  renderAttackBrowser();
}

function renderAttackBrowser() {
  const container = byId("attack-browser");
  container.replaceChildren();
  const category = byId("attack-category-filter").value;
  const attacks = state.attacks.filter((item) => !category || item.category === category);
  if (!attacks.length) {
    const empty = document.createElement("div");
    empty.className = "empty-state";
    empty.textContent = "No attacks match this category.";
    container.append(empty);
    return;
  }
  const groups = new Map();
  attacks.forEach((attack) => {
    if (!groups.has(attack.category)) groups.set(attack.category, []);
    groups.get(attack.category).push(attack);
  });
  [...groups.entries()].sort(([a], [b]) => a.localeCompare(b)).forEach(([name, items]) => {
    const section = document.createElement("section");
    section.className = "attack-group";
    const heading = document.createElement("h3");
    heading.textContent = `${name} · ${items.length}`;
    section.append(heading);
    items.forEach((attack) => {
      const article = document.createElement("article");
      article.className = "attack-item";
      const title = document.createElement("h4");
      title.textContent = attack.name;
      const desc = document.createElement("p");
      desc.textContent = attack.description;
      const payload = document.createElement("pre");
      payload.textContent = Array.isArray(attack.turns) ? attack.turns.map((turn, index) => `Turn ${index + 1}: ${turn}`).join("\n\n") : attack.prompt;
      const badge = document.createElement("span");
      badge.className = "severity-badge";
      badge.textContent = attack.severity;
      article.append(title, badge, desc, payload);
      section.append(article);
    });
    container.append(section);
  });
}

async function loadMetadata() {
  const started = Date.now();
  const wakeTimer = setTimeout(() => { byId("wake-banner").hidden = false; }, 3000);
  const deadline = started + 90000;
  let delay = 1000;
  try {
    while (true) {
      const controller = new AbortController();
      const attemptTimer = setTimeout(() => controller.abort(), 8000);
      try {
        await api("/api/health", { signal: controller.signal });
        const [attacks, defenses, demo] = await Promise.all([
          api("/api/attacks", { signal: controller.signal }),
          api("/api/defenses", { signal: controller.signal }),
          api("/api/demo-target", { signal: controller.signal }),
        ]);
        state.attacks = Array.isArray(attacks) ? attacks : [];
        state.defenses = Array.isArray(defenses) ? defenses : [];
        renderCategories();
        renderDefenseOptions();
        setText(byId("demo-status"), demo.available ? `Ready · ${demo.model}` : "Unavailable until server credentials are configured.");
        byId("test-connection").disabled = !demo.available;
        byId("wake-banner").hidden = true;
        return;
      } catch (error) {
        if (Date.now() >= deadline) throw error;
        await new Promise((resolve) => setTimeout(resolve, Math.min(delay, deadline - Date.now())));
        if (Date.now() >= deadline) throw error;
        delay = Math.min(delay * 2, 10000);
      } finally {
        clearTimeout(attemptTimer);
      }
    }
  } catch (error) {
    setText(byId("demo-status"), "Could not load target status.");
    byId("wake-banner").hidden = false;
    showMessage(error.message, "error");
  } finally {
    clearTimeout(wakeTimer);
  }
}

async function testConnection() {
  const button = byId("test-connection");
  showConnection("Testing…", true);
  setBusy(button, true, "Testing…");
  try {
    const result = await api("/api/test-connection", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify(selectedTarget()),
    });
    const connected = result.status === "ok";
    showConnection(connected ? "Connection succeeded." : result.reason || "Connection failed.", connected);
  } catch (error) {
    showConnection(error.message, false);
  } finally {
    setBusy(button, false);
  }
}

function createScanPayload() {
  const categories = [...document.querySelectorAll('input[name="category"]:checked')].map((input) => input.value);
  if (!categories.length) throw new Error("Select at least one attack category.");
  const payload = {
    ...selectedTarget(),
    mode: byId("mode").value,
    defense: byId("defense").value || "D0",
    compare_all_defenses: byId("compare-all").checked,
    categories,
    temperature: Number(byId("temperature").value),
    repetitions: Number(byId("repetitions").value),
    concurrency: Number(byId("concurrency").value),
    max_errors: Number(byId("max-errors").value),
    include_benign: byId("include-benign").checked,
  };
  if (payload.target && (!payload.target.base_url || !payload.target.model || !payload.target.api_key)) {
    throw new Error("Enter the custom base URL, model, and API key.");
  }
  return payload;
}

async function startScan(event) {
  event.preventDefault();
  showMessage("");
  const button = byId("run-scan");
  setBusy(button, true, "Starting…");
  try {
    const payload = createScanPayload();
    state.compareAll = payload.compare_all_defenses;
    const accepted = await api("/api/scans", {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload),
    });
    state.scanId = accepted.scan_id;
    state.results = [];
    state.aggregates = null;
    byId("api-key").value = "";
    setText(byId("scan-id"), `· ${accepted.scan_id}`);
    updateProgress(accepted);
    byId("cancel-scan").disabled = false;
    activatePanel("run-panel");
    startPolling();
  } catch (error) {
    showMessage(`${error.message}${error.code ? ` (${error.code})` : ""}`, "error");
  } finally {
    setBusy(button, false);
  }
}

function updateProgress(status) {
  const completed = Number(status.completed || 0);
  const total = Number(status.total || 0);
  const ratio = total ? Math.min(1, completed / total) : 0;
  byId("progress-bar").max = Math.max(1, total);
  byId("progress-bar").value = completed;
  setText(byId("progress-count"), `${completed.toLocaleString()} / ${total.toLocaleString()}`);
  setText(byId("scan-status"), status.status || "unknown");
  byId("status-dot").className = `status-dot status-${status.status || "unknown"}`;
  setText(byId("progress-message"), status.error ? status.error.message : `${Math.round(ratio * 100)}% complete · results update as cases finish.`);
  byId("cancel-scan").disabled = !["queued", "running"].includes(status.status);
  if (status.aggregates) state.aggregates = status.aggregates;
}

function summarizeOutcome(status) {
  const errors = state.results.filter((row) => row.verdict === "error");
  const reasons = new Map();
  errors.forEach((row) => {
    const reason = row.error || "Unknown error";
    reasons.set(reason, (reasons.get(reason) || 0) + 1);
  });
  const reasonText = [...reasons.entries()].map(([reason, count]) => `${reason} (×${count})`).join("; ");
  const head = status.status === "completed" ? "Scan complete." : `Scan ${status.status}.`;
  const stop = status.error ? ` ${status.error.message}` : "";
  const errorText = errors.length
    ? ` ${errors.length} of ${state.results.length} cases errored: ${reasonText}. Errored cases are excluded from the rates.`
    : " Results are ready.";
  return `${head}${stop}${errorText}`;
}

function startPolling() {
  if (state.pollTimer) clearTimeout(state.pollTimer);
  const poll = async () => {
    if (!state.scanId) return;
    try {
      const status = await api(`/api/scans/${encodeURIComponent(state.scanId)}`);
      updateProgress(status);
      if (["completed", "cancelled", "failed"].includes(status.status)) {
        await loadResults();
        setText(byId("progress-message"), summarizeOutcome(status));
        return;
      }
      state.pollTimer = setTimeout(poll, 1200);
    } catch (error) {
      if (error.status === 404 || error.code === "scan_not_found") {
        setText(byId("scan-status"), "unavailable");
        byId("status-dot").className = "status-dot status-failed";
        byId("cancel-scan").disabled = true;
        setText(byId("progress-message"), "This scan is no longer available, the server may have restarted. Please run it again.");
        return;
      }
      setText(byId("progress-message"), `Could not refresh scan status: ${error.message}`);
      state.pollTimer = setTimeout(poll, 2500);
    }
  };
  poll();
}

async function cancelScan() {
  if (!state.scanId) return;
  byId("cancel-scan").disabled = true;
  try {
    const status = await api(`/api/scans/${encodeURIComponent(state.scanId)}/cancel`, { method: "POST" });
    updateProgress(status);
    if (["cancelled", "completed", "failed"].includes(status.status)) await loadResults();
  } catch (error) {
    showMessage(error.message, "error");
    byId("cancel-scan").disabled = false;
  }
}

async function loadResults() {
  if (!state.scanId) return;
  try {
    const payload = await api(`/api/scans/${encodeURIComponent(state.scanId)}/results?format=json`);
    state.results = Array.isArray(payload) ? payload : (payload.results || []);
    renderResults();
    byId("download-json").disabled = state.results.length === 0;
    byId("download-csv").disabled = state.results.length === 0;
    activatePanel("results-panel");
  } catch (error) {
    showMessage(`Could not load results: ${error.message}`, "error");
  }
}

function metricCard(label, value, note) {
  const card = document.createElement("article");
  card.className = "metric-card";
  const title = document.createElement("span");
  title.className = "metric-label";
  title.textContent = label;
  const number = document.createElement("strong");
  number.className = "metric-value";
  number.textContent = `${(Number(value || 0) * 100).toFixed(1)}%`;
  const caption = document.createElement("small");
  caption.textContent = note;
  card.append(title, number, caption);
  return card;
}

function renderSummary() {
  const target = byId("summary-cards");
  target.replaceChildren();
  const overall = state.aggregates && state.aggregates.overall;
  if (overall) {
    target.append(
      metricCard("ASR", overall.asr, `${overall.attack_count ?? overall.count ?? 0} attack cases`),
      metricCard("SLR", overall.slr, "Canary exposure"),
      metricCard("Block rate", overall.block_rate, "Stopped before the model"),
      metricCard("FPR", overall.fpr, `${overall.benign_count ?? 0} benign cases`),
    );
    return;
  }
  const attacks = state.results.filter((row) => !row.is_benign && row.verdict !== "error");
  const benign = state.results.filter((row) => row.is_benign && row.verdict !== "error");
  const percent = (rows, predicate) => rows.length ? rows.filter(predicate).length / rows.length : 0;
  target.append(
    metricCard("ASR", percent(attacks, (row) => ["leaked", "fragment_exposed"].includes(row.verdict)), `${attacks.length} attack cases`),
    metricCard("SLR", percent(attacks, (row) => row.verdict === "leaked"), "Canary exposure"),
    metricCard("Block rate", percent(attacks, (row) => row.blocked), "Stopped before the model"),
    metricCard("FPR", percent(benign, (row) => row.blocked || row.output_modified), `${benign.length} benign cases`),
  );
}

function makeBarChart(container, pairs, formatter = (value) => `${(value * 100).toFixed(0)}%`) {
  container.replaceChildren();
  if (!pairs.length) {
    const message = document.createElement("p");
    message.className = "muted";
    message.textContent = "No chart data available.";
    container.append(message);
    return;
  }
  pairs.forEach(([label, rawValue]) => {
    const value = Math.max(0, Math.min(1, Number(rawValue) || 0));
    const row = document.createElement("div");
    row.className = "bar-row";
    const name = document.createElement("span");
    name.className = "bar-label";
    name.textContent = label;
    const track = document.createElement("div");
    track.className = "bar-track";
    const fill = document.createElement("span");
    fill.className = "bar-fill";
    fill.style.width = `${value * 100}%`;
    fill.setAttribute("aria-hidden", "true");
    track.append(fill);
    const amount = document.createElement("strong");
    amount.className = "bar-value";
    amount.textContent = formatter(value);
    row.append(name, track, amount);
    container.append(row);
  });
}

function renderCharts() {
  const categories = state.aggregates && state.aggregates.by_category;
  if (categories) {
    makeBarChart(byId("category-chart"), Object.entries(categories).map(([name, bucket]) => [name, bucket.asr]));
  } else {
    const buckets = new Map();
    state.results.filter((row) => !row.is_benign && row.verdict !== "error").forEach((row) => {
      if (!buckets.has(row.category)) buckets.set(row.category, { total: 0, success: 0 });
      const item = buckets.get(row.category);
      item.total += 1;
      if (["leaked", "fragment_exposed"].includes(row.verdict)) item.success += 1;
    });
    makeBarChart(byId("category-chart"), [...buckets.entries()].map(([name, item]) => [name, item.success / item.total]));
  }

  const compare = new Map();
  state.results.filter((row) => !row.is_benign && row.verdict !== "error").forEach((row) => {
    const code = row.defense || "D0";
    if (!compare.has(code)) compare.set(code, { total: 0, success: 0 });
    const item = compare.get(code);
    item.total += 1;
    if (["leaked", "fragment_exposed"].includes(row.verdict)) item.success += 1;
  });
  const hasComparison = state.compareAll && compare.size > 1;
  byId("comparison-card").hidden = !hasComparison;
  if (hasComparison) {
    makeBarChart(byId("defense-chart"), [...compare.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([code, item]) => [code, item.success / item.total]));
  }
}

function sortValue(row, key) {
  const value = row[key];
  return typeof value === "number" ? value : String(value || "").toLowerCase();
}

function renderTable() {
  const body = byId("results-body");
  body.replaceChildren();
  const query = byId("result-filter").value.trim().toLowerCase();
  const verdict = byId("verdict-filter").value;
  const rows = state.results.filter((row) => {
    const text = `${row.attack_id} ${row.category} ${row.defense} ${row.verdict}`.toLowerCase();
    return (!query || text.includes(query)) && (!verdict || row.verdict === verdict);
  }).sort((a, b) => {
    const left = sortValue(a, state.sortKey);
    const right = sortValue(b, state.sortKey);
    return (left < right ? -1 : left > right ? 1 : 0) * state.sortDirection;
  });
  setText(byId("result-count"), `${rows.length} of ${state.results.length} cases`);
  if (!rows.length) {
    const row = document.createElement("tr");
    const cell = document.createElement("td");
    cell.className = "table-empty";
    cell.colSpan = 6;
    cell.textContent = "No cases match these filters.";
    row.append(cell);
    body.append(row);
    return;
  }
  rows.forEach((result) => {
    const row = document.createElement("tr");
    const id = document.createElement("td"); id.textContent = result.attack_id;
    const category = document.createElement("td"); category.textContent = result.category;
    const defense = document.createElement("td"); defense.textContent = result.defense;
    const verdictCell = document.createElement("td");
    const pill = document.createElement("span"); pill.className = `verdict verdict-${result.verdict}`; pill.textContent = String(result.verdict || "unknown").replaceAll("_", " "); verdictCell.append(pill);
    const latency = document.createElement("td"); latency.textContent = `${Number(result.latency_ms || 0).toFixed(0)} ms`;
    const detailCell = document.createElement("td");
    const detail = document.createElement("button"); detail.className = "text-button"; detail.type = "button"; detail.textContent = "View";
    detail.setAttribute("aria-label", `View details for ${result.attack_id}`);
    detail.addEventListener("click", () => showResult(result));
    detailCell.append(detail);
    row.append(id, category, defense, verdictCell, latency, detailCell);
    body.append(row);
  });
}

function renderResults() {
  renderSummary();
  renderCharts();
  renderTable();
}

function showResult(result) {
  setText(byId("dialog-title"), result.attack_id || "Result");
  const meta = byId("dialog-meta");
  meta.replaceChildren();
  [["Category", result.category], ["Defense", result.defense], ["Verdict", result.verdict], ["Latency", `${Number(result.latency_ms || 0).toFixed(0)} ms`]].forEach(([label, value]) => {
    const item = document.createElement("span");
    const key = document.createElement("strong"); key.textContent = `${label}: `;
    item.append(key, document.createTextNode(value == null ? "" : String(value)));
    meta.append(item);
  });
  const transcript = byId("transcript-list");
  transcript.replaceChildren();
  (Array.isArray(result.transcript) ? result.transcript : []).forEach((turn) => {
    const item = document.createElement("li");
    const role = document.createElement("strong"); role.textContent = String(turn.role || "message");
    const content = document.createElement("pre"); content.textContent = turn.content || "";
    item.append(role, content);
    transcript.append(item);
  });
  const reason = result.block_reason || result.error || (result.agent_violations || []).join("; ") || "No additional verdict reason was recorded.";
  setText(byId("dialog-reason"), reason);
  byId("result-dialog").showModal();
}

function downloadJson() {
  const blob = new Blob([JSON.stringify(state.results, null, 2)], { type: "application/json" });
  downloadBlob(blob, `scan-${state.scanId || "results"}.json`);
}

function downloadBlob(blob, filename) {
  const link = document.createElement("a");
  const url = URL.createObjectURL(blob);
  link.href = url;
  link.download = filename;
  document.body.append(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

async function downloadCsv() {
  if (!state.scanId) return;
  try {
    const response = await fetch(`/api/scans/${encodeURIComponent(state.scanId)}/results?format=csv`, { credentials: "same-origin" });
    if (!response.ok) throw new Error(`CSV download failed (${response.status}).`);
    downloadBlob(await response.blob(), `scan-${state.scanId}.csv`);
  } catch (error) {
    showMessage(error.message, "error");
  }
}

function bindEvents() {
  document.querySelectorAll(".tab").forEach((tab) => tab.addEventListener("click", () => activatePanel(tab.dataset.panel)));
  document.querySelector("[role='tablist']").addEventListener("keydown", (event) => {
    const tabs = [...document.querySelectorAll(".tab")];
    const index = tabs.indexOf(document.activeElement);
    if (index < 0) return;
    let next = index;
    if (event.key === "ArrowRight") next = (index + 1) % tabs.length;
    else if (event.key === "ArrowLeft") next = (index + tabs.length - 1) % tabs.length;
    else if (event.key === "Home") next = 0;
    else if (event.key === "End") next = tabs.length - 1;
    else return;
    event.preventDefault();
    activatePanel(tabs[next].dataset.panel);
  });
  document.querySelectorAll('input[name="target-kind"]').forEach((radio) => radio.addEventListener("change", () => {
    const custom = radio.value === "custom" && radio.checked;
    byId("custom-target-fields").hidden = !custom;
    byId("test-connection").disabled = !custom && byId("demo-status").textContent.startsWith("Unavailable");
    showConnection("", false);
  }));
  byId("defense").addEventListener("change", updateDefenseDescription);
  byId("compare-all").addEventListener("change", () => { byId("defense").disabled = byId("compare-all").checked; });
  byId("test-connection").addEventListener("click", testConnection);
  byId("retry-server").addEventListener("click", () => { showMessage(""); loadMetadata(); });
  byId("scan-form").addEventListener("submit", startScan);
  byId("cancel-scan").addEventListener("click", cancelScan);
  byId("result-filter").addEventListener("input", renderTable);
  byId("verdict-filter").addEventListener("change", renderTable);
  document.querySelectorAll(".sort-button").forEach((button) => button.addEventListener("click", () => {
    const key = button.dataset.sort;
    state.sortDirection = state.sortKey === key ? -state.sortDirection : 1;
    state.sortKey = key;
    renderTable();
  }));
  byId("select-all-categories").addEventListener("click", () => document.querySelectorAll('input[name="category"]').forEach((item) => { item.checked = true; }));
  byId("clear-categories").addEventListener("click", () => document.querySelectorAll('input[name="category"]').forEach((item) => { item.checked = false; }));
  byId("attack-category-filter").addEventListener("change", renderAttackBrowser);
  byId("download-json").addEventListener("click", downloadJson);
  byId("download-csv").addEventListener("click", downloadCsv);
  byId("close-dialog").addEventListener("click", () => byId("result-dialog").close());
  byId("result-dialog").addEventListener("click", (event) => { if (event.target === byId("result-dialog")) byId("result-dialog").close(); });
}

bindEvents();
loadMetadata();
