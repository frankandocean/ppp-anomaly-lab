"use strict";

/* 全局状态：所有数据均来自本地同源 API，LLM 返回内容一律按不可信文本处理。 */
const state = {
  overview: null,
  scenarios: [],
  scenarioById: new Map(),
  families: [],
  llm: null,
  currentSid: "",
  evaluation: null,
  evaluationLoaded: false,
  detectSeq: 0,
};

const FAMILY_LABELS = {
  clean: "正常",
  delimiter: "帧定界错误",
  escape: "转义错误",
  fcs: "FCS 校验错",
  truncation: "帧截断",
  field: "字段错误",
  unknown: "未知",
};

const CODE_LABELS = {
  bad_fcs: "FCS 校验失败",
  invalid_escape: "非法转义",
  truncated_escape: "转义截断",
  delimiter_suspect: "疑似定界错位",
  stray_bytes: "帧外杂散字节",
  no_closing_flag: "缺少结束标志",
  too_short: "帧体过短",
  bad_address: "地址字段错误",
  bad_control: "控制字段错误",
  unknown_protocol: "未登记协议",
  oversized_frame: "帧超长",
};

const FAMILY_ORDER = ["clean", "delimiter", "escape", "fcs", "truncation", "field", "unknown"];

const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));

function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, (ch) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  }[ch]));
}

function nlb(text) {
  return esc(text).replace(/\n/g, "<br>");
}

function familyLabel(key) {
  return FAMILY_LABELS[key] || key || "未知";
}

function codeLabel(code) {
  return CODE_LABELS[code] || code;
}

function percent(value, digits = 1) {
  if (value === null || value === undefined || Number.isNaN(Number(value))) return "—";
  return `${(Number(value) * 100).toFixed(digits)}%`;
}

function ms(value) {
  if (value === null || value === undefined || Number.isNaN(Number(value))) return "—";
  return `${Number(value)} ms`;
}

function fmtTime(iso) {
  if (!iso) return "—";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleString("zh-CN", { hour12: false });
}

async function api(path, options = {}) {
  const init = { method: options.method || "GET", headers: {} };
  if (options.body !== undefined) {
    init.headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(options.body);
  }
  const response = await fetch(path, init);
  const text = await response.text();
  let data;
  try {
    data = JSON.parse(text);
  } catch (error) {
    data = { error: text || `HTTP ${response.status}` };
  }
  if (!response.ok) {
    throw new Error(data.error || `HTTP ${response.status}`);
  }
  return data;
}

let toastTimer = null;
function toast(message, isError = false) {
  const el = $("#toast");
  el.textContent = message;
  el.className = `toast show${isError ? " err" : ""}`;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    el.className = "toast";
  }, isError ? 5200 : 3200);
}

/* ---------- 标签页 ---------- */

function activateTab(name, updateHash = true) {
  const panel = document.getElementById(`tab-${name}`);
  if (!panel) name = "overview";
  $$(".tabs button").forEach((button) => {
    button.classList.toggle("active", button.dataset.tab === name);
  });
  $$(".tab-panel").forEach((section) => {
    section.classList.toggle("active", section.id === `tab-${name}`);
  });
  if (updateHash) history.replaceState(null, "", `#${name}`);
  if (name === "evaluation" && !state.evaluationLoaded) loadEvaluation();
  window.scrollTo({ top: 0, behavior: "smooth" });
}

/* ---------- 概览 ---------- */

function renderLlmStatus(status) {
  if (!status) return;
  const top = $("#llmBadge");
  const detector = $("#detectorLlm");
  if (status.configured) {
    top.className = "badge live";
    top.textContent = `LLM · 在线 · ${status.model}`;
    detector.className = "badge section-llm";
    detector.textContent = `LLM 在线：${status.model}`;
  } else {
    top.className = "badge sim";
    top.textContent = "LLM · 离线仿真";
    top.title = status.note || "";
    detector.className = "badge warn";
    detector.textContent = "LLM 离线仿真（未配置 Key）";
    detector.title = status.note || "";
  }
}

function renderOverview(data) {
  $("#statTotal").textContent = data.dataset.total;
  const ev = data.evaluation;
  if (ev) {
    $("#statRuleAcc").textContent = percent(ev.rules_family_accuracy);
    $("#statLlmAcc").textContent = percent(ev.llm_family_accuracy);
    $("#statLatency").textContent = ms(ev.rules_mean_ms);
    $("#statLlmFoot").textContent = ev.llm_simulated
      ? "离线仿真 · 未配置 API Key"
      : "LongCat · 在线结果";
  } else {
    $("#statRuleAcc").textContent = "—";
    $("#statLlmAcc").textContent = "—";
    $("#statLatency").textContent = "—";
    $("#statLlmFoot").textContent = "运行批量评测后显示";
  }

  const bars = $("#familyBars");
  const families = data.dataset.families || [];
  const max = Math.max(1, ...families.map((item) => item.count));
  if (!families.length) {
    bars.innerHTML = '<p class="muted">暂无数据。</p>';
  } else {
    bars.innerHTML = families.map((item) => `
      <div class="bar-row">
        <span class="bar-label">${esc(item.label)}</span>
        <span class="bar-track"><span class="bar-fill" style="width:${Math.max(6, Math.round((item.count / max) * 100))}%"></span></span>
        <span class="bar-value">${item.count}</span>
      </div>`).join("");
  }

  const options = $("#protocolOptions");
  if (options) {
    options.innerHTML = (data.protocols || []).map((item) =>
      `<option value="${esc(item.value)}" label="${esc(item.value)} · ${esc(item.label)}"></option>`
    ).join("");
  }
  renderLlmStatus(data.llm);
}

async function loadOverview() {
  try {
    const data = await api("/api/overview");
    state.overview = data;
    renderOverview(data);
  } catch (error) {
    toast(`概览加载失败：${error.message}`, true);
  }
}

/* ---------- 场景 ---------- */

function renderScenarioOptions() {
  const select = $("#scenarioSelect");
  const groups = new Map();
  for (const scenario of state.scenarios) {
    if (!groups.has(scenario.family)) groups.set(scenario.family, []);
    groups.get(scenario.family).push(scenario);
  }
  select.innerHTML = '<option value="">自定义字节流</option>';
  for (const family of FAMILY_ORDER) {
    const items = groups.get(family);
    if (!items) continue;
    const group = document.createElement("optgroup");
    group.label = familyLabel(family);
    for (const scenario of items) {
      const option = document.createElement("option");
      option.value = scenario.id;
      option.textContent = `${scenario.id} · ${scenario.title}`;
      group.appendChild(option);
    }
    select.appendChild(group);
  }
}

function scenarioHex(scenario) {
  return (scenario.hex.toUpperCase().match(/../g) || []).join(" ");
}

function renderScenarioInfo(scenario) {
  const box = $("#scenarioInfo");
  box.className = "scenario-info";
  const expected = (scenario.expected_codes || []).map((code) =>
    `<span class="code-chip">${esc(code)}</span>`
  ).join("");
  box.innerHTML = `
    <strong>${esc(scenario.id)} · ${esc(scenario.title)}</strong>
    <span>${esc(scenario.description)}</span>
    ${scenario.note ? `<div class="muted small" style="margin-top:4px">${esc(scenario.note)}</div>` : ""}
    <div class="expected">${expected}${scenario.tricky ? '<span class="badge warn">tricky</span>' : ""}</div>`;
}

async function loadScenarios() {
  try {
    const data = await api("/api/scenarios");
    state.scenarios = data.scenarios || [];
    state.families = data.families || [];
    state.scenarioById = new Map(state.scenarios.map((item) => [item.id, item]));
    state.llm = data.llm;
    renderLlmStatus(data.llm);
    renderScenarioOptions();

    const preferred = state.scenarioById.get("d01") || state.scenarios[0];
    if (preferred) {
      $("#scenarioSelect").value = preferred.id;
      selectScenario(preferred);
    }
  } catch (error) {
    toast(`场景加载失败：${error.message}`, true);
  }
}

function selectScenario(scenario) {
  state.currentSid = scenario.id;
  const textarea = $("#detectHex");
  textarea.value = scenarioHex(scenario);
  updateDetectLength();
  renderScenarioInfo(scenario);
  runDetection();
}

/* ---------- 字节视图 ---------- */

function bytesOf(hex) {
  const clean = (hex || "").toUpperCase().replace(/[^0-9A-F]/g, "");
  return clean.match(/../g) || [];
}

function renderHexView(target, hex, options = {}) {
  const bytes = bytesOf(hex);
  if (!bytes.length) {
    target.innerHTML = `<p class="placeholder">${esc(options.empty || "暂无字节。")}</p>`;
    return;
  }
  const marks = {
    error: options.error || new Set(),
    warn: options.warn || new Set(),
    llm: options.llm || new Set(),
    span: options.span || new Set(),
  };
  const tips = options.tips || new Map();
  let html = "";
  for (let offset = 0; offset < bytes.length; offset += 16) {
    const end = Math.min(offset + 16, bytes.length);
    let cells = "";
    for (let index = offset; index < end; index += 1) {
      const byte = bytes[index];
      const classes = ["byte"];
      if (byte === "7E") classes.push("flag-byte");
      if (marks.error.has(index)) classes.push("hit-error");
      if (marks.warn.has(index)) classes.push("hit-warn");
      if (marks.llm.has(index)) classes.push("hit-llm");
      if (marks.span.has(index)) classes.push("hit-span");
      const tip = tips.get(index) || (byte === "7E" ? "帧定界符 0x7E" : "");
      cells += `<span class="${classes.join(" ")}"${tip ? ` title="${esc(tip)}"` : ""} data-offset="${index}">${byte}</span>`;
    }
    html += `<div class="hex-row"><span class="hex-offset">${offset.toString(16).toUpperCase().padStart(4, "0")}</span><div class="hex-bytes">${cells}</div></div>`;
  }
  target.innerHTML = html;
}

function verdictClass(verdict) {
  if (verdict === "clean") return "good";
  if (verdict === "suspicious") return "warn";
  return "bad";
}

function verdictText(verdict) {
  if (verdict === "clean") return "正常";
  if (verdict === "suspicious") return "可疑";
  return "异常";
}

/* ---------- 检测 ---------- */

function updateDetectLength() {
  const value = $("#detectHex").value;
  const clean = value.replace(/0x/gi, "").replace(/[^0-9A-Fa-f]/g, "");
  $("#hexLen").textContent = `${Math.floor(clean.length / 2)} 字节`;
}

function canonicalHex(value) {
  return value.replace(/0x/gi, "").replace(/[^0-9A-Fa-f]/g, "").toUpperCase();
}

async function runDetection() {
  const raw = $("#detectHex").value.trim();
  if (!raw) {
    toast("请先选择一个场景，或粘贴十六进制字节流。", true);
    return;
  }
  const button = $("#detectBtn");
  const seq = ++state.detectSeq;
  button.disabled = true;
  button.innerHTML = '<span class="loading"></span>分析中';
  try {
    const data = await api("/api/detect", { method: "POST", body: { hex: raw } });
    if (seq !== state.detectSeq) return;
    const canonical = (data.stream.hex.match(/../g) || []).join(" ");
    $("#detectHex").value = canonical;
    updateDetectLength();
    if (data.llm_status) {
      state.llm = data.llm_status;
      renderLlmStatus(data.llm_status);
    }
    renderDetection(data);
  } catch (error) {
    toast(`检测失败：${error.message}`, true);
  } finally {
    if (seq === state.detectSeq) {
      button.disabled = false;
      button.textContent = "检测";
    }
  }
}

function renderDetection(data) {
  const { rules, llm, llm_error: llmError } = data;
  const hex = data.stream.hex;
  const scenario = state.currentSid ? state.scenarioById.get(state.currentSid) : null;
  const useSpans = scenario && canonicalHex(scenario.hex) === hex;

  const errorSet = new Set();
  const warnSet = new Set();
  const llmSet = new Set();
  const spanSet = new Set();
  const tips = new Map();
  const addTip = (index, text) => {
    const current = tips.get(index);
    tips.set(index, current ? `${current}；${text}` : text);
  };

  for (const finding of rules.findings || []) {
    const target = finding.severity === "warning" ? warnSet : errorSet;
    const length = Math.max(1, finding.length || 1);
    for (let offset = finding.offset; offset < finding.offset + length; offset += 1) {
      target.add(offset);
      addTip(offset, `${codeLabel(finding.code)}：${finding.message}`);
    }
  }
  if (llm) {
    for (const item of llm.evidence || []) {
      if (!Number.isInteger(item.offset)) continue;
      const width = (item.bytes || "").trim().split(/\s+/).filter(Boolean).length || 1;
      for (let offset = item.offset; offset < item.offset + width; offset += 1) {
        llmSet.add(offset);
        addTip(offset, `LLM 证据：${item.why || item.bytes || ""}`);
      }
    }
  }
  if (useSpans) {
    for (const span of scenario.spans || []) {
      for (let offset = span.start; offset < span.end; offset += 1) {
        spanSet.add(offset);
        addTip(offset, `注入位置：${span.label}`);
      }
    }
  }

  renderHexView($("#streamView"), hex, {
    error: errorSet,
    warn: warnSet,
    llm: llmSet,
    span: spanSet,
    tips,
  });

  renderRulesCard(rules);
  renderLlmCard(llm, llmError);
  renderCompareBar(rules, llm);
}

function renderRulesCard(rules) {
  const card = $("#rulesCard");
  const findings = rules.findings || [];
  const codes = (rules.codes || []).map((code) =>
    `<span class="code-chip" title="${esc(code)}">${esc(codeLabel(code))}</span>`
  ).join(" ");

  const findingHtml = findings.length
    ? `<ul class="findings">${findings.map((finding) => `
        <li class="sev-${finding.severity === "warning" ? "warning" : "error"}">
          <div class="finding-head">
            <span class="code-chip">${esc(codeLabel(finding.code))}</span>
            <strong>@0x${Number(finding.offset).toString(16).toUpperCase().padStart(4, "0")}</strong>
            <span>${finding.severity === "warning" ? "警告" : "错误"}${finding.frame_index !== null && finding.frame_index !== undefined ? ` · 帧 ${finding.frame_index}` : ""}</span>
          </div>
          <div class="finding-msg">${esc(finding.message)}</div>
          ${finding.evidence ? `<code class="finding-evidence">${esc(finding.evidence)}</code>` : ""}
        </li>`).join("")}</ul>`
    : '<div class="callout ok">所有帧的定界、转义、字段与 FCS 均通过校验。</div>';

  card.innerHTML = `
    <h3>规则引擎 <span class="badge ${verdictClass(rules.verdict)}">${verdictText(rules.verdict)}</span></h3>
    <div class="verdict-line">
      <span class="verdict ${verdictClass(rules.verdict)}">${esc(familyLabel(rules.family))}</span>
    </div>
    <div class="meta-line">
      <span>${findings.length} 条发现</span>
      <span>${(rules.frames || []).length} 个帧段</span>
      <span>${(rules.stray || []).length} 段杂散</span>
      <span>${ms(rules.elapsed_ms)}</span>
    </div>
    ${codes ? `<div class="meta-line">${codes}</div>` : ""}
    ${findingHtml}`;
}

function renderLlmCard(llm, llmError) {
  const card = $("#llmCard");
  if (llmError) {
    card.innerHTML = `
      <h3>LLM 分析 <span class="badge bad">调用失败</span></h3>
      <div class="callout error">${esc(llmError)}</div>
      <p class="muted small" style="margin-top:10px">检查 <code>PPP_LLM_API_KEY</code> 或 <code>LONGCAT_API_KEY</code>，
      以及模型名 <code>PPP_LLM_MODEL</code> 是否仍可用。</p>`;
    return;
  }
  if (!llm) {
    card.innerHTML = '<h3>LLM 分析</h3><p class="muted placeholder">LLM 未运行。</p>';
    return;
  }

  const evidence = (llm.evidence || []).map((item) => {
    const where = Number.isInteger(item.offset)
      ? `@0x${item.offset.toString(16).toUpperCase().padStart(4, "0")}`
      : "全局";
    return `<li><code>${esc(where)}</code>${item.bytes ? `<code>${esc(item.bytes)}</code>` : ""}${esc(item.why || "")}</li>`;
  }).join("");

  const confidence = Math.max(0, Math.min(1, Number(llm.confidence) || 0));
  card.innerHTML = `
    <h3>LLM 分析
      <span>
        <span class="badge llm">${esc(llm.model || "LLM")}</span>
        ${llm.simulated ? '<span class="badge warn">离线仿真</span>' : '<span class="badge good">真实模型</span>'}
      </span>
    </h3>
    <div class="verdict-line">
      <span class="verdict ${verdictClass(llm.verdict)}">${verdictText(llm.verdict)}</span>
      <span class="badge ${verdictClass(llm.verdict)}">${esc(familyLabel(llm.family))}</span>
      <span class="muted small">置信度 ${(confidence * 100).toFixed(0)}%</span>
    </div>
    <div class="meter"><span style="width:${(confidence * 100).toFixed(0)}%"></span></div>
    <p class="llm-explanation">${nlb(llm.explanation || "（无解释）")}</p>
    ${evidence ? `<ul class="llm-evidence">${evidence}</ul>` : ""}
    ${llm.checks ? `<p class="muted small">${esc(llm.checks)}</p>` : ""}
    <div class="meta-line"><span>${ms(llm.latency_ms)}</span>${llm.error ? `<span>${esc(llm.error)}</span>` : ""}</div>
    ${llm.simulated ? '<div class="callout warn">当前未配置 API Key，以上结论来自离线字节规则仿真，仅用于演示流程，不代表真实模型输出。</div>' : ""}`;
}

function renderCompareBar(rules, llm) {
  const bar = $("#compareBar");
  if (!llm) {
    bar.className = "card compare-bar hidden";
    return;
  }
  const rulesAnomaly = rules.verdict !== "clean";
  const llmAnomaly = llm.verdict !== "clean";
  const agree = rulesAnomaly === llmAnomaly;
  const familyAgree = rules.family === llm.family;
  const verdict = agree ? "一致" : "分歧";
  const cls = agree ? "good" : "warn";
  let text;
  if (agree && rulesAnomaly) {
    text = familyAgree
      ? `两者都判定存在异常，类别一致（${familyLabel(rules.family)}）。`
      : `两者都判定存在异常，但类别不同：规则为 ${familyLabel(rules.family)}，LLM 为 ${familyLabel(llm.family)}。`;
  } else if (agree) {
    text = "两者都判定为正常帧。";
  } else {
    text = `规则判定为${rulesAnomaly ? "异常" : "正常"}（${familyLabel(rules.family)}），LLM 判定为${llmAnomaly ? "异常" : "正常"}（${familyLabel(llm.family)}）。`;
  }
  bar.className = "card compare-bar";
  bar.innerHTML = `
    <div>
      <span class="compare-verdict ${cls}">${verdict}</span>
      <p class="small" style="margin-top:3px">${esc(text)}</p>
    </div>
    <div class="muted small">规则 ${ms(rules.elapsed_ms)} · LLM ${ms(llm.latency_ms)}${llm.simulated ? " · 仿真" : ""}</div>`;
}

/* ---------- 帧构造 ---------- */

function buildInfoBytes() {
  const format = document.querySelector('input[name="info_format"]:checked').value;
  const value = $("#buildInfo").value;
  if (format === "hex") {
    return Math.floor(canonicalHex(value).length / 2);
  }
  return new TextEncoder().encode(value).length;
}

function updateBuildInfoLen() {
  const length = buildInfoBytes();
  $("#buildInfoLen").textContent = `${length} 字节`;
  $("#buildInfoLen").className = length > 1500 ? "badge bad" : "muted small";
}

async function submitBuild(event) {
  event.preventDefault();
  const button = $("#buildSubmit");
  button.disabled = true;
  button.innerHTML = '<span class="loading"></span>封装中';
  try {
    const payload = {
      protocol: $("#buildProtocol").value,
      address: $("#buildAddress").value,
      control: $("#buildControl").value,
      info: $("#buildInfo").value,
      info_format: document.querySelector('input[name="info_format"]:checked').value,
    };
    const data = await api("/api/build", { method: "POST", body: payload });
    renderBuild(data);
    $("#buildResult").classList.remove("hidden");
    $("#buildResult").scrollIntoView({ behavior: "smooth", block: "start" });
  } catch (error) {
    toast(`构造失败：${error.message}`, true);
  } finally {
    button.disabled = false;
    button.textContent = "封装并对比";
  }
}

function renderBuild(data) {
  const frame = data.frame;
  $("#frameMeta").innerHTML = [
    ["协议", `${esc(frame.protocol)} · ${esc(frame.protocol_name)}`],
    ["地址", `0x${Number(frame.address).toString(16).toUpperCase().padStart(2, "0")}`],
    ["控制", `0x${Number(frame.control).toString(16).toUpperCase().padStart(2, "0")}`],
    ["信息", `${frame.info_len} B`],
    ["FCS", `0x${esc(frame.fcs)}`],
  ].map(([label, value]) => `<span class="meta-chip">${label} <b>${value}</b></span>`).join("");

  renderHexView($("#stuffedHex"), data.stuffed.hex, { empty: "空帧。" });
  renderHexView($("#plainHex"), data.plain.hex, { empty: "空帧。" });
  $("#stuffedCount").textContent = `${data.stuffed.length} B · ${data.stuffed.flag_count} 个 7E`;
  $("#plainCount").textContent = `${data.plain.length} B · ${data.plain.flag_count} 个 7E`;
  $("#plainCount").className = data.plain.flag_count > 2 ? "pill bad" : "pill good";
  $("#stuffedParse").innerHTML = parseSummary(data.stuffed);
  $("#plainParse").innerHTML = parseSummary(data.plain);

  const notes = data.notes || [];
  const box = $("#buildNotes");
  if (notes.length) {
    box.className = "callout warn";
    box.innerHTML = `<ul>${notes.map((note) => `<li>${esc(note)}</li>`).join("")}</ul>`;
  } else {
    box.className = "callout ok";
    box.textContent = "封装完成，未发现需要提示的边界问题。";
  }
}

function parseSummary(parse) {
  const cls = verdictClass(parse.verdict);
  const parts = [`<span class="pill ${cls}">${esc(parse.family_label)}</span>`];
  parts.push(`<span>${parse.frames.length} 个帧段${parse.stray_count ? ` · ${parse.stray_count} 段杂散` : ""}</span>`);
  if (parse.codes && parse.codes.length) {
    parts.push(`<span class="code-chip">${esc(parse.codes.map(codeLabel).join(" / "))}</span>`);
  }
  return parts.join("");
}

/* ---------- 批量评测 ---------- */

async function loadEvaluation(silent = false) {
  const status = $("#evalStatus");
  if (!silent) {
    status.className = "callout";
    status.innerHTML = '<span class="loading"></span>正在读取评测结果…';
  }
  try {
    const data = await api("/api/evaluation");
    state.evaluation = data.evaluation;
    state.evaluationLoaded = true;
    renderEvaluation(data.evaluation);
  } catch (error) {
    status.className = "callout warn";
    status.innerHTML = `尚未生成评测结果。点击右上角“重新运行评测”，或执行 <code>python run.py eval</code>。`;
  }
}

async function runEvaluation() {
  const button = $("#runEval");
  button.disabled = true;
  button.innerHTML = '<span class="loading"></span>评测中…';
  const status = $("#evalStatus");
  status.className = "callout";
  status.innerHTML = '<span class="loading"></span>正在运行 27 个场景，真实 LLM 模式可能需要数分钟…';
  try {
    const data = await api("/api/evaluate", { method: "POST", body: { use_cache: true } });
    state.evaluation = data.evaluation;
    state.evaluationLoaded = true;
    renderEvaluation(data.evaluation);
    await loadOverview();
    toast("评测完成，结果已写入 artifacts/。");
  } catch (error) {
    toast(`评测失败：${error.message}`, true);
  } finally {
    button.disabled = false;
    button.textContent = "重新运行评测";
  }
}

function renderEvaluation(result) {
  const rules = result.metrics.rules;
  const llm = result.metrics.llm;
  const status = $("#evalStatus");
  const simulated = Boolean(llm.simulated);
  status.className = `callout ${simulated ? "warn" : "ok"}`;
  status.innerHTML = `生成时间 ${esc(fmtTime(result.generated_at))} · 数据集 ${result.dataset.total} 个场景 ·
    规则方法 0 依赖 · LLM：${esc(result.llm_config.provider)} / ${esc(result.llm_config.model)}
    （${esc(result.llm_config.mode)}）${simulated ? " · 未配置 API Key，结果为离线仿真" : ""}`;

  $("#evalStats").innerHTML = [
    ["规则族级准确率", percent(rules.family.family_accuracy), "全部 27 个场景"],
    ["LLM 族级准确率", percent(llm.family.family_accuracy), simulated ? "离线仿真结果" : "真实模型结果"],
    ["规则二分类准确率", percent(rules.binary.accuracy), "正常 vs 异常"],
    ["LLM 二分类准确率", percent(llm.binary.accuracy), `召回 ${percent(llm.binary.recall)}`],
  ].map(([label, value, foot]) => `
    <article class="stat">
      <span class="stat-label">${esc(label)}</span>
      <strong>${esc(value)}</strong>
      <span class="stat-foot">${esc(foot)}</span>
    </article>`).join("");

  const metricRows = [
    ["族级准确率（全部）", rules.family.family_accuracy, llm.family.family_accuracy],
    ["族级准确率（非 tricky）", rules.family.family_accuracy_non_tricky, llm.family.family_accuracy_non_tricky],
    ["异常二分类准确率", rules.binary.accuracy, llm.binary.accuracy],
    ["异常检出率 Recall", rules.binary.recall, llm.binary.recall],
    ["精确率 Precision", rules.binary.precision, llm.binary.precision],
    ["F1", rules.binary.f1, llm.binary.f1],
    ["误报数 FP", rules.binary.fp, llm.binary.fp],
    ["平均时延", rules.latency.mean_ms, llm.latency.mean_ms, "ms"],
  ];
  $("#metricTable").innerHTML = `
    <thead><tr><th>指标</th><th class="num">规则方法</th><th class="num">LLM 方法</th></tr></thead>
    <tbody>${metricRows.map(([label, left, right, unit]) => {
      const fmt = unit === "ms" ? (value) => ms(value) : (value) => percent(value);
      return `<tr><td>${esc(label)}</td><td class="num">${fmt(left)}</td><td class="num">${fmt(right)}</td></tr>`;
    }).join("")}</tbody>`;

  const supports = rules.family.per_family || {};
  const familyRows = FAMILY_ORDER.filter((key) => supports[key] && supports[key].support > 0).map((key) => {
    const support = supports[key].support;
    const ruleRecall = supports[key].recall;
    const llmRecall = (llm.family.per_family[key] || {}).recall;
    return `<tr>
      <td>${esc(familyLabel(key))} <code class="code-chip">${esc(key)}</code></td>
      <td class="num">${support}</td>
      <td class="num">${percent(ruleRecall)}</td>
      <td class="num">${percent(llmRecall)}</td>
    </tr>`;
  }).join("");
  $("#familyTable").innerHTML = `
    <thead><tr><th>类别</th><th class="num">样本</th><th class="num">规则召回</th><th class="num">LLM 召回</th></tr></thead>
    <tbody>${familyRows}</tbody>`;

  renderConfusion(rules.family.confusion || {});
  renderScenarioTable(result.scenarios || []);
}

function renderConfusion(confusion) {
  const labels = FAMILY_ORDER;
  const max = Math.max(1, ...labels.flatMap((expected) =>
    labels.map((predicted) => Number((confusion[expected] || {})[predicted] || 0))
  ));
  const head = labels.map((key) => `<th>${esc(familyLabel(key))}</th>`).join("");
  const rows = labels.map((expected) => {
    const cells = labels.map((predicted) => {
      const count = Number((confusion[expected] || {})[predicted] || 0);
      const diagonal = expected === predicted;
      const alpha = count ? 0.08 + 0.45 * (count / max) : 0;
      let style = count ? `background:rgba(13,79,139,${alpha.toFixed(3)});` : "";
      let cls = count ? "" : "zero";
      if (diagonal && count) {
        style = "background:#e2f5ee;color:#0d5b45;";
        cls = "diag";
      }
      return `<td class="${cls}" style="${style}">${count || "·"}</td>`;
    }).join("");
    return `<tr><td class="rowhead">${esc(familyLabel(expected))}</td>${cells}</tr>`;
  }).join("");
  $("#confusion").innerHTML = `<table>
    <thead><tr><th>期望 \\ 预测</th>${head}</tr></thead>
    <tbody>${rows}</tbody>
  </table>`;
}

function renderScenarioTable(rows) {
  const body = rows.map((row) => {
    const rulesOk = row.rules.family === row.family;
    const llm = row.llm;
    const llmOk = llm && llm.family === row.family;
    const llmCell = llm
      ? `<span class="${llmOk ? "good" : "bad"}">${llmOk ? "✓" : "✗"}</span> ${esc(familyLabel(llm.family))}`
      : '<span class="muted">调用失败</span>';
    const confidence = llm ? `${(Number(llm.confidence) * 100).toFixed(0)}%` : "—";
    return `<tr>
      <td><strong>${esc(row.sid)}</strong> ${esc(row.title)}${row.tricky ? ' <span class="badge warn">tricky</span>' : ""}</td>
      <td>${esc(familyLabel(row.family))}</td>
      <td><span class="${rulesOk ? "good" : "bad"}">${rulesOk ? "✓" : "✗"}</span> ${esc(familyLabel(row.rules.family))}</td>
      <td>${llmCell}</td>
      <td class="num">${confidence}</td>
      <td class="num">${ms(row.rules.elapsed_ms)}</td>
    </tr>`;
  }).join("");
  $("#scenarioTable").innerHTML = `
    <thead><tr><th>场景</th><th>期望</th><th>规则</th><th>LLM</th><th class="num">置信度</th><th class="num">规则时延</th></tr></thead>
    <tbody>${body}</tbody>`;
}

/* ---------- 原理页 FCS 示例 ---------- */

function crc16(bytes) {
  let fcs = 0xFFFF;
  for (const byte of bytes) {
    fcs ^= byte;
    for (let bit = 0; bit < 8; bit += 1) {
      fcs = (fcs & 1) ? ((fcs >> 1) ^ 0x8408) : (fcs >> 1);
    }
  }
  return fcs & 0xFFFF;
}

function initTheoryExample() {
  const body = [0xFF, 0x03, 0x00, 0x21, ...new TextEncoder().encode("hello")];
  const fcs = (crc16(body) ^ 0xFFFF) & 0xFFFF;
  $("#theoryFcs").textContent = `0x${fcs.toString(16).toUpperCase().padStart(4, "0")}`;
}

/* ---------- 事件绑定与启动 ---------- */

function bindEvents() {
  $$(".tabs button").forEach((button) => {
    button.addEventListener("click", () => activateTab(button.dataset.tab));
  });
  $$("[data-goto]").forEach((button) => {
    button.addEventListener("click", () => activateTab(button.dataset.goto));
  });

  $("#scenarioSelect").addEventListener("change", (event) => {
    const scenario = state.scenarioById.get(event.target.value);
    if (!scenario) {
      state.currentSid = "";
      $("#scenarioInfo").className = "scenario-info muted";
      $("#scenarioInfo").textContent = "已切换为自定义字节流。";
      return;
    }
    selectScenario(scenario);
  });

  $("#detectHex").addEventListener("input", () => {
    updateDetectLength();
    if (!state.currentSid) return;
    const scenario = state.scenarioById.get(state.currentSid);
    if (!scenario) return;
    if (canonicalHex($("#detectHex").value) !== scenario.hex.toUpperCase()) {
      state.currentSid = "";
      $("#scenarioSelect").value = "";
      $("#scenarioInfo").className = "scenario-info muted";
      $("#scenarioInfo").textContent = "字节流已被修改，当前为自定义输入。";
    }
  });
  $("#detectHex").addEventListener("keydown", (event) => {
    if ((event.ctrlKey || event.metaKey) && event.key === "Enter") {
      event.preventDefault();
      runDetection();
    }
  });
  $("#detectBtn").addEventListener("click", runDetection);
  $("#randomScenario").addEventListener("click", () => {
    if (!state.scenarios.length) return;
    const pool = state.scenarios.filter((item) => item.id !== state.currentSid);
    const scenario = pool[Math.floor(Math.random() * pool.length)] || state.scenarios[0];
    $("#scenarioSelect").value = scenario.id;
    selectScenario(scenario);
  });
  $("#clearHex").addEventListener("click", () => {
    state.currentSid = "";
    $("#scenarioSelect").value = "";
    $("#detectHex").value = "";
    $("#scenarioInfo").className = "scenario-info muted";
    $("#scenarioInfo").textContent = "已清空，粘贴任意十六进制字节流后点击检测。";
    updateDetectLength();
    renderHexView($("#streamView"), "", { empty: "检测后在这里查看按偏移标注的字节。" });
    $("#rulesCard").innerHTML = '<h3>规则引擎</h3><p class="muted placeholder">等待检测。</p>';
    $("#llmCard").innerHTML = '<h3>LLM 分析</h3><p class="muted placeholder">等待检测。</p>';
    $("#compareBar").className = "card compare-bar hidden";
  });

  $("#buildForm").addEventListener("submit", submitBuild);
  $("#buildInfo").addEventListener("input", updateBuildInfoLen);
  $$('input[name="info_format"]').forEach((input) => input.addEventListener("change", updateBuildInfoLen));
  $("#buildExample").addEventListener("click", () => {
    $("#buildInfo").value = "透明传输 ~ 与 } 示例";
    document.querySelector('input[name="info_format"][value="text"]').checked = true;
    updateBuildInfoLen();
  });

  $("#runEval").addEventListener("click", runEvaluation);
}

function boot() {
  bindEvents();
  initTheoryExample();
  updateDetectLength();
  updateBuildInfoLen();

  const hash = window.location.hash.replace("#", "");
  if (hash && document.getElementById(`tab-${hash}`)) {
    activateTab(hash, false);
  }

  loadOverview();
  loadScenarios();
}

boot();
