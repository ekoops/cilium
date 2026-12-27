// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

"use strict";

const $ = (id) => document.getElementById(id);

const checkDelayMs = 400;

let trace;
let selectedProgram;
let executedLines;
let listedFile;
let wantedLine;
let fileName = "scenario.yaml";
let savedURL;
let checkTimer;
let checkRequest;
const sources = new Map();

function el(tag, className = "", text = "") {
  const e = document.createElement(tag);
  e.className = className;
  e.textContent = text;
  return e;
}

// A number that does not fit a double (a 64-bit value of a map) is kept as its digits.
const exact = (_, v, ctx) =>
  typeof v === "number" && !Number.isSafeInteger(v) && ctx ? BigInt(ctx.source) : v;

function markCurrent(list, item) {
  list.querySelector('[aria-current="true"]')?.removeAttribute("aria-current");
  if (item) item.ariaCurrent = "true";
}

function edited() {
  $("result").classList.add("stale");
  $("requirements").classList.add("stale");
  clearTimeout(checkTimer);
  checkTimer = setTimeout(checkScenario, checkDelayMs);
}

async function openFile(file) {
  try {
    $("scenario").value = await file.text();
    fileName = file.name;
    edited();
  } catch (err) {
    fail(`cannot read ${file.name}: ${err.message}`);
  }
}

function saveScenario() {
  URL.revokeObjectURL(savedURL);
  savedURL = URL.createObjectURL(new Blob([$("scenario").value], {type: "text/yaml"}));
  const link = el("a");
  link.href = savedURL;
  link.download = fileName;
  link.click();
}

// request returns the body of the answer. When the answer is an error it throws the reason the
// server gives.
async function request(url, options) {
  const resp = await fetch(url, options);
  const body = await resp.text();
  if (!resp.ok) throw new Error(reason(body) ?? `${resp.status} ${resp.statusText}`.trim());
  return body;
}

function reason(body) {
  try {
    return JSON.parse(body).error;
  } catch {
    return undefined;
  }
}

async function checkScenario() {
  checkRequest?.abort();
  const text = $("scenario").value;
  if (!text.trim()) {
    showRequirements();
    return;
  }
  const abort = new AbortController();
  checkRequest = abort;
  try {
    const body = await request("/api/check", {method: "POST", body: text, signal: abort.signal});
    showRequirements(JSON.parse(body));
  } catch (err) {
    if (err.name !== "AbortError") showRequirements(undefined, err.message);
  }
}

function showRequirements(report, failure = "") {
  const panel = $("requirements");
  panel.classList.remove("stale");
  panel.classList.toggle("error", failure !== "");
  panel.hidden = !report && !failure;
  const content = failure ? [el("p", "", failure)] : report ? requirements(report) : [];
  $("check").replaceChildren(...content);
}

function requirements({kernel, instances = []}) {
  const head = el("p", "", `kernel ${kernel.version}`);
  if (kernel.default) head.append(el("span", "muted", " (default: the latest the tool knows)"));
  const needs = kernel.needs ?? [];
  const state = needs.length
    ? table(["state read", "status", "required by"], needs.map(needRow))
    : el("p", "muted", "no instance reads kernel state");
  return [head, state, ...instances.map((inst) => instanceSection(inst, kernel.version))];
}

function needRow(n) {
  const chips = n.requirings.map((r) => chip(r.helper, r.count));
  const others = n.totalRequirings - n.requirings.reduce((sum, r) => sum + r.count, 0);
  if (others > 0) chips.push(chip("others", others, "muted"));
  const by = el("td");
  by.append(...chips.flatMap((c) => [c, " "]));
  return [el("td", "", n.item), el("td", n.state === "missing" ? "flag" : "", n.state), by];
}

function chip(name, calls, className = "") {
  const c = el("span", `chip ${className}`.trim(), `${name} `);
  c.append(el("b", "", String(calls)));
  return c;
}

const availability = (u) => (u.since ? `since ${u.since}` : "not allowed");

function instanceSection(inst, version) {
  const lists = [
    ["Reads kernel state", inst.readsState, true, [["state read", (u) => u.areas.join(", ")]]],
    ["Reads no kernel state", inst.readsNone, false, []],
    [`May be unavailable on ${version}`, inst.unavailable, true,
      [["program type", (u) => u.type], ["availability", availability, "flag"]]],
    [`No data to check on ${version}`, inst.notChecked, true, [["program type", (u) => u.type]]],
  ];
  const section = el("details", "instance");
  section.open = true;
  section.append(el("summary", "", `${inst.name} (${inst.object})`));
  for (const [title, uses = [], open, extra] of lists) {
    if (uses.length === 0) continue;
    const list = el("details");
    list.open = open;
    list.append(el("summary", "", `${title} (${uses.length})`), usesTable(uses, extra));
    section.append(list);
  }
  return section;
}

function usesTable(uses, extra) {
  const headers = ["helper", ...extra.map(([header]) => header), ["calls", "count"], "first call"];
  const rows = uses.map((u) => [
    el("td", "", u.helper),
    ...extra.map(([, cell, className]) => el("td", className, cell(u))),
    el("td", "count", String(u.calls)),
    el("td", "", u.first.program + (u.first.at ? ` at ${loc(u.first.at)}` : "")),
  ]);
  return table(headers, rows);
}

function table(headers, rows) {
  const t = el("table", "grid");
  const head = headers.map((h) => {
    const [text, className = ""] = [h].flat();
    return el("th", className, text);
  });
  t.createTHead().insertRow().append(...head);
  const body = t.createTBody();
  for (const cells of rows) body.insertRow().append(...cells);
  return t;
}

async function run() {
  const button = $("run");
  if (button.disabled) return;
  button.disabled = true;
  $("result").classList.add("stale");
  try {
    show(JSON.parse(await request("/api/run", {method: "POST", body: $("scenario").value}), exact));
  } catch (err) {
    fail(err.message);
  } finally {
    button.disabled = false;
  }
}

function reset() {
  trace = undefined;
  executedLines = new Set();
  listedFile = undefined;
  wantedLine = undefined;
  sources.clear();
  $("result").classList.remove("stale");
  $("arrival").textContent = "";
  setList($("warnings"));
  $("assumptions").hidden = true;
  $("panes").hidden = true;
  $("source").hidden = true;
}

function fail(message) {
  reset();
  setVerdict(message.trim(), "error");
}

function show(t) {
  reset();
  trace = t;
  for (const seg of t.segments) {
    seg.steps ??= [];
    for (const s of seg.steps) if (s.line) executedLines.add(loc(s.line));
  }
  const steps = t.segments.reduce((n, seg) => n + seg.steps.length, 0);

  const counts = `${count(t.segments.length, "program")}, ${count(steps, "step")}`;
  setVerdict(verdictText(t), t.error ? "error" : "", counts);
  $("arrival").textContent = t.packet ? "packet " + t.packet.summary : "";
  setList($("warnings"), (t.warnings ?? []).map((w) => "warning: " + w));
  setList($("assumption-list"), t.assumptions);
  $("assumptions").hidden = !t.assumptions;
  if (t.segments.length) {
    $("panes").hidden = false;
    showChain();
    const last = t.segments.length - 1;
    if (t.error) select(last, t.segments[last].steps.length - 1);
    else select(0);
  }
}

function setVerdict(text, className, detail = "") {
  const v = $("verdict");
  v.className = className;
  v.replaceChildren(el("strong", "", text), el("span", "muted", detail));
}

function setList(list, items = []) {
  list.replaceChildren(...items.map((s) => el("li", "", s)));
  list.hidden = items.length === 0;
}

function verdictText(t) {
  if (t.error) return `stopped: ${t.error.message}${where(t.error)}`;
  if (!t.verdict) return "no verdict";
  return `verdict ${t.verdict.name} (${t.verdict.code})${redirect(t.verdict.redirect)}`;
}

const count = (n, noun) => `${n} ${noun}${n === 1 ? "" : "s"}`;
const ref = (r) => `${r.instance}  ${r.program}`;
const loc = (l) => `${l.file}:${l.line}`;

function where(e) {
  return (e.program ? `, in ${ref(e.program)}` : "") + (e.line ? ` at ${loc(e.line)}` : "");
}

function redirect(r) {
  if (!r) return "";
  return `, ${r.helper} to ifindex ${r.ifindex}` + (r.device ? ` (${r.device})` : "") +
    (r.ingress ? ", ingress" : "") + (r.next_hop ? `, next hop ${r.next_hop}` : "");
}

function showChain() {
  const buttons = trace.segments.map((seg, i) => {
    const via = i === 0 ? "entry" : "via " + callOut(trace.segments[i - 1]);
    const b = el("button");
    const steps = count(seg.steps.length, "step");
    b.append(el("span", "", ref(seg)), el("span", "muted", `${via}, ${steps}`));
    b.addEventListener("click", () => select(i));
    return b;
  });
  $("chain").replaceChildren(...buttons);
}

function callOut(seg) {
  const call = seg.steps.findLast((s) => s.tail_call?.target).tail_call;
  return `${call.map}[${call.slot}]`;
}

function select(program, step = 0) {
  selectedProgram = program;
  markCurrent($("chain"), $("chain").children[program]);
  const rows = document.createDocumentFragment();
  for (const s of trace.segments[program].steps) rows.append(row(s));
  $("rows").replaceChildren(rows);
  pick(step);
}

// A step that is not a line is shown at the line step before it.
function pick(step) {
  const tr = $("rows").children[step];
  if (!tr) return;
  markCurrent($("rows"), tr);
  const steps = trace.segments[selectedProgram].steps;
  const at = steps.slice(0, step + 1).findLast((s) => s.line)?.line;
  if (at) showSource(at);
  tr.scrollIntoView({block: "nearest"});
}

function row(step) {
  const [kind, place, text] = describe(step);
  const tr = el("tr", kind);
  tr.append(el("td", "num", String(step.n)), el("td", "loc", place), el("td", "text", text));
  return tr;
}

function describe(s) {
  if (s.line) return ["line", loc(s.line), s.line.text];
  if (s.helper) {
    const h = s.helper;
    return ["helper", "", `helper ${h.name}(${h.args.join(", ")}) = ${h.result}`];
  }
  if (s.map) return ["map", "", mapAccess(s.map)];
  if (s.tail_call) return ["tail_call", "", tailCall(s.tail_call)];
  if (s.event) return ["event", "", `event ${s.event.map}: ${s.event.text}`];
  return ["packet", "", `packet ${s.packet.summary}`];
}

function mapAccess(m) {
  let s = `${m.op} ${m.map} key ${fields(m.key_fields, m.key)}`;
  if (m.op === "update") s += ` value ${fields(m.value_fields, m.value)}`;
  if (m.error) return `${s} -> ${m.error}`;
  if (m.found === false) return `${s} -> not found`;
  if (m.found) return `${s} -> found, value ${fields(m.value_fields, m.value)}`;
  return s;
}

const fields = (decoded, hex) => (decoded === undefined ? hex : fmt(decoded));

// fmt gives a decoded key or value as {address: 10.0.2.7, dport: 80}, leaving out zero members.
function fmt(v) {
  if (Array.isArray(v)) return `[${v.map(fmt).join(", ")}]`;
  if (v !== null && typeof v === "object") {
    const members = Object.entries(v).filter(([, x]) => !zero(x));
    return `{${members.map(([k, x]) => `${k}: ${fmt(x)}`).join(", ")}}`;
  }
  return String(v);
}

function zero(v) {
  if (Array.isArray(v)) return v.every(zero);
  if (v !== null && typeof v === "object") return Object.values(v).every(zero);
  return v === 0 || v === false || /^[0.:]*$/.test(v);
}

function tailCall(t) {
  const s = `tail call ${t.map}[${t.slot}]`;
  return t.target ? `${s} -> ${ref(t.target)}` : `${s} failed: ${t.failed}`;
}

async function showSource(at) {
  wantedLine = at;
  $("source").hidden = false;
  $("source-file").textContent = loc(at);
  try {
    const lines = await loadSource(at.file);
    if (wantedLine !== at) return;
    if (listedFile !== at.file) listSource(at.file, lines);
    const tr = $("source-rows").children[at.line - 1];
    markCurrent($("source-rows"), tr);
    tr?.scrollIntoView({block: "center"});
    const changed = lines[at.line - 1]?.trim() !== at.text.trim();
    $("source-note").textContent = changed ? "changed since the object was built" : "";
  } catch (err) {
    if (wantedLine !== at) return;
    listedFile = undefined;
    $("source-rows").replaceChildren();
    $("source-note").textContent = err.message;
  }
}

function loadSource(file) {
  if (!sources.has(file)) {
    const lines = request("/api/source?file=" + encodeURIComponent(file)).then((body) =>
      body.replace(/\n$/, "").split("\n"));
    sources.set(file, lines);
  }
  return sources.get(file);
}

function listSource(file, lines) {
  const rows = document.createDocumentFragment();
  lines.forEach((text, i) => {
    const tr = el("tr", executedLines.has(`${file}:${i + 1}`) ? "executed" : "");
    tr.append(el("td", "num", String(i + 1)), el("td", "code", text));
    rows.append(tr);
  });
  $("source-rows").replaceChildren(rows);
  listedFile = file;
}

$("run").addEventListener("click", run);
$("open").addEventListener("click", () => $("file").click());
$("save").addEventListener("click", saveScenario);
$("file").addEventListener("change", (e) => {
  const [file] = e.target.files;
  e.target.value = "";
  if (file) openFile(file);
});
$("scenario").addEventListener("input", edited);
$("scenario").addEventListener("keydown", (e) => {
  if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) run();
});
$("rows").addEventListener("click", (e) => {
  const tr = e.target.closest("tr");
  if (tr) pick(tr.rowIndex);
});
checkScenario();
