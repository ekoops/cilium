// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

import {$, el, exact, request} from "./dom.js";
import {createDock} from "./dock.js";
import {insnList, slotWidth} from "./insns.js";

const checkDelayMs = 400;

let trace;
let selectedProgram;
let selectedStep;
let slotCol;
let executedLines;
let listedFile;
let wantedLine;
let fileName = "scenario.yaml";
let savedURL;
let checkTimer;
let checkRequest;
const sources = new Map();
const dock = createDock({describe: (step) => describe(step).join("\n")});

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
const helperRows = {
  titles: ["helper", "calls", "first call"], name: (u) => u.helper, count: (u) => u.calls,
};
const memberRows = {
  titles: ["member", "accesses", "first access"], name: (u) => u.member, count: (u) => u.accesses,
};

function instanceSection(inst, version) {
  const lists = [
    ["Reads kernel state", inst.readsState, true, [["state read", (u) => u.areas.join(", ")]]],
    ["Reads no kernel state", inst.readsNone, false, []],
    [`May be unavailable on ${version}`, inst.unavailable, true,
      [["program type", (u) => u.type], ["availability", availability, "flag"]]],
    [`Context members that may be unavailable on ${version}`, inst.unavailableMembers, true,
      [["access", (u) => u.access], ["program type", (u) => u.type],
        ["availability", availability, "flag"]], memberRows],
    [`No data to check on ${version}`, inst.notChecked, true, [["program type", (u) => u.type]]],
  ];
  const section = el("details", "instance");
  section.open = true;
  section.append(el("summary", "", `${inst.name} (${inst.object})`));
  for (const [title, uses = [], open, extra, rows = helperRows] of lists) {
    if (uses.length === 0) continue;
    const list = el("details");
    list.open = open;
    list.append(el("summary", "", `${title} (${uses.length})`), usesTable(uses, extra, rows));
    section.append(list);
  }
  return section;
}

function usesTable(uses, extra, {titles: [what, counted, firstAt], name, count}) {
  const headers = [what, ...extra.map(([header]) => header), [counted, "count"], firstAt];
  const rows = uses.map((u) => [
    el("td", "", name(u)),
    ...extra.map(([, cell, className]) => el("td", className, cell(u))),
    el("td", "count", String(count(u))),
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
  const text = $("scenario").value;
  try {
    show(JSON.parse(await request("/api/run", {method: "POST", body: text}), exact), text);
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
  dock.clear();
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

// show draws the trace t of the run of the scenario text.
function show(t, text) {
  reset();
  trace = t;
  dock.start(text);
  for (const seg of t.segments) {
    seg.steps ??= [];
    for (const s of seg.steps) if (s.line) executedLines.add(loc(s.line));
  }
  slotCol = slotWidth(t);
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

// move selects the step delta places on. Past the end of a program it goes on in the next one that
// has steps, and before its start in the previous one.
function move(delta) {
  const segments = trace.segments;
  const step = selectedStep + delta;
  if (step >= 0 && step < segments[selectedProgram].steps.length) {
    pick(step);
    return;
  }
  for (let p = selectedProgram + delta; p >= 0 && p < segments.length; p += delta) {
    const n = segments[p].steps.length;
    if (n) {
      select(p, delta > 0 ? 0 : n - 1);
      return;
    }
  }
}

// A step that is not a line is shown at the line step before it.
function pick(step) {
  const tr = $("rows").children[step];
  if (!tr) return;
  selectedStep = step;
  markCurrent($("rows"), tr);
  const seg = trace.segments[selectedProgram];
  const steps = seg.steps;
  dock.select({...steps[step], instance: seg.instance, program: seg.program});
  const at = steps.slice(0, step + 1).findLast((s) => s.line)?.line;
  if (at) showSource(at);
  tr.scrollIntoView({block: "nearest"});
}

function row(step) {
  const [kind, place, text] = describe(step);
  const cell = el("td", "text", text);
  if (step.insns) cell.append(insnList(step.insns, slotCol));
  const tr = el("tr", kind);
  tr.append(el("td", "num", String(step.n)), el("td", "loc", place), cell);
  return tr;
}

function describe(s) {
  if (s.line) return ["line", loc(s.line), s.line.text];
  const place = s.inside ? `in ${s.inside}` : "";
  if (s.helper) {
    const h = s.helper;
    return ["helper", place, `helper ${h.name}(${h.args.join(", ")}) = ${h.result}`];
  }
  if (s.map) return ["map", place, mapAccess(s.map)];
  if (s.tail_call) return ["tail_call", place, tailCall(s.tail_call)];
  if (s.event) return ["event", place, `event ${s.event.map}: ${s.event.text}`];
  return ["packet", place, `packet ${s.packet.summary}`];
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
    const changed = at.text !== "" && lines[at.line - 1]?.trim() !== at.text.trim();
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
// The keys of the editor, and of a field or a choice that the keyboard focused, are their own.
const ownKey = (t) =>
  t.closest("textarea") || t.matches("input:focus-visible, select:focus-visible");
document.addEventListener("keydown", (e) => {
  if (e.ctrlKey || e.metaKey || e.altKey || ownKey(e.target)) return;
  const delta = {ArrowDown: 1, ArrowRight: 1, ArrowUp: -1, ArrowLeft: -1}[e.key];
  if (delta && trace) {
    move(delta);
    e.preventDefault();
  } else if (/^[1-9]$/.test(e.key)) {
    dock.tab(Number(e.key) - 1);
  }
});
checkScenario();
