// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

import {$, el} from "./dom.js";
import {stateClient} from "./state.js";
import {ctxTab} from "./tabs/ctx.js";
import {globalsTab} from "./tabs/globals.js";
import {kernelTab} from "./tabs/kernel.js";
import {localsTab} from "./tabs/locals.js";
import {mapsTab} from "./tabs/maps.js";
import {packetTab} from "./tabs/packet.js";
import {registersTab} from "./tabs/registers.js";
import {runTab} from "./tabs/run.js";
import {stackTab} from "./tabs/stack.js";

const delayMs = 80; // of quiet before a request, so that a held key sends one

// createDock shows the state at the selected step in tabs. describe gives the text of a step, which
// tells an answer for another step than the selected one.
export function createDock({describe}) {
  const client = stateClient();
  const redraw = () => report && paint();
  const tabs = [
    ctxTab(),
    packetTab(),
    registersTab(),
    stackTab(() => load()),
    mapsTab(redraw),
    globalsTab(redraw),
    kernelTab(),
    runTab(),
    localsTab(),
  ];
  const scrolls = [];
  let current;
  let active = 0;
  let view = "changes";
  let report;
  let followed;
  let reveal = false;
  let restore = false;
  let timer;

  const buttons = tabs.map((tab, i) => {
    const b = el("button");
    b.type = "button";
    b.role = "tab";
    b.id = `tab-${i}`;
    b.setAttribute("aria-controls", "tabpanel");
    b.title = `key ${i + 1}`;
    b.append(tab.title, el("span", "badge"));
    b.addEventListener("click", () => setTab(i));
    return b;
  });
  $("tabs").replaceChildren(...buttons);
  markTabs();

  $("views").addEventListener("change", (e) => {
    view = e.target.value;
    if (report) draw();
  });
  $("tabpanel").addEventListener("click", (e) => {
    const row = e.target.closest("tr[data-name]");
    if (!row) return;
    const part = tabs[active].part;
    const same = followed?.part === part && followed.name === row.dataset.name;
    followed = same ? undefined : {part, name: row.dataset.name};
    markFollowed();
  });

  function markTabs() {
    buttons.forEach((b, i) => (b.ariaSelected = String(i === active)));
    $("tabpanel").setAttribute("aria-labelledby", buttons[active].id);
    const {controls} = tabs[active];
    $("tabcontrols").replaceChildren(...(controls ? [controls] : []));
  }

  function setTab(i) {
    if (!tabs[i] || i === active) return;
    scrolls[active] = $("tabpanel").scrollTop;
    active = i;
    restore = true;
    markTabs();
    $("tabpanel").replaceChildren();
    load();
  }

  function select(step) {
    current = step;
    clearTimeout(timer);
    $("dock").classList.add("stale");
    timer = setTimeout(load, delayMs);
  }

  // load shows the tab in view for the selected step. An answer that comes after another step or
  // tab was chosen is dropped.
  async function load() {
    clearTimeout(timer);
    const step = current;
    const tab = tabs[active];
    if (!step) return;

    $("dock").classList.add("stale");
    try {
      const answer = await ask(step.n, tab);
      if (step !== current || tab !== tabs[active]) return;
      report = answer;
      draw();
    } catch (err) {
      if (err.name !== "AbortError" && step === current && tab === tabs[active]) fail(err.message);
    }
  }

  async function ask(n, tab) {
    try {
      return await client.get(n, tab.output());
    } catch (err) {
      const output = err.status === 400 && tab.recover?.(n);
      if (!output) throw err;
      return client.get(n, output);
    }
  }

  const sameStep = (a, b) => a.n === b.n && a.instance === b.instance &&
    a.program === b.program && describe(a) === describe(b);

  function draw() {
    if (!sameStep(report.step, current)) {
      fail("the objects changed since Run: this is not the same step any more. Run again.");
      return;
    }

    $("dock").classList.remove("stale");
    badges(report.changed);
    chips(report.changed);
    paint();
  }

  function paint() {
    const panel = $("tabpanel");
    panel.replaceChildren(...tabs[active].render(report, view).flat(Infinity));
    if (restore) panel.scrollTop = scrolls[active] ?? 0;
    restore = false;
    markFollowed();
  }

  function fail(message) {
    report = undefined;
    $("dock").classList.remove("stale");
    badges();
    chips();
    $("tabpanel").replaceChildren(el("p", "error", message));
  }

  function badges(changed = {}) {
    buttons.forEach((b, i) => {
      b.lastChild.textContent = String((changed[tabs[i].part] ?? []).length || "");
    });
  }

  // chips lists what the step changed, each a button that opens its item.
  function chips(changed) {
    const list = tabs.flatMap((tab) => (changed?.[tab.part] ?? []).map((name) => chip(tab, name)));
    if (changed && list.length === 0) list.push(el("li", "muted", "nothing changed"));
    $("chips").replaceChildren(...list);
  }

  function chip(tab, name) {
    const b = el("button");
    b.type = "button";
    b.append(el("span", "muted", `${tab.title.toLowerCase()} `), name);
    b.addEventListener("click", () => {
      followed = {part: tab.part, name};
      reveal = true;
      tab.unfocus?.();
      if (tabs[active] !== tab) setTab(tabs.indexOf(tab));
      else if (report) paint();
    });
    const li = el("li");
    li.append(b);
    return li;
  }

  // markFollowed marks the rows of the item that a click or a chip chose, in the tab in view, and
  // when a chip asked opens the section they are in and brings them into view.
  function markFollowed() {
    const rows = [...$("tabpanel").querySelectorAll("[data-name]")];
    for (const row of rows) row.removeAttribute("aria-current");
    const there = followed?.part === tabs[active].part
      ? rows.filter((row) => row.dataset.name === followed.name)
      : [];
    for (const row of there) row.ariaCurrent = "true";
    if (reveal && there.length > 0) {
      const section = there[0].closest("details");
      if (section) section.open = true;
      there[0].scrollIntoView({block: "nearest"});
    }
    reveal = false;
  }

  function clear() {
    clearTimeout(timer);
    client.reset();
    current = report = followed = undefined;
    badges();
    chips();
    $("tabpanel").replaceChildren();
    $("dock").classList.remove("stale");
  }

  return {
    // start is for a new run of the scenario text, after a clear.
    start(text) {
      client.reset(text);
    },
    select,
    clear,
    tab: setTab,
  };
}
