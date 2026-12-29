// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

import {el} from "../dom.js";
import {
  changedCount, countText, folder, folders, plain, summary, table, valueAt,
} from "../items.js";

const text = plain();
const scope = {added: "entered scope", removed: "left scope"};
const stackTitle = "read from the stack: LLVM can reuse a slot of the stack for another variable " +
  "and keep the location of the first, so the value may be another variable's (LLVM issue 49416)";

// localsTab shows the variables of the C source that are in scope in each frame, the frame that
// runs first, each function a section that opens to show its variables.
export function localsTab() {
  const opened = new Set();

  return {
    part: "ebpf:locals",
    title: "Locals",
    output: () => "ebpf:locals",

    render(report, view) {
      const {frames} = report["ebpf:locals"];
      return [
        summary(countText(report.changed["ebpf:locals"].length)),
        frames.map((f) => frame(f, f === frames[0], frames.length > 1, view, opened)),
      ];
    },
  };
}

// frame lists the sections of a frame, under a heading when the run has more than one. A frame that
// has no variable says why. The part puts fpN/ before the names of the variables of a frame that
// does not run, which is how a chip names them.
function frame(f, runs, heading, view, opened) {
  const shown = f.groups.filter((g) => valueAt(g, view) !== undefined);
  if (f.groups.length > 0 && shown.length === 0) return [];

  const prefix = runs ? "" : `fp${f.depth}/`;
  const heads = shown.map((g) => ({...g, name: `${f.func}/${g.name}`, label: g.name}));
  const sections = heads.map((head) => section(head, prefix, view, opened));
  return [
    heading ? el("h3", "frame", `frame ${f.depth}  ${f.func}`) : [],
    f.note ? el("p", "flag", f.note) : [],
    heads.length > 0 ? folders(heads, sections) : [],
  ];
}

// section lists the variables of a function under its name, with how many there are, whether it is
// inlined and, in the changes, how many of them the step changed. The group is known by its frame
// as well as its function, which another frame may have too.
function section(head, prefix, view, opened) {
  const variables = head.variables.map((v) => ({
    ...v, name: `${prefix}${head.label}/${v.name}`, label: v.name,
  }));
  const changed = changedCount(variables);
  const n = valueAt(head, view);
  const count = head.old === head.value ? n : text(head, view, n)[0];
  const value = [
    ...[count].flat(),
    ...(head.inlined ? [", inlined"] : []),
    ...(view === "changes" && changed > 0 ? [`, ${changed} changed`] : []),
  ];
  return folder(head, value, [table(variables, view, cells)], opened, scope);
}

// cells gives the value of a variable and after it, in brackets, what it was read from. The part
// knows that for the state after the step only, so the Before view has none. A value read from the
// stack is marked, and its title says why.
function cells(item, view, value) {
  const [content] = text(item, view, value);
  if (view === "before" || !item.where) return [content];

  const where = el("span", item.stack ? "where stack" : "where", `[${item.where}]`);
  if (item.stack) where.title = stackTitle;
  return [[...[content].flat(), "  ", where]];
}
