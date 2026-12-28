// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

import {el} from "../dom.js";
import {changedCount, countText, folder, folders, summary, table} from "../items.js";

// globalsTab shows the variables of the data sections, by instance and group, each group a section
// that opens to show its variables. A name in the field focuses on that variable, and opens the
// groups it is in. redraw shows the tab again from the answer it has.
export function globalsTab(redraw) {
  const opened = new Set();
  let asked = "";

  const input = el("input");
  input.type = "text";
  input.size = 32;
  input.placeholder = "a variable, or instance/variable";
  input.addEventListener("change", () => {
    asked = input.value.trim();
    redraw();
  });
  const controls = el("label", "", "focus on ");
  controls.append(input);

  return {
    part: "ebpf:globals",
    title: "Globals",
    controls,
    output: () => "ebpf:globals:*",
    unfocus() {
      asked = "";
      input.value = "";
    },

    render(report, view) {
      const groups = focus(report["ebpf:globals"].groups, asked);
      if (asked !== "") groups.forEach((g) => opened.add(g.name));
      return [
        summary(title(report, groups, asked)),
        groups.length === 0 && asked !== ""
          ? el("p", "flag", `no variable named "${asked}"`)
          : [...byInstance(groups)].map(([instance, ofInstance]) => [
            instance === undefined ? [] : el("h3", "instance", instance),
            folders(ofInstance, ofInstance.map((g) => section(g, view, opened))),
          ]),
      ];
    },
  };
}

// focus keeps the variables with the name asked for, plain or after its instance, and the groups
// that have one.
function focus(groups, asked) {
  if (asked === "") return groups;
  const named = (v) => v.name === asked || v.name.endsWith(`/${asked}`);
  return groups
    .map((g) => ({...g, variables: g.variables.filter(named)}))
    .filter((g) => g.variables.length > 0)
    .map((g) => ({...g, change: g.variables.some((v) => v.change) ? "changed" : undefined}));
}

// title counts the variables that the step changed, or when the tab focuses on a name, those it
// lists that did.
function title(report, groups, asked) {
  if (asked === "") return countText(report.changed["ebpf:globals"].length);
  return `${asked}, ${countText(changedCount(groups.flatMap((g) => g.variables)))}`;
}

// byInstance gathers the groups of each instance, in the order of the first. A run with one
// instance has no instance in its groups.
function byInstance(groups) {
  const out = new Map();
  for (const g of groups) out.set(g.instance, [...(out.get(g.instance) ?? []), g]);
  return out;
}

// section lists the variables of a group under its name, with the number of those that changed.
// Under the heading of its instance a name is plain, while the name of an item stays whole, which
// is what tells the variables of two instances apart.
function section(g, view, opened) {
  const prefix = g.instance === undefined ? "" : `${g.instance}/`;
  const variables = g.variables.map((v) => ({...v, label: v.name.slice(prefix.length)}));
  const changed = changedCount(variables);
  const value = view === "changes" && changed > 0 ? `${g.value}, ${changed} changed` : g.value;
  const head = {...g, label: g.name.slice(prefix.length)};
  return folder(head, value, [table(variables, view)], opened);
}
