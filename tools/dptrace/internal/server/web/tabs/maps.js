// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

import {el} from "../dom.js";
import {
  changedCount, countText, folder, folders, plain, summary, table, valueAt,
} from "../items.js";

// mapsTab shows the maps of the run, each a section that opens to show its entries. The select
// focuses on one map, and opens it. redraw shows the tab again from the answer it has.
export function mapsTab(redraw) {
  const opened = new Set();
  let focused = "";

  const select = el("select");
  select.addEventListener("change", () => {
    focused = select.value;
    redraw();
  });
  const controls = el("label", "", "focus on ");
  controls.append(select);

  return {
    part: "ebpf:maps",
    title: "Maps",
    controls,
    output: () => "ebpf:maps:*",
    unfocus: () => (focused = ""),

    render(report, view) {
      const maps = report["ebpf:maps"].maps;
      if (!maps.some((m) => m.name === focused)) focused = "";
      select.replaceChildren(new Option("all", ""), ...maps.map((m) => new Option(m.name, m.name)));
      select.value = focused;

      const shown = maps.filter((m) => focused === "" || m.name === focused);
      if (focused !== "") opened.add(focused);
      return [
        summary(title(report, shown[0], focused)),
        folders(shown, shown.map((m) => section(m, view, opened))),
      ];
    },
  };
}

// title counts the maps that the step changed an entry of, or when the tab focuses on a map, its
// entries that changed.
function title(report, map, focused) {
  if (focused === "") return countText(report.changed["ebpf:maps"].length);
  return `${focused}, ${countText(changedCount(map.entries ?? []))}`;
}

// count shows the number of entries of a map. A step that changed the value of an entry leaves the
// number as it was, so there is nothing to put between the old and the new.
function count(map, view) {
  const value = valueAt(map, view);
  return map.old === map.value ? value : plain()(map, view, value)[0];
}

// section lists the entries of a map that are in the view, with a line for those the part leaves
// out. An entry is known by its map as well as its key, which another map may have.
function section(map, view, opened) {
  const entries = map.entries ?? [];
  const items = entries
    .map((e) => ({...e, name: `${map.name}\n${e.name}`, label: e.name}))
    .filter((e) => valueAt(e, view) !== undefined);
  const left = map.total - entries.filter((e) => e.change !== "removed").length;
  const more = `... ${left} more ${left === 1 ? "entry" : "entries"}`;
  const content = items.length === 0
    ? []
    : [table(items, view), ...(map.truncated ? [el("p", "muted", more)] : [])];
  return folder(map, count(map, view), content, opened);
}
