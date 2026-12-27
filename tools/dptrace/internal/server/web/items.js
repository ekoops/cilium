// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

import {el} from "./dom.js";

const marks = {added: "+", changed: "~", removed: "-"};

// valueAt is what an item holds in a view of the state: before the step, after it, or the changes,
// which are the state after the step with a removed item as it was. It is undefined for an item
// that does not exist in that state.
export function valueAt(item, view) {
  const was = (item.change ? item.old : item.value) ?? "";
  const is = item.value ?? "";
  if (view === "before") return item.change === "added" ? undefined : was;
  if (view === "after") return item.change === "removed" ? undefined : is;
  return item.change === "removed" ? was : is;
}

export const summary = (text) => el("p", "summary", text);
export const changedCount = (items) => items.filter((item) => item.change).length;
export const countText = (n) => (n === 0 ? "unchanged" : `${n} changed`);

// pairs splits the hex of some bytes into one string for each.
export const pairs = (hex) => hex.match(/../g) ?? [];
export const spaced = (hex) => pairs(hex).join(" ");

// plain makes the cell of an item from its value: format of it, and in the view of the changes
// the old one before the new one.
export function plain(format = (value) => value) {
  return (item, view, value) => {
    if (view !== "changes" || item.change !== "changed") return [format(value)];
    return [[el("del", "", format(item.old ?? "")), " -> ", el("ins", "", format(value))]];
  };
}

// section is a titled table of items, and nothing when there are none.
export function section(title, items, view, cells) {
  return items.length ? [el("h3", "", title), table(items, view, cells)] : [];
}

// table lists the items in the view, with a mark for what the step did to each. cells gives the
// content of the value cell of an item, one for each row it takes. Each row of an item has its name
// as data, which is how a chip finds it, and the first shows it.
export function table(items, view, cells = plain()) {
  const t = el("table", "items");
  const body = t.createTBody();
  for (const item of items) {
    const value = valueAt(item, view);
    if (value === undefined) continue;
    cells(item, view, value).forEach((content, i) => {
      const tr = body.insertRow();
      tr.dataset.name = item.name;
      tr.dataset.change = item.change ?? "";
      const mark = el("td", "mark", " ");
      const name = el("td", "name");
      if (i === 0) {
        mark.textContent = marks[item.change] ?? " ";
        mark.title = item.change ?? "";
        name.textContent = item.name;
      }
      const cell = el("td", "value");
      cell.append(...[content].flat());
      tr.append(mark, name, cell);
    });
  }
  return t;
}
