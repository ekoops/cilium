// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

import {el} from "../dom.js";
import {countText, pairs, section, summary} from "../items.js";

const bytesPerRow = 16;
const payloadShown = 32; // bytes of a payload that the step left as it was

export function packetTab() {
  return {
    part: "packet",
    title: "Packet",
    output: () => "packet",
    render(report, view) {
      const part = report.packet;
      return [
        summary(countText(report.changed.packet.length)),
        section("fields", part.fields, view),
        section("members", part.members, view),
        section("bytes", part.bytes, view, bytes),
      ];
    },
  };
}

// bytes makes the rows of a header: sixteen bytes to a row, those that differ from the other
// state marked. A payload that the step left alone is cut.
function bytes(item, view, value) {
  const shown = pairs(value);
  const changed = item.change === "changed";
  const other = changed && pairs((view === "before" ? item.value : item.old) ?? "");
  const differs = (i) => other && other[i] !== shown[i];

  const cut = item.name === "payload" && !item.change && shown.length > payloadShown;
  const visible = cut ? shown.slice(0, payloadShown) : shown;
  const rows = [];
  for (let start = 0; start < visible.length; start += bytesPerRow) {
    const row = [];
    for (let i = start; i < Math.min(start + bytesPerRow, visible.length); i++) {
      if (i > start) row.push(" ");
      row.push(differs(i) ? el("span", "diff", visible[i]) : visible[i]);
    }
    rows.push(row);
  }
  if (cut) rows.push(el("span", "muted", `... ${shown.length - payloadShown} more bytes`));
  return rows;
}
