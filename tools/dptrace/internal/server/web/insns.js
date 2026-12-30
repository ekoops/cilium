// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

import {el} from "./dom.js";

// slotWidth is the number of digits of the widest slot in the trace t, and 0 when no instruction
// has a slot. The slots of all the lists are as wide.
export function slotWidth(t) {
  let widest = -1;
  for (const seg of t.segments) {
    for (const s of seg.steps) {
      for (const i of s.insns ?? []) widest = Math.max(widest, i.slot ?? -1);
    }
  }
  return widest < 0 ? 0 : String(widest).length;
}

// insnList lists the instructions of a step, one to a line, in the order they ran. One of another
// line than the instruction before it has that line before it, and the instructions are indented
// under a line. It is one text node: an element for each instruction costs three times as much to
// draw.
export function insnList(insns, width) {
  const gap = width ? "  " : "";
  const lines = [];
  for (const i of insns) {
    if (i.line) lines.push(where(i.line));
    lines.push("  " + String(i.slot ?? "").padStart(width) + gap + i.text);
  }
  return el("div", "insns", lines.join("\n"));
}

const where = ({file, line, text}) => `${file}:${line}` + (text ? `  ${text}` : "");
