// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

import {el} from "../dom.js";
import {changedCount, countText, section, summary} from "../items.js";

export function registersTab() {
  return {
    part: "ebpf:registers",
    title: "Registers",
    output: () => "ebpf:registers",
    render(report, view) {
      const part = report["ebpf:registers"];
      return [
        summary(countText(changedCount(part.regs))),
        el("h3", "", "frames"),
        frames(part.frames),
        section("regs", part.regs, view),
      ];
    },
  };
}

// frames lists the function of each frame, from the program the run started with.
function frames(funcs) {
  const list = el("ul", "frames");
  funcs.forEach((name, depth) => list.append(el("li", "", `${depth}  ${name}`)));
  return list;
}
