// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

import {changedCount, countText, summary, table} from "../items.js";

export function ctxTab() {
  return {
    part: "ebpf:ctx",
    title: "Ctx",
    output: () => "ebpf:ctx",
    render(report, view) {
      const {items} = report["ebpf:ctx"];
      return [summary(countText(changedCount(items))), table(items, view)];
    },
  };
}
