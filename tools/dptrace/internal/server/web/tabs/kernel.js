// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

import {changedCount, countText, summary, table} from "../items.js";

export function kernelTab() {
  return {
    part: "kernel",
    title: "Kernel",
    output: () => "kernel",
    render(report, view) {
      const {items} = report.kernel;
      return [summary(countText(changedCount(items))), table(items, view)];
    },
  };
}
