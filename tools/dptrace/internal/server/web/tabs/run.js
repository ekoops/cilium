// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

import {changedCount, countText, summary, table} from "../items.js";

export function runTab() {
  return {
    part: "run",
    title: "Run",
    output: () => "run",
    render(report, view) {
      const {items} = report.run;
      return [summary(countText(changedCount(items))), table(items, view)];
    },
  };
}
