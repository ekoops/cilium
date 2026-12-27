// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

import {exact, request} from "./dom.js";

// stateClient asks the server for the state at a step of the run of a scenario. The server keeps
// nothing between requests, so each one carries the scenario. The run is deterministic, so an
// answer holds until the next run and is kept.
export function stateClient() {
  let scenario = "";
  let reports = new Map();
  let pending;

  return {
    reset(text = "") {
      pending?.abort();
      scenario = text;
      reports = new Map();
    },

    // get returns the report of step n with the parts of output. A request for another report
    // cancels the one that is in flight.
    get(n, output) {
      const key = `${n} ${output}`;
      if (reports.has(key)) return reports.get(key);

      pending?.abort();
      const abort = new AbortController();
      pending = abort;
      const url = `/api/state?step=${n}&output=${encodeURIComponent(output)}`;
      const report = request(url, {method: "POST", body: scenario, signal: abort.signal})
        .then((body) => JSON.parse(body, exact));
      reports.set(key, report);
      report.catch(() => reports.delete(key));
      return report;
    },
  };
}
