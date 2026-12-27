// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

import {el} from "../dom.js";
import {changedCount, countText, plain, spaced, summary, table} from "../items.js";

// stackTab shows the stack of the frame that runs, or of the frame the select pins. reload asks
// the dock to show the tab again.
export function stackTab(reload) {
  let pinned = null;
  let missed; // the frame that the step before did not have, and its step

  const frames = el("select");
  frames.addEventListener("change", () => {
    pinned = frames.value === "" ? null : Number(frames.value);
    reload();
  });
  const controls = el("label", "", "frame ");
  controls.append(frames);

  // The frames come with the registers of the frame that runs, of which one is enough.
  const output = () => "ebpf:registers:r10,ebpf:stack" + (pinned === null ? "" : `:${pinned}`);

  return {
    part: "ebpf:stack",
    title: "Stack",
    controls,
    output,

    // recover is for a step that does not have the pinned frame: it asks for the frame that runs.
    recover(n) {
      if (pinned === null) return undefined;
      missed = {frame: pinned, n};
      pinned = null;
      return output();
    },

    render(report, view) {
      const funcs = report["ebpf:registers"].frames;
      const part = report["ebpf:stack"];
      controls.hidden = funcs.length < 2;
      frames.replaceChildren(
        new Option("that runs", ""),
        ...funcs.map((name, depth) => new Option(`${depth}  ${name}`, depth)));
      frames.value = pinned === null ? "" : String(pinned);

      const note = missed?.n === report.step.n
        ? [el("p", "flag", `this step has no frame ${missed.frame}`)]
        : [];
      return [
        ...note,
        summary(`frame ${part.frame}, ${countText(changedCount(part.words))}`),
        table(part.words, view, plain(spaced)),
      ];
    },
  };
}
