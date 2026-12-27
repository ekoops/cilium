// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

export const $ = (id) => document.getElementById(id);

export function el(tag, className = "", text = "") {
  const e = document.createElement(tag);
  e.className = className;
  e.textContent = text;
  return e;
}

// A number that does not fit a double (a 64-bit value of a map) is kept as its digits.
export const exact = (_, v, ctx) =>
  typeof v === "number" && !Number.isSafeInteger(v) && ctx ? BigInt(ctx.source) : v;

// request returns the body of the answer. When the answer is an error it throws the reason the
// server gives, with the status of the answer.
export async function request(url, options) {
  const resp = await fetch(url, options);
  const body = await resp.text();
  if (!resp.ok) {
    const message = reason(body) ?? `${resp.status} ${resp.statusText}`.trim();
    throw Object.assign(new Error(message), {status: resp.status});
  }
  return body;
}

function reason(body) {
  try {
    return JSON.parse(body).error;
  } catch {
    return undefined;
  }
}
