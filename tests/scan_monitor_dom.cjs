"use strict";

// Synthetic DOM/state-machine regression only. This is not a browser E2E test,
// does not send HTTP requests, and does not run any scanning tool.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const code = fs.readFileSync(path.join(__dirname, "../toolkit/static/scan.js"), "utf8");

function record(changes = {}) {
  return {
    id: 1, status: "running", log_cursor: 0, log: null, partial: false,
    cancel_requested: false, reason: null, finished_at: null, ...changes,
  };
}

function response(value = record(), changes = {}) {
  return { ok: true, redirected: false, status: 200, json: async () => value, ...changes };
}

function deferred() {
  let resolve;
  const promise = new Promise((done) => { resolve = done; });
  return { promise, resolve };
}

function monitor(fetchResult = async () => response()) {
  const listeners = {};
  const formListeners = {};
  const timers = new Map();
  const requests = [];
  let counter = 0;
  let reloads = 0;
  const button = { disabled: false, textContent: "Request cancellation" };
  const elements = new Map();
  for (const id of [
    "scan-monitor", "scan-status", "scan-cursor", "scan-last-update", "scan-connection",
    "scan-finished", "scan-log", "scan-log-empty", "scan-partial", "scan-reason",
    "scan-reason-box", "scan-cancel-pending", "scan-cancel-form",
  ]) {
    const element = { textContent: "", hidden: false, dataset: {} };
    Object.defineProperty(element, "innerHTML", { set: () => assert.fail("Unsafe HTML assignment") });
    elements.set(id, element);
  }
  elements.get("scan-monitor").dataset = {
    status: "running", cursor: "0", scanId: "1", eventsUrl: "/scans/1/events",
  };
  Object.assign(elements.get("scan-cancel-form"), {
    addEventListener: (event, handler) => { formListeners[event] = handler; },
    querySelector: () => button,
  });
  const window = {
    location: {
      href: "http://127.0.0.1/scans/1", origin: "http://127.0.0.1",
      reload: () => { reloads += 1; },
    },
    addEventListener: (event, handler) => { listeners[event] = handler; },
    setTimeout: (fn, ms) => { timers.set(++counter, { fn, ms }); return counter; },
    clearTimeout: (id) => timers.delete(id),
  };
  vm.runInNewContext(code, {
    document: { getElementById: (id) => elements.get(id) }, window, URL, AbortController, Date,
    fetch: async (url, options) => {
      requests.push({ url, options });
      return fetchResult(requests.length);
    },
  });
  return {
    element: (id) => elements.get(id), button, requests,
    submit: () => formListeners.submit(),
    hide: () => listeners.pagehide(),
    restore: () => listeners.pageshow({ persisted: true }),
    reloads: () => reloads,
    pollCount: () => [...timers.values()].filter((timer) => timer.fn.name === "poll").length,
    poll: () => {
      const pending = [...timers.entries()].find(([, timer]) => timer.fn.name === "poll");
      assert.ok(pending, "Expected one scheduled status poll");
      timers.delete(pending[0]);
      return pending[1].fn();
    },
  };
}

const cases = [
  ["ordinary in-flight submission stays disabled", async () => {
    const ui = monitor();
    ui.submit();
    await ui.poll();
    assert.equal(ui.button.disabled, true);
    assert.match(ui.button.textContent, /Submitting/);
  }],
  ["cached return requires fresh authority before retrying cancellation", async () => {
    const pending = deferred();
    const ui = monitor(() => pending.promise);
    ui.submit(); ui.hide(); ui.restore();
    assert.equal(ui.element("scan-cancel-form").hidden, true);
    assert.equal(ui.button.disabled, true);
    const poll = ui.poll();
    assert.equal(ui.element("scan-cancel-form").hidden, true);
    pending.resolve(response());
    await poll;
    assert.equal(ui.element("scan-cancel-form").hidden, false);
    assert.equal(ui.button.disabled, false);
    assert.equal(ui.button.textContent, "Request cancellation");
    assert.equal(ui.pollCount(), 1);
  }],
  ["recorded cancellation stays hidden and pending", async () => {
    const ui = monitor(async () => response(record({ cancel_requested: true })));
    ui.submit(); ui.hide(); ui.restore(); await ui.poll();
    assert.equal(ui.element("scan-cancel-form").hidden, true);
    assert.equal(ui.element("scan-cancel-pending").hidden, false);
    assert.equal(ui.button.disabled, true);
  }],
  ["disconnected restore retains unknown state then recovers", async () => {
    const ui = monitor(async (attempt) => {
      if (attempt === 1) throw new Error("SYNTHETIC network unavailable");
      return response();
    });
    ui.submit(); ui.hide(); ui.restore(); await ui.poll();
    assert.equal(ui.element("scan-cancel-form").hidden, true);
    assert.equal(ui.button.disabled, true);
    assert.match(ui.element("scan-connection").textContent, /Connection lost/);
    await ui.poll();
    assert.equal(ui.button.disabled, false);
  }],
  ["old lifecycle response cannot overwrite restored state or its pending request", async () => {
    const old = deferred();
    const fresh = deferred();
    const ui = monitor((attempt) => attempt === 1 ? old.promise : fresh.promise);
    const oldPoll = ui.poll();
    ui.submit(); ui.hide(); ui.restore();
    assert.equal(ui.requests[0].options.signal.aborted, true);
    const newPoll = ui.poll();
    old.resolve(response(record({ status: "completed", log_cursor: 99, cancel_requested: true })));
    await oldPoll;
    assert.equal(ui.element("scan-monitor").dataset.status, "running");
    assert.equal(ui.element("scan-cancel-form").hidden, true);
    assert.equal(ui.reloads(), 0);
    fresh.resolve(response(record({ log_cursor: 2, log: "SYNTHETIC fresh output" })));
    await newPoll;
    assert.equal(ui.element("scan-cursor").textContent, "2");
    assert.equal(ui.button.disabled, false);
    assert.equal(ui.pollCount(), 1);
  }],
  ["expired session does not re-enable a cached cancel action", async () => {
    const ui = monitor(async () => response(null, { redirected: true }));
    ui.submit(); ui.hide(); ui.restore(); await ui.poll();
    assert.equal(ui.element("scan-cancel-form").hidden, true);
    assert.equal(ui.button.disabled, true);
    assert.match(ui.element("scan-connection").textContent, /sign in again/);
    assert.equal(ui.pollCount(), 0);
  }],
  ["terminal response reloads persisted result and stops polling", async () => {
    const ui = monitor(async () => response(record({ status: "cancelled", partial: true })));
    ui.submit(); ui.hide(); ui.restore(); await ui.poll();
    assert.equal(ui.element("scan-cancel-form").hidden, true);
    assert.equal(ui.element("scan-partial").hidden, false);
    assert.equal(ui.reloads(), 1);
    assert.equal(ui.pollCount(), 0);
  }],
  ["malformed responses retain unknown state and tool text is never HTML", async () => {
    const text = "<script>SYNTHETIC()</script>";
    const ui = monitor(async (attempt) => response(record(
      attempt === 1 ? { cancel_requested: "false" } : { log_cursor: 1, log: text },
    )));
    ui.hide(); ui.restore(); await ui.poll();
    assert.equal(ui.element("scan-cancel-form").hidden, true);
    assert.equal(ui.button.disabled, true);
    await ui.poll();
    assert.equal(ui.element("scan-log").textContent, text);
    assert.equal(ui.button.disabled, false);
    assert.equal(ui.requests[1].options.cache, "no-store");
    assert.equal(ui.requests[1].options.credentials, "same-origin");
  }],
];

(async () => {
  for (const [name, test] of cases) {
    try { await test(); }
    catch (error) { throw new Error(name + ": " + error.message); }
  }
  console.log(JSON.stringify({ scope: "SYNTHETIC DOM ONLY; NO BROWSER OR NETWORK", passed: cases.length }));
})().catch((error) => { console.error(error.message); process.exitCode = 1; });
