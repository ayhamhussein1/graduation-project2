(() => {
  "use strict";

  const monitor = document.getElementById("scan-monitor");
  if (!monitor) return;

  const activeStates = new Set(["queued", "running"]);
  const knownStates = new Set([
    "queued", "running", "completed", "failed", "cancelled", "timed_out", "interrupted",
  ]);
  const stateLabel = document.getElementById("scan-status");
  const cursorLabel = document.getElementById("scan-cursor");
  const lastUpdate = document.getElementById("scan-last-update");
  const connection = document.getElementById("scan-connection");
  const finished = document.getElementById("scan-finished");
  const log = document.getElementById("scan-log");
  const emptyLog = document.getElementById("scan-log-empty");
  const partial = document.getElementById("scan-partial");
  const reason = document.getElementById("scan-reason");
  const reasonBox = document.getElementById("scan-reason-box");
  const cancelPending = document.getElementById("scan-cancel-pending");
  const cancelForm = document.getElementById("scan-cancel-form");
  const cancelButton = cancelForm.querySelector("button");
  const cancelLabel = cancelButton.textContent;
  let state = monitor.dataset.status;
  let cursor = Number(monitor.dataset.cursor);
  let timer = null;
  let stopped = !activeStates.has(state);
  let pendingRequest = null;
  let pageGeneration = 0;
  let restoredStatePending = false;

  if (!Number.isSafeInteger(cursor) || cursor < 0) cursor = 0;

  function updateRecord(record) {
    if (
      !record || String(record.id) !== monitor.dataset.scanId ||
      !knownStates.has(record.status) ||
      !Number.isSafeInteger(record.log_cursor) || record.log_cursor < 0 ||
      !(record.log === null || typeof record.log === "string") ||
      typeof record.partial !== "boolean" ||
      typeof record.cancel_requested !== "boolean" ||
      !(record.reason === null || typeof record.reason === "string") ||
      !(record.finished_at === null || typeof record.finished_at === "string")
    ) {
      throw new Error("Invalid status response");
    }

    const wasActive = activeStates.has(state);
    state = record.status;
    cursor = record.log_cursor;
    monitor.dataset.status = state;
    monitor.dataset.cursor = String(cursor);
    stateLabel.textContent = state.replaceAll("_", " ");
    cursorLabel.textContent = String(cursor);
    lastUpdate.textContent = new Date().toISOString().replace("T", " ");
    finished.textContent = record.finished_at
      ? record.finished_at.replace("T", " ")
      : "Not recorded";

    if (record.log !== null) {
      log.textContent = record.log;
      emptyLog.hidden = record.log.length > 0;
    }
    partial.hidden = !record.partial;
    reason.textContent = record.reason || "";
    reasonBox.hidden = !record.reason;
    cancelPending.hidden = !record.cancel_requested || !activeStates.has(state);
    cancelForm.hidden = record.cancel_requested || !activeStates.has(state);
    if (restoredStatePending) {
      // A cached form can retain the disabled submit button after an unsuccessful
      // POST. Only a fresh status response may make cancellation available again.
      cancelButton.disabled = record.cancel_requested || !activeStates.has(state);
      cancelButton.textContent = cancelLabel;
      restoredStatePending = false;
    }
    stopped = !activeStates.has(state);
    connection.textContent = stopped
      ? "This execution has ended. Automatic refresh is stopped."
      : "Connected. Refreshing the saved execution record every second.";
    if (wasActive && stopped) window.location.reload();
  }

  async function poll() {
    if (stopped || pendingRequest !== null) return;
    const controller = new AbortController();
    const generation = pageGeneration;
    pendingRequest = controller;
    const timeout = window.setTimeout(() => controller.abort(), 8000);
    try {
      const url = new URL(monitor.dataset.eventsUrl, window.location.href);
      if (url.origin !== window.location.origin) {
        stopped = true;
        throw new Error("Invalid status URL");
      }
      url.searchParams.set("after", String(cursor));
      const response = await fetch(url, {
        credentials: "same-origin",
        cache: "no-store",
        headers: { Accept: "application/json" },
        signal: controller.signal,
      });
      if (generation !== pageGeneration) return;
      if (response.redirected || response.status === 401 || response.status === 403) {
        stopped = true;
        connection.textContent = "Access could not be verified. Reload the page and sign in again to continue.";
        return;
      }
      if (!response.ok) throw new Error("Status unavailable");
      const record = await response.json();
      if (!stopped && generation === pageGeneration) updateRecord(record);
    } catch (_error) {
      if (generation === pageGeneration) {
        connection.textContent = stopped
          ? "Automatic refresh stopped. Reload the page to retrieve the saved record."
          : "Connection lost or status unavailable. Showing the last saved update and retrying shortly.";
      }
    } finally {
      window.clearTimeout(timeout);
      if (pendingRequest === controller) pendingRequest = null;
      if (!stopped && generation === pageGeneration) timer = window.setTimeout(poll, 1000);
    }
  }

  cancelForm.addEventListener("submit", () => {
    cancelButton.disabled = true;
    cancelButton.textContent = "Submitting cancellation request…";
  });

  window.addEventListener("pagehide", () => {
    pageGeneration += 1;
    stopped = true;
    window.clearTimeout(timer);
    if (pendingRequest) pendingRequest.abort();
    pendingRequest = null;
  });

  window.addEventListener("pageshow", (event) => {
    if (!event.persisted) return;
    pageGeneration += 1;
    window.clearTimeout(timer);
    stopped = !activeStates.has(state);
    if (!stopped) {
      restoredStatePending = true;
      cancelForm.hidden = true;
      cancelButton.disabled = true;
      cancelPending.hidden = true;
      connection.textContent = "Reconnecting. Waiting for a fresh saved execution record.";
      timer = window.setTimeout(poll, 0);
    }
  });

  if (!stopped) timer = window.setTimeout(poll, 1000);
})();
