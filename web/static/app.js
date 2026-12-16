(function () {
  "use strict";

  var EXAMPLE_JSON = [
    "{",
    '  "action": "transfer",',
    '  "to": "Dara",',
    '  "amount": 100',
    "}"
  ].join("\n");

  var HISTORY_KEY = "sapi.history.v2";
  var HISTORY_MAX = 20;
  var HISTORY_SHOWN = 8;

  var textarea = document.querySelector("#message");
  var validation = document.querySelector("[data-validation]");
  var sendButton = document.querySelector("[data-send]");
  var responseBox = document.querySelector("[data-response]");
  var statusEl = document.querySelector("[data-response-status]");
  var metaEl = document.querySelector("[data-response-meta]");
  var gutter = document.querySelector(".gutter");
  var countEl = document.querySelector("[data-count]");

  var initialReply = responseBox ? responseBox.querySelector(".response-text") : null;
  var currentReply = initialReply ? initialReply.textContent : "";

  /* --- Small helpers ---------------------------------------------------- */
  function $(selector, root) {
    return (root || document).querySelector(selector);
  }

  function $$(selector, root) {
    return Array.prototype.slice.call((root || document).querySelectorAll(selector));
  }

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text != null) node.textContent = text;
    return node;
  }

  function toast(message, kind) {
    var stack = document.querySelector("[data-toast-stack]");
    if (!stack) return;
    var item = el("div", "toast" + (kind === "error" ? " is-error" : kind === "success" ? " is-success" : ""));
    item.appendChild(el("span", "toast-text", message));
    stack.appendChild(item);
    window.setTimeout(function () {
      if (item.parentNode) item.parentNode.removeChild(item);
    }, 6000);
  }

  async function getJSON(url) {
    var response = await fetch(url, { headers: { "Accept": "application/json" } });
    var raw = await response.text();
    var data = null;
    if (raw) {
      try {
        data = JSON.parse(raw);
      } catch (error) {
        data = null;
      }
    }
    if (!response.ok) {
      var detail = data && (data.error || data.detail);
      throw new Error(detail || "Request failed (HTTP " + response.status + ").");
    }
    return data || {};
  }

  async function postJSON(url, data) {
    var response;
    try {
      response = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(data || {})
      });
    } catch (error) {
      throw new Error("Could not reach the local web interface. Is it still running?");
    }
    var raw = await response.text();
    var result = null;
    if (raw) {
      try {
        result = JSON.parse(raw);
      } catch (error) {
        result = null;
      }
    }
    if (!response.ok || (result && result.ok === false)) {
      var detail = result && (result.error || result.detail);
      throw new Error(detail || "Request failed (HTTP " + response.status + ").");
    }
    return result || {};
  }

  function legacyCopy(text) {
    var helper = document.createElement("textarea");
    helper.value = text;
    helper.setAttribute("readonly", "");
    helper.style.position = "fixed";
    helper.style.top = "-1000px";
    helper.style.opacity = "0";
    document.body.appendChild(helper);
    helper.select();
    var ok = false;
    try {
      ok = document.execCommand("copy");
    } catch (error) {
      ok = false;
    }
    document.body.removeChild(helper);
    return ok;
  }

  async function copyText(text) {
    if (!text) return false;
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
        return true;
      }
    } catch (error) {
      /* fall through to the legacy path */
    }
    return legacyCopy(text);
  }

  function flashLabel(node, message) {
    if (!node) return;
    var previous = node.textContent;
    node.textContent = message;
    window.setTimeout(function () {
      node.textContent = previous;
    }, 1500);
  }

  function formatLocalTimes() {
    $$("[data-ts]").forEach(function (node) {
      var raw = node.getAttribute("data-ts");
      var seconds = Number(raw);
      if (!isFinite(seconds)) return;
      var date = new Date(seconds * 1000);
      if (isNaN(date.getTime())) return;
      node.textContent = date.toLocaleTimeString();
      node.title = date.toLocaleString();
    });
  }

  function prettyEvent(value) {
    return String(value || "")
      .toLowerCase()
      .replace(/_/g, " ")
      .replace(/\b\w/g, function (character) {
        return character.toUpperCase();
      });
  }

  function sentenceEvent(value) {
    var pretty = prettyEvent(value);
    if (!pretty) return "";
    return pretty.charAt(0).toUpperCase() + pretty.slice(1).toLowerCase();
  }

  function truncateId(value) {
    if (!value) return "—";
    return String(value).slice(0, 12) + "…";
  }

  function applySessionDisplay(id) {
    if (!id) return;
    var full = String(id);
    var short = full.slice(0, 10) + "…";
    var code = document.querySelector("[data-session-value]");
    if (code) {
      code.textContent = short;
      code.title = full;
      code.setAttribute("data-full-value", full);
    }
    var statusValue = document.querySelector("[data-status-session]");
    if (statusValue) {
      statusValue.textContent = short;
      statusValue.title = full;
    }
  }

  /* --- Textarea: gutter, count, caret ----------------------------------- */
  function renderGutter() {
    if (!gutter || !textarea) return;
    var lines = textarea.value.split("\n").length;
    gutter.textContent = "";
    for (var index = 1; index <= lines; index += 1) {
      gutter.appendChild(el("div", "gutter-line", String(index)));
    }
    gutter.scrollTop = textarea.scrollTop;
  }

  function syncGutterScroll() {
    if (gutter && textarea) gutter.scrollTop = textarea.scrollTop;
  }

  function caretPosition() {
    if (!textarea) return { line: 1, column: 1 };
    var position = typeof textarea.selectionStart === "number" ? textarea.selectionStart : 0;
    var before = textarea.value.slice(0, position);
    var lines = before.split("\n");
    return { line: lines.length, column: lines[lines.length - 1].length + 1 };
  }

  function updateCount() {
    if (!countEl || !textarea) return;
    var value = textarea.value;
    var lines = value.split("\n").length;
    var chars = value.length;
    var caret = caretPosition();
    countEl.textContent =
      "JSON · " + lines + (lines === 1 ? " line" : " lines") +
      " · " + chars + (chars === 1 ? " char" : " chars") +
      " · Ln " + caret.line + ", Col " + caret.column;
  }

  function setValidation(message) {
    if (!validation || !textarea) return;
    if (message) {
      validation.textContent = message;
      validation.hidden = false;
      textarea.classList.add("is-invalid");
      textarea.setAttribute("aria-invalid", "true");
    } else {
      validation.hidden = true;
      validation.textContent = "";
      textarea.classList.remove("is-invalid");
      textarea.removeAttribute("aria-invalid");
    }
  }

  /* --- Response rendering ----------------------------------------------- */
  function setStatus(text, variant) {
    if (!statusEl) return;
    statusEl.textContent = text;
    statusEl.className = "resp-badge is-" + variant;
  }

  function switchRespTab(name) {
    $$("[data-resp-tab]").forEach(function (tab) {
      var active = tab.getAttribute("data-resp-tab") === name;
      tab.classList.toggle("is-active", active);
      tab.setAttribute("aria-selected", active ? "true" : "false");
    });
    $$("[data-resp-pane]").forEach(function (pane) {
      pane.hidden = pane.getAttribute("data-resp-pane") !== name;
    });
  }

  function renderLoading() {
    if (!responseBox) return;
    responseBox.textContent = "";
    var wrap = el("div", "loading-state");
    var dots = el("span", "loading-dots");
    dots.appendChild(el("span"));
    dots.appendChild(el("span"));
    dots.appendChild(el("span"));
    dots.setAttribute("aria-hidden", "true");
    wrap.appendChild(dots);
    wrap.appendChild(el("span", null, "Sending through the secure session…"));
    responseBox.appendChild(wrap);
  }

  function renderReply(reply) {
    if (!responseBox) return;
    currentReply = reply || "";
    responseBox.textContent = "";
    var pre = el("pre", "response-text", reply || "(empty response)");
    responseBox.appendChild(pre);
  }

  function renderError(message) {
    if (!responseBox) return;
    currentReply = "";
    responseBox.textContent = "";
    var panel = el("div", "response-error");
    panel.setAttribute("role", "alert");
    panel.appendChild(el("span", "response-error-title", "Request failed"));
    panel.appendChild(el("span", "response-error-text mono", message));
    panel.appendChild(el("span", "response-error-hint", "Check that the API server is running and a secure session is connected."));
    responseBox.appendChild(panel);
  }

  function bytes(value) {
    return value == null ? "—" : value + " bytes";
  }

  // Fill the envelope view from a real /send `meta` payload. The AES key is
  // never in the payload, so there is intentionally nothing to fill for it.
  function fillDetails(meta) {
    if (!meta) return;
    function put(key, value) {
      var node = document.querySelector('[data-enc="' + key + '"]');
      if (node) {
        node.textContent = value;
        node.title = value;
      }
    }
    // Request envelope
    put("http_status", meta.http_status == null ? "—" : String(meta.http_status));
    put("request_id", meta.request_id || "—");
    var stamp = Number(meta.timestamp);
    put(
      "timestamp",
      isFinite(stamp) && stamp
        ? new Date(stamp * 1000).toLocaleString() + " (" + meta.timestamp + ")"
        : String(meta.timestamp == null ? "—" : meta.timestamp)
    );
    put("session_id", meta.session_id || "—");
    put("request_nonce_b64", meta.request_nonce_b64 || "—");
    put("request_aad", meta.request_aad || "—");
    put("request_ciphertext_b64", meta.request_ciphertext_b64 || "—");
    put("request_tag_b64", meta.request_tag_b64 || "—");
    put("ciphertext_bytes", bytes(meta.ciphertext_bytes));
    put(
      "plaintext_bytes",
      bytes(meta.plaintext_bytes == null ? meta.request_body_bytes : meta.plaintext_bytes)
    );
    put("nonce_bytes", bytes(meta.nonce_bytes));
    put("pin_verified", meta.pin_verified ? "Yes" : "No");
    // Response envelope
    put("response_status", meta.http_status == null ? "—" : String(meta.http_status));
    put("response_nonce_b64", meta.response_nonce_b64 || "—");
    put("response_ciphertext_b64", meta.response_ciphertext_b64 || "—");
    put("response_tag_b64", meta.response_tag_b64 || "—");
    put("response_body_bytes", bytes(meta.response_body_bytes));
    put("response_plaintext_bytes", bytes(meta.response_plaintext_bytes));

    // Drive the four-stage request pipeline from the same meta payload.
    ["wrap", "encrypt", "verify", "plain"].forEach(function (key) {
      var stage = document.querySelector('[data-stage="' + key + '"]');
      if (!stage) return;
      stage.classList.remove("is-failed");
      stage.classList.add("is-done");
      var slot = stage.querySelector(".stage-val");
      if (!slot) return;
      if (key === "encrypt") {
        slot.textContent = meta.nonce_bytes == null ? "—" : meta.nonce_bytes + " B nonce";
      } else if (key === "verify") {
        slot.textContent = "tag ✓";
      } else if (key === "plain") {
        slot.textContent = meta.http_status == null ? "—" : meta.http_status + " OK";
      }
    });

    var note = document.querySelector("[data-enc-note]");
    if (note) note.hidden = true;
  }

  // Clear the envelope view so a send never shows stale wire values.
  function resetDetails() {
    $$("[data-enc]").forEach(function (node) {
      node.textContent = "—";
      node.removeAttribute("title");
    });
    $$("[data-stage]").forEach(function (stage) {
      stage.classList.remove("is-done", "is-failed");
      var slot = stage.querySelector(".stage-val");
      if (slot) {
        slot.textContent = stage.getAttribute("data-stage") === "wrap" ? "wraps key" : "—";
      }
    });
    var note = document.querySelector("[data-enc-note]");
    if (note) note.hidden = false;
  }

  // Mark the server-check stage when a send fails; resetDetails() clears values.
  function failPipeline() {
    var stage = document.querySelector('[data-stage="verify"]');
    if (stage) {
      stage.classList.remove("is-done");
      stage.classList.add("is-failed");
    }
  }

  // The server renders the raw epoch timestamp; make it human-readable on load.
  function formatEncTimestamps() {
    $$('[data-enc="timestamp"]').forEach(function (node) {
      var raw = node.textContent.trim();
      if (!/^\d{9,}(\.\d+)?$/.test(raw)) return;
      var date = new Date(Number(raw) * 1000);
      if (!isNaN(date.getTime())) {
        node.textContent = date.toLocaleString() + " (" + raw + ")";
      }
    });
  }

  function metaLine(meta, elapsedMs) {
    var parts = [];
    if (elapsedMs != null) parts.push(elapsedMs + " ms");
    if (meta && meta.ciphertext_bytes != null) parts.push(meta.ciphertext_bytes + " B");
    return parts.join(" · ");
  }

  function setMeta(meta, elapsedMs) {
    if (!metaEl) return;
    var text = metaLine(meta, elapsedMs);
    metaEl.textContent = text;
    metaEl.hidden = !text;
  }

  /* --- History ----------------------------------------------------------- */
  function loadHistory() {
    try {
      var raw = sessionStorage.getItem(HISTORY_KEY);
      var parsed = raw ? JSON.parse(raw) : [];
      return Array.isArray(parsed) ? parsed : [];
    } catch (error) {
      return [];
    }
  }

  function saveHistory(entries) {
    try {
      sessionStorage.setItem(HISTORY_KEY, JSON.stringify(entries.slice(0, HISTORY_MAX)));
    } catch (error) {
      /* storage may be unavailable; history is a convenience only */
    }
  }

  function relativeTime(timestamp) {
    var seconds = Math.max(0, Math.floor((Date.now() - Number(timestamp)) / 1000));
    if (seconds < 5) return "just now";
    if (seconds < 60) return seconds + "s ago";
    var minutes = Math.floor(seconds / 60);
    if (minutes < 60) return minutes + "m ago";
    var hours = Math.floor(minutes / 60);
    if (hours < 24) return hours + "h ago";
    return Math.floor(hours / 24) + "d ago";
  }

  function renderHistory() {
    var list = document.querySelector("[data-history-list]");
    if (!list) return;
    var entries = loadHistory();
    list.textContent = "";
    if (!entries.length) {
      list.appendChild(el("p", "history-empty", "No requests yet."));
      return;
    }
    entries.slice(0, HISTORY_SHOWN).forEach(function (entry) {
      var button = document.createElement("button");
      button.type = "button";
      button.className = "history-item";

      var lineOne = el("span", "history-line");
      lineOne.appendChild(el("span", "history-method", "POST"));
      lineOne.appendChild(el("span", "history-path", "/secure"));
      lineOne.appendChild(el("span", "history-code " + (entry.ok ? "is-ok" : "is-err"), entry.ok ? "200" : "ERR"));
      button.appendChild(lineOne);

      var lineTwo = el("span", "history-line sub");
      lineTwo.appendChild(el("span", "history-ms", entry.elapsedMs == null ? "—" : entry.elapsedMs + " ms"));
      lineTwo.appendChild(el("span", "history-age", relativeTime(entry.ts)));
      button.appendChild(lineTwo);

      button.addEventListener("click", function () {
        restoreHistory(entry);
      });
      list.appendChild(button);
    });
  }

  function pushHistory(entry) {
    var entries = loadHistory();
    entries.unshift(entry);
    saveHistory(entries);
    renderHistory();
  }

  function restoreHistory(entry) {
    if (textarea && typeof entry.body === "string") {
      textarea.value = entry.body;
      renderGutter();
      updateCount();
      setValidation("");
    }
    switchRespTab("body");
    if (entry.ok) {
      renderReply(entry.reply);
      setStatus("200 OK", "ok");
      setMeta(entry.meta, entry.elapsedMs);
      fillDetails(entry.meta);
      if (!entry.meta) resetDetails();
    } else {
      renderReply("");
      setStatus("Error", "error");
      if (metaEl) metaEl.hidden = true;
      resetDetails();
      failPipeline();
      renderError(entry.error || "Request failed.");
    }
  }

  /* --- Session controls -------------------------------------------------- */
  function setBusy(button, label) {
    var state = { html: button.innerHTML, width: button.style.minWidth };
    button.style.minWidth = button.offsetWidth + "px";
    button.disabled = true;
    button.textContent = label;
    return state;
  }

  function clearBusy(button, state) {
    button.disabled = false;
    button.innerHTML = state.html;
    button.style.minWidth = state.width;
  }

  function wireSimpleAction(selector, url, payload, busyText) {
    $$(selector).forEach(function (button) {
      button.addEventListener("click", async function () {
        if (button.disabled) return;
        var state = setBusy(button, busyText);
        try {
          await postJSON(url, payload);
          window.location.reload();
        } catch (error) {
          clearBusy(button, state);
          toast(error.message, "error");
        }
      });
    });
  }

  wireSimpleAction("[data-connect]", "/connect", {}, "Connecting…");
  wireSimpleAction("[data-disconnect]", "/disconnect", {}, "Disconnecting…");

  (function wirePinConnect() {
    var button = document.querySelector("[data-connect-with-pin]");
    if (!button) return;
    var input = document.querySelector("#pin-input");
    var errorEl = document.querySelector("[data-pin-error]");

    function showPinError(message) {
      if (errorEl) {
        errorEl.textContent = message;
        errorEl.hidden = false;
      } else {
        toast(message, "error");
      }
    }

    async function verify() {
      var fingerprint = input ? input.value.replace(/\s+/g, "") : "";
      if (errorEl) {
        errorEl.hidden = true;
        errorEl.textContent = "";
      }
      if (!fingerprint) {
        showPinError("Paste a trusted SHA-256 fingerprint first.");
        if (input) input.focus();
        return;
      }
      if (button.disabled) return;
      var state = setBusy(button, "Verifying…");
      try {
        await postJSON("/connect", { fingerprint: fingerprint });
        window.location.reload();
      } catch (error) {
        clearBusy(button, state);
        showPinError(error.message);
      }
    }

    button.addEventListener("click", verify);
    if (input) {
      input.addEventListener("keydown", function (event) {
        if (event.key === "Enter") {
          event.preventDefault();
          verify();
        }
      });
    }
  })();

  /* --- Copy actions ------------------------------------------------------ */
  function wireCopy(buttonSelector, sourceSelector, labelSelector, emptyMessage) {
    var button = document.querySelector(buttonSelector);
    if (!button) return;
    button.addEventListener("click", async function () {
      var source = document.querySelector(sourceSelector);
      var text = source
        ? (source.getAttribute("data-full-value") || source.textContent.trim())
        : "";
      if (!text) {
        toast(emptyMessage, "error");
        return;
      }
      var ok = await copyText(text);
      if (ok) {
        flashLabel(button.querySelector(labelSelector), "Copied");
      } else {
        toast("Copy is unavailable in this browser. Select the text manually.", "error");
      }
    });
  }

  wireCopy("[data-copy-fingerprint]", "[data-fingerprint-value]", "[data-copy-label]", "No fingerprint to copy.");
  wireCopy("[data-copy-session]", "[data-session-value]", "[data-copy-session-label]", "No session ID to copy.");

  var copyResponseButton = document.querySelector("[data-copy-response]");
  if (copyResponseButton) {
    copyResponseButton.addEventListener("click", async function () {
      if (!currentReply) {
        toast("No response to copy yet.", "error");
        return;
      }
      var ok = await copyText(currentReply);
      if (ok) {
        flashLabel(copyResponseButton.querySelector("[data-copy-response-label]"), "Copied");
      } else {
        toast("Copy is unavailable in this browser. Select the text manually.", "error");
      }
    });
  }

  /* --- Editor tools ------------------------------------------------------ */
  $$("[data-format]").forEach(function (button) {
    button.addEventListener("click", function () {
      if (!textarea) return;
      try {
        var parsed = JSON.parse(textarea.value);
        textarea.value = JSON.stringify(parsed, null, 2);
        setValidation("");
        renderGutter();
        updateCount();
        syncGutterScroll();
      } catch (error) {
        setValidation("Cannot format: " + error.message);
      }
    });
  });

  $$("[data-example]").forEach(function (button) {
    button.addEventListener("click", function () {
      if (!textarea) return;
      textarea.value = EXAMPLE_JSON;
      setValidation("");
      renderGutter();
      updateCount();
      syncGutterScroll();
      textarea.focus();
    });
  });

  if (textarea) {
    ["input", "click", "keyup", "select", "focus"].forEach(function (eventName) {
      textarea.addEventListener(eventName, updateCount);
    });
    textarea.addEventListener("input", renderGutter);
    textarea.addEventListener("scroll", syncGutterScroll);
  }

  /* --- Send -------------------------------------------------------------- */
  function recordAndRender(entry) {
    pushHistory(entry);
  }

  if (sendButton) {
    var sendLabel = sendButton.querySelector("[data-send-label]") || sendButton;

    async function send() {
      if (!textarea) return;
      var raw = textarea.value;
      if (!raw.trim()) {
        setValidation("Enter a JSON body before sending.");
        textarea.focus();
        return;
      }
      try {
        JSON.parse(raw);
      } catch (error) {
        setValidation("Invalid JSON: " + error.message);
        textarea.focus();
        return;
      }

      setValidation("");
      switchRespTab("body");
      setStatus("Sending…", "loading");
      if (metaEl) metaEl.hidden = true;
      resetDetails();
      renderLoading();
      sendButton.disabled = true;
      var originalLabel = sendLabel.textContent;
      sendLabel.textContent = "Sending…";
      var started = window.performance && performance.now ? performance.now() : Date.now();

      try {
        var result = await postJSON("/send", { message: raw });
        var elapsed = Math.round(
          (window.performance && performance.now ? performance.now() : Date.now()) - started
        );
        renderReply(result.reply);
        setStatus("200 OK", "ok");
        setMeta(result.meta, elapsed);
        fillDetails(result.meta);
        if (result.meta && result.meta.session_id) {
          applySessionDisplay(result.meta.session_id);
        }
        recordAndRender({
          ts: Date.now(),
          body: raw,
          reply: result.reply,
          meta: result.meta || null,
          elapsedMs: elapsed,
          ok: true
        });
      } catch (error) {
        var failedElapsed = Math.round(
          (window.performance && performance.now ? performance.now() : Date.now()) - started
        );
        setStatus("Error", "error");
        if (metaEl) metaEl.hidden = true;
        resetDetails();
        failPipeline();
        renderError(error.message);
        toast(error.message, "error");
        recordAndRender({
          ts: Date.now(),
          body: raw,
          reply: null,
          meta: null,
          elapsedMs: failedElapsed,
          ok: false,
          error: error.message
        });
      } finally {
        sendButton.disabled = false;
        sendLabel.textContent = originalLabel || "Send";
      }
    }

    sendButton.addEventListener("click", send);

    if (textarea) {
      textarea.addEventListener("keydown", function (event) {
        if ((event.ctrlKey || event.metaKey) && event.key === "Enter") {
          event.preventDefault();
          if (!sendButton.disabled) send();
        }
      });
    }
  }

  /* --- Response tabs ----------------------------------------------------- */
  $$("[data-resp-tab]").forEach(function (tab) {
    tab.addEventListener("click", function () {
      switchRespTab(tab.getAttribute("data-resp-tab"));
    });
  });

  /* --- Event log filters ------------------------------------------------- */
  function setFilterState(filter) {
    $$("[data-filter]").forEach(function (chip) {
      var active = chip.getAttribute("data-filter") === filter;
      chip.classList.toggle("is-active", active);
      chip.setAttribute("aria-pressed", active ? "true" : "false");
    });
  }

  function applyFilter(filter) {
    var rows = $$("[data-log-table] tbody tr");
    var empty = document.querySelector("[data-filter-empty]");
    var visible = 0;
    rows.forEach(function (row) {
      var match = filter === "all" || row.getAttribute("data-result") === filter;
      row.hidden = !match;
      if (match) visible += 1;
    });
    if (empty) empty.hidden = !(rows.length > 0 && visible === 0);
  }

  (function wireFilters() {
    var chips = $$("[data-filter]");
    if (!chips.length) return;
    chips.forEach(function (chip) {
      chip.addEventListener("click", function () {
        var filter = chip.getAttribute("data-filter");
        setFilterState(filter);
        applyFilter(filter);
      });
    });
  })();

  function setFilterCount(name, value) {
    var chip = document.querySelector('[data-filter="' + name + '"]');
    if (!chip) return;
    var count = chip.querySelector(".seg-count");
    if (count) count.textContent = String(value || 0);
  }

  /* --- Event row builder (shared) --------------------------------------- */
  function buildEventRow(event, withRequestId) {
    var row = document.createElement("tr");
    if (withRequestId) {
      row.setAttribute("data-result", event.status === "OK" ? "accepted" : "rejected");
    }

    var time = document.createElement("td");
    time.className = "mono-cell";
    time.setAttribute("data-ts", String(event.time));
    time.textContent = String(Math.floor(Number(event.time) || 0));
    time.title = String(event.time == null ? "" : event.time);
    row.appendChild(time);

    var type = document.createElement("td");
    type.className = "event-cell";
    type.textContent = prettyEvent(event.event_type);
    row.appendChild(type);

    if (withRequestId) {
      var requestId = document.createElement("td");
      requestId.className = "mono-cell";
      requestId.textContent = truncateId(event.request_id);
      requestId.title = event.request_id || "";
      row.appendChild(requestId);
    }

    var detail = document.createElement("td");
    detail.className = "detail-cell";
    detail.textContent = event.detail || "";
    detail.title = event.detail || "";
    row.appendChild(detail);

    var result = document.createElement("td");
    result.className = "col-result";
    var accepted = event.status === "OK";
    result.appendChild(el("span", "badge " + (accepted ? "badge-accepted" : "badge-rejected"), accepted ? "ACCEPTED" : "REJECTED"));
    row.appendChild(result);

    return row;
  }

  /* --- Dashboard: status + live poll ------------------------------------ */
  function setProtState(key, text, variant) {
    var node = document.querySelector('[data-prot-state="' + key + '"]');
    if (!node) return;
    node.className = "state " + variant;
    node.textContent = text;
  }

  function applyProtection(online, connected, verified) {
    setProtState(
      "aes",
      !online ? "API offline" : connected ? "Active" : "On connect",
      online && connected ? "is-ok" : "is-off"
    );
    setProtState(
      "rsa",
      !online ? "API offline" : connected ? "Complete" : "On connect",
      online && connected ? "is-ok" : "is-off"
    );
    setProtState(
      "pin",
      !online ? "API offline" : verified ? "Verified" : connected ? "Not verified" : "Available",
      !online ? "is-off" : verified ? "is-ok" : connected ? "is-warn" : "is-off"
    );
    setProtState("replay", online ? "Enforced" : "API offline", online ? "is-ok" : "is-off");
  }

  function applyStatus(state) {
    var online = Boolean(state && state.online);
    var connected = Boolean(state && state.connected);
    var verified = Boolean(state && state.pin_verified);

    var apiPill = document.querySelector("[data-api-pill]");
    if (apiPill) {
      apiPill.className = "pill " + (online ? "pill-success" : "pill-danger");
      var apiText = apiPill.querySelector("[data-api-pill-text]");
      if (apiText) apiText.textContent = online ? "API online" : "API offline";
    }

    var sessionPill = document.querySelector("[data-session-pill]");
    if (sessionPill) {
      sessionPill.className = "pill " + (!online ? "pill-danger" : verified ? "pill-success" : connected ? "pill-warn" : "pill-neutral");
      var sessionText = sessionPill.querySelector("[data-session-pill-text]");
      if (sessionText) {
        sessionText.textContent = !online
          ? "API offline"
          : verified
            ? "Encrypted · verified"
            : connected
              ? "Encrypted · unverified"
              : "No session";
      }
    }

    var envDot = document.querySelector("[data-env-dot]");
    if (envDot) {
      envDot.className = "env-dot " + (online ? "is-online" : "is-offline");
    }

    var sideSession = document.querySelector("[data-side-session]");
    if (sideSession) {
      sideSession.textContent = "Session: " + (!online ? "API offline" : connected ? "active" : "none");
    }

    var statusApi = document.querySelector("[data-status-api]");
    if (statusApi) {
      statusApi.className = "state " + (online ? "is-ok" : "is-off");
      var statusApiText = statusApi.querySelector("[data-status-api-text]");
      if (statusApiText) statusApiText.textContent = online ? "Running" : "Offline";
    }

    var sessionValue = document.querySelector("[data-status-session]");
    var sessionId = state && state.session_id;
    if (connected && sessionId) {
      applySessionDisplay(sessionId);
    } else if (sessionValue) {
      sessionValue.textContent = "none";
      sessionValue.removeAttribute("title");
    }

    var identity = document.querySelector("[data-status-identity]");
    if (identity) {
      identity.className = "state " + (!online ? "is-off" : verified ? "is-ok" : connected ? "is-warn" : "is-off");
      identity.textContent = !online ? "API offline" : verified ? "Verified" : "Not verified";
    }

    applyProtection(online, connected, verified);
  }

  function applyEvents(data) {
    var body = document.querySelector("[data-events-body]");
    if (!body) return;
    var table = document.querySelector("[data-events-table]");
    var empty = document.querySelector("[data-events-empty]");
    var list = data && Array.isArray(data.events) ? data.events.slice(-10).reverse() : [];

    body.textContent = "";
    list.forEach(function (event) {
      body.appendChild(buildEventRow(event, false));
    });
    if (table) table.hidden = list.length === 0;
    if (empty) empty.hidden = list.length > 0;
    formatLocalTimes();
    renderBreakdown(data && Array.isArray(data.events) ? data.events : []);

    var counts = (data && data.counts) || {};
    var events = document.querySelector("[data-status-events]");
    if (events) {
      events.textContent = String(counts.ok || 0) + " accepted / " + String(counts.rejected || 0) + " rejected";
    }
  }


  function applyLedger(data) {
    var body = document.querySelector("[data-ledger-body]");
    if (!body) return;

    var table = document.querySelector("[data-ledger-table]");
    var empty = document.querySelector("[data-ledger-empty]");
    var balance = document.querySelector("[data-ledger-balance]");
    var count = document.querySelector("[data-ledger-count]");
    var records = data && Array.isArray(data.records) ? data.records : [];

    if (balance) {
      balance.textContent =
        data && data.balance != null ? "$" + data.balance : "—";
    }

    if (count) {
      count.textContent = String(records.length);
      count.hidden = false;
    }

    body.textContent = "";

    records.slice().reverse().forEach(function (record) {
      var row = document.createElement("tr");

      // Display the API-generated timestamp in the browser's local timezone.
      var timeCell = document.createElement("td");
      timeCell.className = "mono-cell";

      var timeNode = document.createElement("time");
      timeNode.setAttribute("data-ledger-time", "");

      if (record.created_at) {
        var date = new Date(record.created_at);

        if (!isNaN(date.getTime())) {
          timeNode.dateTime = record.created_at;
          timeNode.textContent = date.toLocaleString();
          timeNode.title = "Recorded by API: " + record.created_at;
        } else {
          timeNode.textContent = "Invalid timestamp";
        }
      } else {
        timeNode.textContent = "Time unavailable";
      }

      timeCell.appendChild(timeNode);
      row.appendChild(timeCell);

      row.appendChild(
        el("td", "event-cell", String(record.to || "Unknown"))
      );

      row.appendChild(
        el(
          "td",
          "col-result mono-cell",
          "$" + String(record.amount == null ? "0" : record.amount)
        )
      );

      body.appendChild(row);
    });

    if (table) table.hidden = records.length === 0;
    if (empty) empty.hidden = records.length > 0;
  }


  function renderBreakdown(allEvents) {
    var body = document.querySelector("[data-breakdown-body]");
    if (!body) return;
    var table = document.querySelector("[data-breakdown-table]");
    var empty = document.querySelector("[data-breakdown-empty]");
    var list = allEvents.slice(-200);
    var groups = {};
    var order = [];

    list.forEach(function (event) {
      var key = String(event.event_type || "");
      if (!groups[key]) {
        groups[key] = { count: 0, last: 0 };
        order.push(key);
      }
      groups[key].count += 1;
      var stamp = Number(event.time) || 0;
      if (stamp > groups[key].last) groups[key].last = stamp;
    });

    var rows = order.map(function (key) {
      return { key: key, count: groups[key].count, last: groups[key].last };
    }).sort(function (a, b) {
      if (b.count !== a.count) return b.count - a.count;
      return prettyEvent(a.key).localeCompare(prettyEvent(b.key));
    });

    body.textContent = "";
    rows.forEach(function (item) {
      var row = document.createElement("tr");
      row.appendChild(el("td", "event-cell", sentenceEvent(item.key)));
      row.appendChild(el("td", "breakdown-count mono", String(item.count)));
      var last = document.createElement("td");
      last.className = "mono-cell breakdown-last";
      last.setAttribute("data-ts", String(item.last));
      last.textContent = String(Math.floor(item.last));
      row.appendChild(last);
      body.appendChild(row);
    });
    if (table) table.hidden = rows.length === 0;
    if (empty) empty.hidden = rows.length > 0;
    formatLocalTimes();
  }

  function setLive(kind) {
    var indicator = document.querySelector("[data-live-indicator]");
    if (!indicator) return;
    indicator.classList.remove("is-live", "is-reconnecting", "is-offline");
    indicator.classList.add("is-" + kind);
    var label = indicator.querySelector("[data-live-label]");
    if (label) {
      label.textContent = kind === "live" ? "Live" : kind === "reconnecting" ? "Reconnecting…" : "Offline";
    }
  }

  function setUpdated() {
    var node = document.querySelector("[data-last-updated]");
    if (node) node.textContent = "Last updated " + new Date().toLocaleTimeString();
  }

  function initDashboardPoll() {
    var root = document.querySelector("[data-live-poll]");
    if (!root) return;
    var failures = 0;

    async function tick() {
      try {
        var status = await getJSON("/status");
        applyStatus(status);
        var events = await getJSON("/events-data");
        applyEvents(events);
        var ledger = await getJSON("/ledger-data");
        applyLedger(ledger);
        failures = 0;
        setLive("live");
        setUpdated();
      } catch (error) {
        failures += 1;
        setLive(failures >= 2 ? "offline" : "reconnecting");
      }
    }

    $$("[data-refresh]").forEach(function (button) {
      button.addEventListener("click", function () {
        tick();
      });
    });

    tick();
    window.setInterval(tick, 5000);
  }

  /* --- Security: refresh event log -------------------------------------- */
  function initSecurityRefresh() {
    var button = document.querySelector("[data-refresh-events]");
    if (!button) return;

    button.addEventListener("click", async function () {
      if (button.disabled) return;
      var state = setBusy(button, "Refreshing…");
      try {
        var data = await getJSON("/events-data");
        var list = data && Array.isArray(data.events) ? data.events.slice(-30).reverse() : [];
        var body = document.querySelector("[data-log-table] tbody");
        var wrap = document.querySelector("[data-log-wrap]");
        var logEmpty = document.querySelector("[data-log-empty]");
        if (body) {
          body.textContent = "";
          list.forEach(function (event) {
            body.appendChild(buildEventRow(event, true));
          });
        }
        if (wrap) wrap.hidden = list.length === 0;
        if (logEmpty) logEmpty.hidden = list.length > 0;

        var counts = (data && data.counts) || {};
        setFilterCount("all", counts.total);
        setFilterCount("accepted", counts.ok);
        setFilterCount("rejected", counts.rejected);

        var active = document.querySelector("[data-filter].is-active");
        applyFilter(active ? active.getAttribute("data-filter") : "all");
        formatLocalTimes();
        toast("Event log refreshed.", "success");
      } catch (error) {
        toast(error.message, "error");
      } finally {
        clearBusy(button, state);
      }
    });
  }

  /* --- Init -------------------------------------------------------------- */
  renderGutter();
  updateCount();
  formatLocalTimes();
  formatEncTimestamps();
  renderHistory();
  initDashboardPoll();
  initSecurityRefresh();

  if (document.querySelector("[data-history-list]")) {
    window.setInterval(renderHistory, 30000);
  }
})();
