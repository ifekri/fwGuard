/* FWGuard Live Traffic SSE Table Updater (strict CSP script-src 'self', zero dependencies).
 * - All HTML escaping, GeoIP lookup, SVG flag rendering, sorting, and pagination run
 *   exclusively on the authenticated Rust backend.
 * - Updates ONLY the table viewport + pagination footer + stat counters in place
 *   without ever reloading the page.
 * - Preserves internal table scroll position during live updates, and switches sort /
 *   page / page-size in place via SSE with zero flicker.
 */
(function () {
  "use strict";

  var root = document.getElementById("live-logs-root");
  if (!root || typeof window.EventSource !== "function") {
    return;
  }

  var streamUrl = root.getAttribute("data-stream-url");
  var initialLive = root.getAttribute("data-live") !== "0";
  var lblLive = root.getAttribute("data-lbl-live") || "Live";
  var lblPaused = root.getAttribute("data-lbl-paused") || "Paused";
  var lblReconn = root.getAttribute("data-lbl-reconnecting") || "Reconnecting...";
  var btnPauseTxt = root.getAttribute("data-btn-pause") || "Pause";
  var btnResumeTxt = root.getAttribute("data-btn-resume") || "Resume";

  var statusText = document.getElementById("logs-live-text");
  var statusDot = document.getElementById("logs-live-dot");
  var toggleBtn = document.getElementById("logs-toggle-btn");
  var refreshBtn = document.getElementById("logs-refresh-btn");
  var updatedEl = document.getElementById("logs-updated-at");
  var statTotal = document.getElementById("logs-stat-total");
  var statBlocked = document.getElementById("logs-stat-blocked");
  var statActive = document.getElementById("logs-stat-active");
  var statCountries = document.getElementById("logs-stat-countries");
  var tableHost = document.getElementById("logs-table-host");

  var es = null;
  var running = false;
  var resetScrollOnNextFrame = false;

  function setStatus(state) {
    if (!statusText || !statusDot) return;
    statusDot.classList.remove("m-dot-success", "m-dot-warning", "m-dot-neutral", "live-pulse");
    if (state === "live") {
      statusDot.classList.add("m-dot-success", "live-pulse");
      statusText.textContent = lblLive;
      if (toggleBtn) toggleBtn.textContent = btnPauseTxt;
    } else if (state === "reconnecting") {
      statusDot.classList.add("m-dot-warning");
      statusText.textContent = lblReconn;
      if (toggleBtn) toggleBtn.textContent = btnPauseTxt;
    } else {
      statusDot.classList.add("m-dot-neutral");
      statusText.textContent = lblPaused;
      if (toggleBtn) toggleBtn.textContent = btnResumeTxt;
    }
  }

  function applySnapshot(payload) {
    if (!payload) return;
    if (statTotal) statTotal.textContent = String(payload.total);
    if (statBlocked) statBlocked.textContent = String(payload.blocked);
    if (statActive) statActive.textContent = String(payload.active);
    if (statCountries) statCountries.textContent = String(payload.countries);
    if (updatedEl && payload.updated_utc) updatedEl.textContent = payload.updated_utc;
    if (tableHost && typeof payload.table_html === "string") {
      var prevScroll = tableHost.querySelector(".logs-table-scroll");
      var prevTop = prevScroll ? prevScroll.scrollTop : 0;
      var prevLeft = prevScroll ? prevScroll.scrollLeft : 0;
      tableHost.innerHTML = payload.table_html;
      var nextScroll = tableHost.querySelector(".logs-table-scroll");
      if (nextScroll) {
        if (resetScrollOnNextFrame) {
          nextScroll.scrollTop = 0;
          nextScroll.scrollLeft = 0;
        } else {
          nextScroll.scrollTop = prevTop;
          nextScroll.scrollLeft = prevLeft;
        }
      }
      resetScrollOnNextFrame = false;
    }
  }

  function connect(oneShot) {
    if (es) {
      es.close();
      es = null;
    }
    if (!oneShot) {
      running = true;
      setStatus("live");
    }
    es = new EventSource(streamUrl);
    es.addEventListener("traffic", function (ev) {
      try {
        var data = JSON.parse(ev.data);
        applySnapshot(data);
        if (oneShot) {
          if (es) {
            es.close();
            es = null;
          }
          setStatus("paused");
        } else {
          setStatus("live");
        }
      } catch (_err) {
        // Ignore malformed SSE frame safely.
      }
    });
    es.onerror = function () {
      if (oneShot) {
        if (es) {
          es.close();
          es = null;
        }
      } else if (running) {
        setStatus("reconnecting");
      }
    };
  }

  function disconnect() {
    running = false;
    if (es) {
      es.close();
      es = null;
    }
    setStatus("paused");
  }

  // In-place sorting, pagination, and rows-per-page switching via SSE (zero page reload).
  if (tableHost) {
    tableHost.addEventListener("click", function (ev) {
      var target = ev.target;
      if (!target || typeof target.closest !== "function") return;
      var link = target.closest("a.th-sort-btn, a.pg-btn, a.pg-size-btn");
      if (!link) return;
      var nextStream = link.getAttribute("data-stream-href");
      var nextPageHref = link.getAttribute("href");
      if (!nextStream) return;
      ev.preventDefault();
      streamUrl = nextStream;
      root.setAttribute("data-stream-url", streamUrl);
      resetScrollOnNextFrame = true;
      if (nextPageHref && window.history && typeof window.history.replaceState === "function") {
        window.history.replaceState(null, "", nextPageHref);
      }
      connect(!running);
    });
  }

  if (toggleBtn) {
    toggleBtn.addEventListener("click", function (ev) {
      ev.preventDefault();
      if (running) {
        disconnect();
      } else {
        connect(false);
      }
    });
  }

  if (refreshBtn) {
    refreshBtn.addEventListener("click", function (ev) {
      ev.preventDefault();
      connect(!running);
    });
  }

  window.addEventListener("beforeunload", function () {
    if (es) es.close();
  });

  if (initialLive) {
    connect(false);
  } else {
    setStatus("paused");
  }
})();
