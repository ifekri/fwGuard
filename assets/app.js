/* Progressive enhancement for FWGuard documentation landing page */
(function () {
  var root = document.documentElement;
  var storageKey = "fwguard-docs-theme";
  var themeToggle = document.getElementById("theme-toggle");

  function applyTheme(theme) {
    if (theme === "light") {
      root.setAttribute("data-theme", "light");
    } else {
      root.removeAttribute("data-theme");
    }
    if (themeToggle) {
      themeToggle.setAttribute("aria-label", theme === "light" ? "Switch to dark theme" : "Switch to light theme");
      var label = themeToggle.querySelector("[data-theme-label]");
      if (label) {
        label.textContent = theme === "light" ? "Dark" : "Light";
      }
    }
  }

  var initialTheme = "dark";
  try {
    var saved = localStorage.getItem(storageKey);
    if (saved === "light" || saved === "dark") {
      initialTheme = saved;
    } else if (window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches) {
      initialTheme = "light";
    }
  } catch (_) {}
  applyTheme(initialTheme);

  if (themeToggle) {
    themeToggle.addEventListener("click", function () {
      var current = root.getAttribute("data-theme") === "light" ? "light" : "dark";
      var next = current === "light" ? "dark" : "light";
      try {
        localStorage.setItem(storageKey, next);
      } catch (_) {}
      applyTheme(next);
    });
  }

  var installCode = document.getElementById("install-command");
  var installNote = document.getElementById("install-note");
  var tabButtons = document.querySelectorAll("[data-install-tab]");
  var pillNoAuto = document.getElementById("opt-no-auto-update");
  var pillPlan = document.getElementById("opt-plan");
  var pillBar = document.getElementById("install-pills");

  var activeTab = "quick";

  function renderInstallCommand() {
    if (!installCode) return;
    var noAuto = pillNoAuto && pillNoAuto.getAttribute("aria-pressed") === "true";
    var plan = pillPlan && pillPlan.getAttribute("aria-pressed") === "true";
    var flags = [];
    if (plan && activeTab !== "deb") flags.push("--plan");
    if (noAuto && activeTab !== "source") flags.push("--no-auto-update");

    if (pillBar) {
      pillBar.style.display = activeTab === "source" ? "none" : "flex";
    }
    if (pillPlan) {
      pillPlan.style.display = activeTab === "deb" ? "none" : "inline-flex";
    }

    var cmd = "";
    var note = "";
    if (activeTab === "quick") {
      if (flags.length > 0) {
        cmd = "curl -fsSL https://ifekri.github.io/fwGuard/install.sh | sh -s -- " + flags.join(" ");
      } else {
        cmd = "curl -fsSL https://ifekri.github.io/fwGuard/install.sh | sh";
      }
      note = "Downloads release SHA256SUMS + archive over HTTPS, verifies digests locally, then runs the Rust installer in observe mode.";
    } else if (activeTab === "deb") {
      cmd = "curl -fsSL https://ifekri.github.io/fwGuard/install.sh | sh -s -- --deb" + (noAuto ? " --no-auto-update" : "");
      note = "Downloads the latest SHA256SUMS-verified Debian/Ubuntu .deb package and installs it via apt-get (observe mode default).";
    } else if (activeTab === "tarball") {
      var rustArgs = flags.length > 0 ? " " + flags.join(" ") : "";
      var runner = plan ? "./fwguard-linux-x86_64/fwguard install" : "sudo ./fwguard-linux-x86_64/fwguard install";
      cmd =
        "curl -fsSLO https://github.com/ifekri/fwGuard/releases/latest/download/fwguard-linux-x86_64.tar.gz \\\n" +
        "  && curl -fsSLO https://github.com/ifekri/fwGuard/releases/latest/download/SHA256SUMS \\\n" +
        "  && sha256sum --ignore-missing -c SHA256SUMS \\\n" +
        "  && tar -xzf fwguard-linux-x86_64.tar.gz \\\n" +
        "  && " + runner + rustArgs;
      note = "Direct zero-shell-bootstrap path: inspect SHA256SUMS manually, extract, and invoke the Rust binary directly (replace x86_64 with aarch64 for ARM64).";
    } else {
      cmd =
        "git clone https://github.com/ifekri/fwGuard.git \\\n" +
        "  && cd fwGuard \\\n" +
        "  && cargo build --workspace --release \\\n" +
        "  && sudo ./target/release/fwguard install";
      note = "Builds all 13 Rust crates cleanly from source using Cargo / Rust 1.99.0.";
    }

    installCode.textContent = cmd;
    if (installNote) {
      installNote.textContent = note;
    }
  }

  tabButtons.forEach(function (btn) {
    btn.addEventListener("click", function () {
      activeTab = btn.getAttribute("data-install-tab") || "quick";
      tabButtons.forEach(function (b) {
        var isCurrent = b === btn;
        b.classList.toggle("is-active", isCurrent);
        b.setAttribute("aria-selected", isCurrent ? "true" : "false");
      });
      renderInstallCommand();
    });
  });

  [pillNoAuto, pillPlan].forEach(function (pill) {
    if (!pill) return;
    pill.addEventListener("click", function () {
      var pressed = pill.getAttribute("aria-pressed") === "true";
      pill.setAttribute("aria-pressed", pressed ? "false" : "true");
      renderInstallCommand();
    });
  });

  renderInstallCommand();

  function copyText(text, btn) {
    function markCopied() {
      var original = btn.getAttribute("data-label") || "Copy";
      btn.textContent = "Copied";
      btn.classList.add("copied");
      setTimeout(function () {
        btn.textContent = original;
        btn.classList.remove("copied");
      }, 1600);
    }

    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(markCopied, function () {});
      return;
    }

    var area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "absolute";
    area.style.left = "-9999px";
    document.body.appendChild(area);
    area.select();
    try {
      document.execCommand("copy");
      markCopied();
    } catch (_) {}
    document.body.removeChild(area);
  }

  document.querySelectorAll("[data-copy-target]").forEach(function (btn) {
    btn.setAttribute("data-label", btn.textContent.trim());
    btn.addEventListener("click", function () {
      var id = btn.getAttribute("data-copy-target");
      var target = id ? document.getElementById(id) : null;
      if (target) {
        copyText(target.textContent, btn);
      }
    });
  });
})();
