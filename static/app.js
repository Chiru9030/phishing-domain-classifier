(() => {
  let jwt = sessionStorage.getItem("phish_jwt") || "";

  function showToast(msg, isError) {
    const t = document.getElementById("toast");
    t.textContent = msg;
    t.className = isError ? "toast error" : "toast";
    setTimeout(() => { t.className = "toast hidden"; }, 3500);
  }

  function clearEl(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function appendRow(parent, left, right, cls, sub) {
    const row = document.createElement("div");
    row.className = "row-item";
    const top = document.createElement("div");
    top.className = "row-top";
    const l = document.createElement("span");
    l.textContent = left;
    const r = document.createElement("span");
    r.textContent = right;
    if (cls) r.className = cls;
    top.appendChild(l);
    top.appendChild(r);
    row.appendChild(top);
    if (sub) {
      const s = document.createElement("div");
      s.className = "row-sub";
      s.textContent = sub;
      row.appendChild(s);
    }
    parent.appendChild(row);
  }

  function updateAuthUI() {
    const st = document.getElementById("authStatus");
    if (jwt) {
      st.textContent = "ANALYST VERIFIED";
      st.className = "pill pill-ready";
    } else {
      st.textContent = "ANALYST LOCKED";
      st.className = "pill pill-locked";
    }
  }

  async function apiReq(url, opts = {}) {
    const headers = Object.assign({ "Content-Type": "application/json" }, opts.headers || {});
    if (jwt) headers.Authorization = "Bearer " + jwt;
    const res = await fetch(url, Object.assign({}, opts, { headers }));
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.detail || data.error || "Request failed " + res.status);
    return data;
  }

  function renderPrediction(pred) {
    const vBadge = document.getElementById("verdictBadge");
    vBadge.textContent = `${pred.verdict} (${pred.phishing_probability}%)`;
    vBadge.className = pred.verdict === "LEGITIMATE" ? "pill pill-ready" : "pill pill-locked";

    const bBadge = document.getElementById("brandBadge");
    bBadge.textContent = pred.matched_brand ? `Spoof Target: ${pred.matched_brand}` : "No Brand Impersonation";
    bBadge.className = pred.matched_brand ? "pill pill-locked" : "pill pill-ready";

    const dBox = document.getElementById("driversList");
    clearEl(dBox);
    if (!pred.risk_drivers || pred.risk_drivers.length === 0) {
      appendRow(dBox, "Zero anomalous phishing drivers", "LEGITIMATE", "verdict-LEGITIMATE", "Normal lexical structure.");
    } else {
      pred.risk_drivers.forEach((d) => {
        appendRow(dBox, d.description, `+${d.impact} log-odds`, "verdict-" + pred.verdict, `Feature=${d.feature} | Normalized=${d.value}`);
      });
    }

    const f = pred.features;
    const tBox = document.getElementById("telemetryList");
    clearEl(tBox);
    appendRow(tBox, "Hostname & TLD", `${f.hostname} (.${f.tld})`, "verdict-" + pred.verdict, `Length=${f.length} chars | Subdomains=${f.subdomain_depth} | Hyphens=${f.hyphen_count}`);
    appendRow(tBox, "Shannon Entropy", `${f.shannon_entropy} bits/char`, "verdict-" + pred.verdict, `Digit Ratio=${f.digit_ratio} | Punycode=${f.is_punycode} | Raw IP=${f.is_ip_host}`);
    appendRow(tBox, "Lure Keywords", (f.lure_tokens && f.lure_tokens.length) ? f.lure_tokens.join(", ") : "None detected", "verdict-" + pred.verdict, `High-Risk TLD=${f.suspicious_tld}`);
  }

  async function loadHistory() {
    if (!jwt) return;
    try {
      const data = await apiReq("/api/classifications");
      const results = data.results || [];
      document.getElementById("kpiTotal").textContent = String(results.length);
      document.getElementById("kpiPhish").textContent = String(results.filter((r) => r.verdict === "PHISHING").length);
      if (results.length > 0) {
        document.getElementById("kpiProb").textContent = `${results[0].phishing_probability}%`;
        document.getElementById("kpiEntropy").textContent = String(results[0].entropy);
      }

      const hBox = document.getElementById("historyList");
      clearEl(hBox);
      if (results.length === 0) {
        appendRow(hBox, "No domains classified yet", "READY", "verdict-LEGITIMATE", "");
      } else {
        results.forEach((r) => {
          appendRow(hBox, r.hostname, `${r.verdict} (${r.phishing_probability}%)`, "verdict-" + r.verdict, `Brand=${r.matched_brand || "none"} | Entropy=${r.entropy} | ${r.created_at}`);
        });
      }
    } catch (err) {
      showToast(err.message, true);
    }
  }

  document.querySelectorAll(".tab").forEach((tab) => {
    tab.addEventListener("click", () => {
      document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
      tab.classList.add("active");
      document.getElementById(tab.dataset.tab).classList.add("active");
    });
  });

  document.getElementById("presetPhishBtn").addEventListener("click", () => {
    document.getElementById("domainInput").value = "https://xn--micros0ft-login-verify.top/auth";
  });

  document.getElementById("presetCleanBtn").addEventListener("click", () => {
    document.getElementById("domainInput").value = "https://github.com/Chiru9030";
  });

  document.getElementById("authBtn").addEventListener("click", async () => {
    const key = document.getElementById("apiKeyInput").value.trim();
    if (!key) return showToast("Enter Classifier API Key", true);
    try {
      const res = await apiReq("/api/auth/session", { method: "POST", body: JSON.stringify({ api_key: key }) });
      jwt = res.token;
      sessionStorage.setItem("phish_jwt", jwt);
      document.getElementById("apiKeyInput").value = "";
      updateAuthUI();
      showToast("Authenticated as " + res.actor, false);
      await loadHistory();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("singleForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const pred = await apiReq("/api/classify", {
        method: "POST",
        body: JSON.stringify({ domain_or_url: document.getElementById("domainInput").value.trim(), check_external: false }),
      });
      renderPrediction(pred);
      showToast(`${pred.verdict}: ${pred.phishing_probability}%`, pred.verdict === "PHISHING");
      await loadHistory();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("batchForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const lines = document.getElementById("batchInput").value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
    try {
      const data = await apiReq("/api/classify/batch", { method: "POST", body: JSON.stringify({ domains: lines }) });
      const bBox = document.getElementById("batchResults");
      clearEl(bBox);
      (data.results || []).forEach((r) => {
        appendRow(bBox, r.hostname, `${r.verdict} (${r.phishing_probability}%)`, "verdict-" + r.verdict, `Entropy=${r.features.shannon_entropy} | Brand=${r.matched_brand || "none"}`);
      });
      showToast(`Classified ${data.count} domains`, false);
      await loadHistory();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("refreshBtn").addEventListener("click", loadHistory);
  updateAuthUI();
  if (jwt) loadHistory();
})();
