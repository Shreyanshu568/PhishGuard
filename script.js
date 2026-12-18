let currentMode = "url";

function switchMode(mode) {
  currentMode = mode;
  document.getElementById("tab-url").classList.toggle("active", mode === "url");
  document.getElementById("tab-msg").classList.toggle("active", mode === "message");
  document.getElementById("url-panel").style.display = mode === "url" ? "block" : "none";
  document.getElementById("msg-panel").style.display = mode === "message" ? "block" : "none";
  document.getElementById("report-box").classList.remove("visible");
}

function loadSample() {
  if (currentMode === "url") {
    document.getElementById("url-input").value = "http://sbi-kyc.co.in@secure-verify-portal.xyz/login";
  } else {
    document.getElementById("msg-input").value =
      "Urgent action required! Your bank account is blocked. Update KYC immediately at http://sbi-kyc.co.in@secure-verify-portal.xyz/login";
  }
} 

async function runScan() {
  const content =
    currentMode === "url"
      ? document.getElementById("url-input").value.trim()
      : document.getElementById("msg-input").value.trim();

  if (!content) return;

  const btn = document.getElementById("scan-btn");
  btn.textContent = "Scanning...";
  btn.disabled = true;

  try {
    const endpoint = currentMode === "url" ? "/api/scan-url" : "/api/scan-message";
    const res = await fetch(endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ content })
    });
    const data = await res.json();
    renderReport(data);
  } catch (err) {
    alert("Could not connect to PhishGuard backend.");
  } finally {
    btn.textContent = "Run Scan";
    btn.disabled = false;
  }
}

function renderReport(data) {
  const reportBox = document.getElementById("report-box");
  const score = data.risk_score;
  const color = score >= 60 ? "var(--danger)" : score >= 30 ? "var(--warn)" : "var(--safe)";

  document.getElementById("report-verdict").textContent = data.verdict;
  document.getElementById("report-verdict").style.color = color;
  document.getElementById("report-score").textContent = `${score}/100`;
  document.getElementById("report-score").style.color = color;

  const fill = document.getElementById("meter-fill");
  fill.style.width = `${score}%`;
  fill.style.background = color;

  if (currentMode === "url") {
    document.getElementById("meta-label-1").textContent = "Domain";
    document.getElementById("meta-value-1").textContent = data.domain;
  } else {
    document.getElementById("meta-label-1").textContent = "URLs Found";
    document.getElementById("meta-value-1").textContent = String(data.urls_found);
  }

  document.getElementById("meta-value-2").textContent = data.mitre_attack;

  const list = document.getElementById("findings-list");
  list.innerHTML = "";

  if (data.reasons && data.reasons.length > 0) {
    data.reasons.forEach((reason) => {
      const li = document.createElement("li");
      li.textContent = reason;
      list.appendChild(li);
    });
  } else {
    const li = document.createElement("li");
    li.className = "safe-item";
    li.textContent = "No suspicious indicators detected.";
    list.appendChild(li);
  }

  reportBox.classList.add("visible");
}