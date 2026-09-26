const API_BASE = "http://localhost:8000";

function badgeClass(prediction) {
  return { Genuine: "genuine", Suspicious: "suspicious", Fake: "fake" }[prediction] || "unknown";
}

function render(result) {
  document.getElementById("loading").style.display = "none";

  if (!result) {
    document.getElementById("unavailable").style.display = "block";
    return;
  }

  document.getElementById("content").style.display = "block";
  document.getElementById("pageUrl").textContent = result.url || "";

  const score = result.trust_score;
  document.getElementById("scoreNum").textContent = score !== null && score !== undefined ? Math.round(score) : "--";

  const badge = document.getElementById("verdictBadge");
  badge.textContent = result.prediction || "Unknown";
  badge.className = "sn-badge " + badgeClass(result.prediction);

  document.getElementById("riskLevel").textContent = "Risk: " + (result.risk_level || "Unknown");

  const gauge = document.querySelector(".sn-gauge");
  const colors = { Genuine: "#34D399", Suspicious: "#FBBF24", Fake: "#FB5A5A" };
  gauge.style.borderColor = colors[result.prediction] || "#223050";

  const list = document.getElementById("reasonsList");
  list.innerHTML = "";
  (result.reasons || []).forEach((r) => {
    const div = document.createElement("div");
    div.className = "sn-reason-item";
    div.textContent = r;
    list.appendChild(div);
  });

  document.getElementById("reportBtn").onclick = () => {
    fetch(`${API_BASE}/api/report`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: result.url, reason: "User-flagged via popup" }),
    }).then(() => {
      document.getElementById("reportBtn").textContent = "Reported ✓";
    });
  };
}

chrome.runtime.sendMessage({ type: "GET_LATEST_RESULT" }, (result) => {
  render(result);
});
