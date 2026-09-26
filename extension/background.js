/**
 * background.js (service worker)
 * ---------------------------------
 * Receives page text from content_script.js, calls the SuRakshaNet FastAPI
 * backend to get a real-time trust score, caches the latest result per tab
 * for the popup to display, and updates the toolbar badge color/text as an
 * always-visible risk indicator.
 */

const API_BASE = "http://localhost:8000"; // change to your deployed backend URL

const latestResultByTab = {}; // tabId -> analysis result

function setBadge(tabId, result) {
  const colors = { Genuine: "#34D399", Suspicious: "#FBBF24", Fake: "#FB5A5A" };
  const label =
    result.trust_score !== undefined && result.trust_score !== null
      ? String(Math.round(result.trust_score))
      : "";
  chrome.action.setBadgeText({ tabId, text: label });
  chrome.action.setBadgeBackgroundColor({
    tabId,
    color: colors[result.prediction] || "#8B98B4",
  });
}

async function analyzePage(url, pageText, tabId) {
  try {
    const resp = await fetch(`${API_BASE}/api/analyze`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url, page_text: pageText }),
    });
    if (!resp.ok) throw new Error(`API returned ${resp.status}`);
    const result = await resp.json();
    latestResultByTab[tabId] = result;
    setBadge(tabId, result);

    // Proactively warn the user on high-risk pages
    if (result.prediction === "Fake") {
      chrome.notifications?.create(`surakshanet-${tabId}`, {
        type: "basic",
        iconUrl: "icons/icon128.png",
        title: "⚠️ Possible fake government scheme site",
        message: `This page scored ${result.trust_score}/100 trust. Avoid entering personal or bank details.`,
        priority: 2,
      });
    }
  } catch (err) {
    // Backend unreachable — fail silently/neutrally, never claim "fake"
    // just because the API call itself failed.
    latestResultByTab[tabId] = {
      url,
      prediction: "Unknown",
      trust_score: null,
      risk_level: "Unknown",
      reasons: [`Backend unreachable: ${err.message}`],
    };
    chrome.action.setBadgeText({ tabId, text: "?" });
    chrome.action.setBadgeBackgroundColor({ tabId, color: "#8B98B4" });
  }
}

chrome.runtime.onMessage.addListener((message, sender) => {
  if (message.type === "PAGE_SCANNED" && sender.tab?.id != null) {
    const { url, pageText } = message.payload;
    analyzePage(url, pageText, sender.tab.id);
  }
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === "GET_LATEST_RESULT") {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      const tabId = tabs[0]?.id;
      sendResponse(latestResultByTab[tabId] || null);
    });
    return true; // keep the message channel open for async sendResponse
  }
});

chrome.tabs.onRemoved.addListener((tabId) => {
  delete latestResultByTab[tabId];
});
