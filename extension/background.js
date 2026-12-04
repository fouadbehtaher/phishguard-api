// Minimal Chrome MV3 service worker: scores the URL of each completed navigation.
const API = "https://YOUR_API_ID.execute-api.us-east-1.amazonaws.com/scan";
const TOKEN = "YOUR_TOKEN"; // do not ship a real shared secret in a published extension; use a per-user flow
chrome.webNavigation.onCompleted.addListener(async (d) => {
  if (d.frameId !== 0 || !d.url.startsWith("http")) return;
  try {
    const r = await fetch(API, { method: "POST", headers: { "content-type": "application/json", "x-api-token": TOKEN }, body: JSON.stringify({ url: d.url }) });
    const [res] = (await r.json()).results;
    if (res.label !== "low_risk") {
      chrome.action.setBadgeText({ tabId: d.tabId, text: res.label === "phishing_likely" ? "!!" : "?" });
      chrome.action.setBadgeBackgroundColor({ tabId: d.tabId, color: res.label === "phishing_likely" ? "#c00" : "#e90" });
    } else chrome.action.setBadgeText({ tabId: d.tabId, text: "" });
  } catch (e) { /* offline: stay silent */ }
});
