/**
 * content_script.js
 * -------------------
 * Runs on every visited page. Extracts a lightweight text snapshot (title,
 * meta description, and visible body text, truncated) for the NLP signal,
 * and detects login/OTP-style form fields as an extra heuristic. Sends
 * this to the background service worker, which calls the FastAPI backend.
 *
 * Only text is read here — no keystrokes, form values, or personal data
 * are captured or transmitted.
 */

(function () {
  function extractPageText() {
    const title = document.title || "";
    const metaDesc =
      document.querySelector('meta[name="description"]')?.content || "";
    const bodyText = document.body ? document.body.innerText : "";
    const combined = `${title}. ${metaDesc}. ${bodyText}`;
    // Cap length sent to the backend (NLP model doesn't need the whole page)
    return combined.replace(/\s+/g, " ").trim().slice(0, 4000);
  }

  function detectSensitiveFormFields() {
    const inputs = Array.from(document.querySelectorAll("input"));
    const nameAttrs = inputs
      .map((i) => `${i.name} ${i.id} ${i.placeholder}`.toLowerCase())
      .join(" ");
    return {
      hasOtpField: /otp|one[-\s]?time/.test(nameAttrs),
      hasPasswordField: inputs.some((i) => i.type === "password"),
      hasCardField: /card.?number|cvv|expiry/.test(nameAttrs),
      hasAadhaarField: /aadhaar|aadhar|uidai/.test(nameAttrs),
    };
  }

  const payload = {
    url: window.location.href,
    pageText: extractPageText(),
    formSignals: detectSensitiveFormFields(),
  };

  chrome.runtime.sendMessage({ type: "PAGE_SCANNED", payload });
})();
