"""
predictor.py
--------------
Fuses the three detection signals described in the project spec:
  1. URL pattern ML model (Random Forest on lexical/host features)
  2. NLP analysis of scraped page content (TF-IDF + Logistic Regression)
  3. Visual similarity to known official sites (perceptual hashing)

into one 0-100 Trust Score, a verdict, and a human-readable list of reasons.

False-positive safeguard: verified official government domains
(url_features.VERIFIED_GOV_DOMAINS) get a strong trust floor, and any
signal that could not be computed (network unavailable, no screenshot
provided, empty reference hash library) is treated as *neutral/unknown* —
never as evidence of phishing. This directly fixes the earlier bug where
real government sites were mis-flagged as suspicious.
"""

import os
import joblib
import pandas as pd

from url_features import extract_features, is_verified_gov_domain
from visual_similarity import check_visual_similarity

MODEL_DIR = os.path.join(os.path.dirname(__file__), "model")
_url_model, _url_feature_list, _nlp_pipeline = None, None, None


def _load_models():
    global _url_model, _url_feature_list, _nlp_pipeline
    if _url_model is None:
        _url_model = joblib.load(os.path.join(MODEL_DIR, "rf_url_model.pkl"))
        _url_feature_list = joblib.load(os.path.join(MODEL_DIR, "feature_list.pkl"))
    if _nlp_pipeline is None:
        nlp_path = os.path.join(MODEL_DIR, "nlp_pipeline.pkl")
        _nlp_pipeline = joblib.load(nlp_path) if os.path.exists(nlp_path) else None
    return _url_model, _url_feature_list, _nlp_pipeline


def analyze(url: str, page_text: str | None = None, screenshot_b64: str | None = None) -> dict:
    url_model, feature_list, nlp_pipeline = _load_models()

    extraction = extract_features(url)
    ml_features, flags = extraction["ml_features"], extraction["flags"]

    X = pd.DataFrame([[ml_features[f] for f in feature_list]], columns=feature_list)
    url_phishing_proba = float(url_model.predict_proba(X)[0][1])
    url_trust = (1 - url_phishing_proba) * 100

    # ---- NLP signal (only if page text was supplied by the extension) ----
    nlp_result = {"status": "no_text", "phishing_proba": None}
    if page_text and nlp_pipeline is not None:
        try:
            proba = float(nlp_pipeline.predict_proba([page_text])[0][1])
            nlp_result = {"status": "checked", "phishing_proba": proba}
        except Exception as e:
            nlp_result = {"status": "error", "phishing_proba": None, "error": str(e)}

    # ---- Visual similarity signal (only if a screenshot was supplied) ----
    visual_result = check_visual_similarity(screenshot_b64, flags["domain"])

    # ------------------------------------------------------------------ #
    # Score fusion
    # ------------------------------------------------------------------ #
    reasons = []
    trust_score = url_trust
    weight_url, weight_nlp = 1.0, 0.0

    if nlp_result["phishing_proba"] is not None:
        nlp_trust = (1 - nlp_result["phishing_proba"]) * 100
        weight_nlp = 0.7  # NLP is a strong, direct signal when available
        weight_url = 1.0
        trust_score = (weight_url * url_trust + weight_nlp * nlp_trust) / (weight_url + weight_nlp)
        if nlp_result["phishing_proba"] >= 0.6:
            reasons.append("Page content uses urgency / credential-harvesting language typical of scams")
        else:
            reasons.append("Page content matches typical government-scheme phrasing")

    # Verified / gov TLD baseline — the core false-positive fix
    if flags["is_verified_gov_domain"]:
        trust_score = max(trust_score, 85)
        reasons.append("Domain matches a manually verified official government scheme site")
    elif flags["is_gov_tld"]:
        trust_score = max(trust_score, 70)
        reasons.append("Domain uses an official government top-level domain (.gov.in / .nic.in)")
    else:
        reasons.append("Domain is not on the verified government allowlist")

    if flags["has_https"] and flags["ssl_valid"] is True:
        reasons.append("Valid SSL certificate")
    elif not flags["has_https"]:
        trust_score -= 15
        reasons.append("Site does not use HTTPS")
    elif flags["ssl_valid"] is False:
        trust_score -= 10
        reasons.append("SSL certificate could not be validated")
    # ssl_valid is None (unknown/unreachable) -> no penalty, no reason added

    if flags["is_ip_url"]:
        trust_score -= 20
        reasons.append("URL uses a raw IP address instead of a domain name")

    if flags["is_shortened"]:
        trust_score -= 10
        reasons.append("URL is shortened, hiding the real destination")

    if flags["urgency_keywords_found"]:
        trust_score -= min(6 * len(flags["urgency_keywords_found"]), 20)
        reasons.append(f"Urgency/phishing-style keywords in URL: {', '.join(flags['urgency_keywords_found'][:5])}")

    if flags["scheme_keywords_found"] and not flags["is_gov_domain"]:
        trust_score -= min(4 * len(flags["scheme_keywords_found"]), 15)
        reasons.append(f"Scheme-related keywords on a non-government domain: {', '.join(flags['scheme_keywords_found'][:5])}")

    if flags["domain_age_days"] is not None and flags["domain_age_days"] < 180 and not flags["is_gov_domain"]:
        trust_score -= 15
        reasons.append("Recently registered domain (under 6 months old)")

    if flags["subdomain_count"] >= 3:
        trust_score -= 10
        reasons.append("Unusually high number of subdomains")

    if visual_result["is_spoof_suspected"]:
        trust_score -= 35
        reasons.append(
            f"Page looks visually near-identical to official {visual_result['best_match_domain']} "
            f"but is served from a different domain — likely a clone/spoof"
        )
    elif visual_result["status"] == "unavailable":
        pass  # no reason spam for a feature that just isn't configured yet

    trust_score = max(0, min(100, round(trust_score, 1)))

    if flags["is_verified_gov_domain"]:
        prediction, risk = "Genuine", "Low"
    elif trust_score >= 70:
        prediction, risk = "Genuine", "Low"
    elif trust_score >= 40:
        prediction, risk = "Suspicious", "Medium"
    else:
        prediction, risk = "Fake", "High"

    if not reasons:
        reasons.append("No significant risk indicators detected")

    return {
        "url": url,
        "domain": flags["domain"],
        "prediction": prediction,
        "trust_score": trust_score,
        "risk_level": risk,
        "reasons": reasons,
        "signals": {
            "url_model_phishing_probability": round(url_phishing_proba * 100, 1),
            "nlp": nlp_result,
            "visual_similarity": visual_result,
        },
        "flags": flags,
    }
