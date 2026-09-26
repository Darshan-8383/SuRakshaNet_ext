# SuRakshaNet — AI-Based Fake Government Scheme Website Detector (PRJ_4)

A **Chrome extension + FastAPI/ML backend** that detects fake government
scheme websites (PM Kisan, MGNREGA, Ayushman Bharat, etc.) **in real time**
as citizens browse — before they enter Aadhaar numbers, OTPs, or bank
details on a scam page.

| | |
|---|---|
| **Tech stack** | Python, NLP, ML, Chrome Extension (Manifest V3), FastAPI |
| **SDGs** | **SDG 16** — Peace, Justice & Strong Institutions (fighting fraud that exploits public institutions/schemes) · **SDG 1** — No Poverty (protecting rural/low-income beneficiaries, the primary victims of these scams) |

## Problem → solution mapping

> Thousands of fraudulent websites impersonate PM Kisan, MNREGA, and other
> government schemes, stealing money from rural beneficiaries.

SuRakshaNet detects these in real time using **three fused signals**, exactly
as specified:

1. **URL patterns** — Random Forest model trained on 58k labelled
   phishing/legitimate URLs (lexical features: length, subdomains, IP-based
   hosts, hyphens, shorteners, redirects, WHOIS domain age, SSL validity...).
2. **NLP on page content** — TF-IDF + Logistic Regression classifier reads
   the page's title/meta/body text (scraped by the extension's content
   script) and flags urgency language, OTP/credential-harvesting phrasing,
   and prize-claim patterns typical of scams.
3. **Visual similarity to official sites** — perceptual hashing (pHash)
   compares a screenshot of the page against a reference library of known
   official scheme homepages, catching pixel-level clone/spoof sites even
   when the URL and text look clean.

All three signals are fused into one **0–100 Trust Score** with a plain-
language explanation, shown live in the extension's toolbar badge and popup.

## Fixing the "real gov sites flagged as suspicious" bug

An earlier prototype version of this project sometimes flagged genuine
`.gov.in` sites as suspicious. This version fixes that with:

- A **verified-domain allowlist** (`url_features.VERIFIED_GOV_DOMAINS`) that
  gives known official scheme sites (pmkisan.gov.in, nrega.nic.in,
  uidai.gov.in, mygov.in, etc.) an automatic high trust floor. Extend this
  list as more schemes are verified.
- Any `.gov.in` / `.nic.in` / `.gov` domain gets a trust floor even if not
  explicitly on the allowlist yet.
- Scheme-name keywords ("kisan", "yojana", "subsidy"...) are only
  penalised on **non-government** domains — they're expected, normal words
  on real scheme sites.
- Failed/unreachable network checks (WHOIS, SSL, DNS) are treated as
  **unknown/neutral**, never as evidence of phishing — a check that
  couldn't run is not the same as a check that failed.

## Project structure

```
surakshanet/
├── backend/                         # FastAPI + ML/NLP service
│   ├── main.py                       # API: /api/analyze, /api/history, /api/report
│   ├── predictor.py                  # Fuses URL ML + NLP + visual similarity → Trust Score
│   ├── url_features.py               # URL/domain/SSL/WHOIS feature extraction + allowlist fix
│   ├── visual_similarity.py          # Perceptual-hash comparison to official site screenshots
│   ├── train_url_model.py            # Trains the Random Forest URL model
│   ├── train_nlp_model.py            # Trains the TF-IDF + LogisticRegression NLP model
│   ├── generate_nlp_dataset.py       # Builds the synthetic page-content training set
│   ├── build_reference_hashes.py     # Captures reference screenshots of official sites (run with internet access)
│   ├── requirements.txt
│   ├── data/                          # phishing.csv, page_text_dataset.csv
│   └── model/                         # rf_url_model.pkl, nlp_pipeline.pkl, reference_hashes.json
└── extension/                        # Chrome Extension (Manifest V3)
    ├── manifest.json
    ├── background.js                 # Service worker — calls backend, sets badge, notifications
    ├── content_script.js             # Scrapes page title/meta/body text + form signals (no PII)
    ├── popup/                        # Toolbar popup UI (trust gauge, reasons, report button)
    └── icons/
```

## Setup

### 1. Backend (FastAPI)

```bash
cd backend
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt

# Models are already trained and included in model/. To retrain from scratch:
python generate_nlp_dataset.py
python train_url_model.py
python train_nlp_model.py

uvicorn main:app --reload --port 8000
```

Verify it's running: `curl http://localhost:8000/api/health` → `{"status":"ok"}`

**Enabling visual similarity (optional):** the sandboxed build environment
this project was created in has no outbound access to `.gov.in` domains, so
`model/reference_hashes.json` ships empty and this signal safely reports
"unavailable" until populated. From a machine with normal internet access:
```bash
pip install playwright && playwright install chromium
python build_reference_hashes.py
```
This captures perceptual hashes of real scheme homepages so the extension
can catch pixel-for-pixel clone sites.

### 2. Chrome extension

1. Open `chrome://extensions`
2. Enable **Developer mode** (top right)
3. Click **Load unpacked** → select the `extension/` folder
4. Make sure the backend is running on `http://localhost:8000` (or edit
   `API_BASE` in `background.js` / `popup/popup.js` to point at your
   deployed backend)
5. Browse to any site — the toolbar badge shows a live trust score, and a
   notification pops up automatically on high-risk ("Fake") pages

## How the score is computed

1. Extension scrapes the current page's URL, title/meta/body text (capped
   at 4000 chars, no form values or keystrokes captured), and detects
   OTP/password/card-style form fields.
2. `predictor.py` runs the URL through the Random Forest model, the text
   through the NLP model, and (if a screenshot is supplied) the page
   through the visual-similarity check.
3. Signals are weighted and combined, then adjusted by the government-
   domain allowlist and rule-based checks described above.
4. Verdict: Trust Score ≥ 70 → **Genuine**, 40–69 → **Suspicious**,
   < 40 → **Fake**. Verified allowlisted domains are floored at Genuine.

## Model performance (on held-out test data)

| Model | Metric | Score |
|---|---|---|
| URL pattern (Random Forest, 58k URLs) | Accuracy | ~94% |
| NLP page content (TF-IDF + LogisticRegression) | Accuracy | ~99%+ on synthetic corpus* |

\* *No public dataset of labelled phishing-page body text exists to
download, so the NLP model is trained on a templated-but-varied synthetic
corpus (`generate_nlp_dataset.py`) — this is standard for a prototype/student
project. Before any production use, replace with real scraped and manually
labelled page content.*

## Limitations & next steps

- Visual similarity needs `build_reference_hashes.py` run with real
  internet access to populate reference hashes (see above).
- NLP model trained on synthetic data — augment with real labelled examples
  for production accuracy.
- `main.py`'s history/report storage is in-memory for the prototype; swap
  in SQLite/Postgres for persistence.
- Extend `VERIFIED_GOV_DOMAINS` in `url_features.py` as more official scheme
  domains are confirmed.
- Package a signed extension for the Chrome Web Store, and point
  `API_BASE` at a deployed (HTTPS) backend instead of localhost.
