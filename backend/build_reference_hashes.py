"""
build_reference_hashes.py
----------------------------
Run this ONCE, from a machine with normal internet access (NOT required
inside this sandboxed build), to populate model/reference_hashes.json with
perceptual hashes of real official government scheme homepages. The
extension + visual_similarity.py will then be able to flag pages that look
visually near-identical to an official scheme site but are served from a
different domain (a common clone-site phishing technique).

Requires: playwright (pip install playwright && playwright install chromium)

Run:
    python build_reference_hashes.py
"""

import json
import os
from PIL import Image
import imagehash

# Add / edit as needed. Capture a couple of variants per site (homepage,
# and the specific beneficiary-status page) for more robust matching.
REFERENCE_SITES = {
    "pmkisan.gov.in": ["https://pmkisan.gov.in/"],
    "nrega.nic.in": ["https://nrega.nic.in/"],
    "india.gov.in": ["https://www.india.gov.in/"],
    "mygov.in": ["https://www.mygov.in/"],
    "uidai.gov.in": ["https://uidai.gov.in/"],
    "pmjay.gov.in": ["https://pmjay.gov.in/"],
}

OUT_PATH = os.path.join(os.path.dirname(__file__), "model", "reference_hashes.json")


def main():
    from playwright.sync_api import sync_playwright

    result = {}
    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport={"width": 1366, "height": 900})
        for domain, urls in REFERENCE_SITES.items():
            hashes = []
            for url in urls:
                try:
                    page.goto(url, timeout=20000, wait_until="networkidle")
                    png_bytes = page.screenshot(full_page=False)
                    img = Image.open(io.BytesIO(png_bytes)).convert("RGB")
                    h = imagehash.phash(img, hash_size=16)
                    hashes.append(str(h))
                    print(f"Captured {domain} <- {url}: {h}")
                except Exception as e:
                    print(f"FAILED {domain} <- {url}: {e}")
            if hashes:
                result[domain] = hashes
        browser.close()

    with open(OUT_PATH, "w") as f:
        json.dump(result, f, indent=2)
    print(f"Saved {len(result)} domains to {OUT_PATH}")


if __name__ == "__main__":
    import io
    main()
