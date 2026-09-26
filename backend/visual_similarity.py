"""
visual_similarity.py
-----------------------
Compares a screenshot of the currently viewed page (captured client-side by
the Chrome extension via chrome.tabs.captureVisibleTab) against a small
reference library of perceptual hashes of known official government scheme
sites. A visually near-identical page served from a domain that ISN'T the
official one is a strong spoofing / clone-site signal.

Reference hashes live in model/reference_hashes.json as:
    { "pmkisan.gov.in": ["<phash_hex>", "<phash_hex_variant>", ...], ... }

IMPORTANT — building the reference library:
This sandboxed build environment has no outbound access to .gov.in domains,
so reference_hashes.json ships EMPTY. Run build_reference_hashes.py from a
machine with normal internet access (see its docstring) to populate it —
after that, this module works unmodified. Until populated, visual-similarity
scoring safely returns "unknown" (never a false negative or false positive)
instead of guessing.
"""

import base64
import io
import json
import os

from PIL import Image
import imagehash

REFERENCE_PATH = os.path.join(os.path.dirname(__file__), "model", "reference_hashes.json")

HASH_MATCH_THRESHOLD = 8  # Hamming distance <= this = "visually similar"


def _load_reference_hashes():
    if not os.path.exists(REFERENCE_PATH):
        return {}
    with open(REFERENCE_PATH) as f:
        return json.load(f)


def compute_phash_from_base64(b64_image: str) -> "imagehash.ImageHash":
    if "," in b64_image[:50]:  # strip data:image/png;base64, prefix if present
        b64_image = b64_image.split(",", 1)[1]
    img_bytes = base64.b64decode(b64_image)
    img = Image.open(io.BytesIO(img_bytes)).convert("RGB")
    return imagehash.phash(img, hash_size=16)


def check_visual_similarity(screenshot_b64: str, claimed_domain: str) -> dict:
    """Returns a dict describing whether the page visually resembles a
    KNOWN official site while NOT being served from that site's domain
    (i.e. a likely visual clone / spoof)."""
    reference = _load_reference_hashes()

    if not reference:
        return {
            "status": "unavailable",
            "reason": "Reference hash library is empty — run build_reference_hashes.py "
                      "from an environment with internet access to enable this check.",
            "best_match_domain": None,
            "best_match_distance": None,
            "is_spoof_suspected": False,
        }

    if not screenshot_b64:
        return {
            "status": "no_screenshot",
            "reason": "No screenshot was provided by the extension for this scan.",
            "best_match_domain": None,
            "best_match_distance": None,
            "is_spoof_suspected": False,
        }

    try:
        target_hash = compute_phash_from_base64(screenshot_b64)
    except Exception as e:
        return {
            "status": "error",
            "reason": f"Could not process screenshot: {e}",
            "best_match_domain": None,
            "best_match_distance": None,
            "is_spoof_suspected": False,
        }

    best_domain, best_distance = None, 999
    for domain, hash_list in reference.items():
        for h in hash_list:
            try:
                distance = target_hash - imagehash.hex_to_hash(h)
            except Exception:
                continue
            if distance < best_distance:
                best_distance, best_domain = distance, domain

    is_spoof = (
        best_domain is not None
        and best_distance <= HASH_MATCH_THRESHOLD
        and claimed_domain.lower() != best_domain.lower()
        and not claimed_domain.lower().endswith("." + best_domain.lower())
    )

    return {
        "status": "checked",
        "reason": None,
        "best_match_domain": best_domain,
        "best_match_distance": best_distance,
        "is_spoof_suspected": is_spoof,
    }
