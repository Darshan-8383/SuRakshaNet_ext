"""
generate_nlp_dataset.py
-------------------------
Builds a labelled dataset of *page content* text (what a Chrome extension's
content script would scrape: title + meta description + visible body text)
for two classes:
    0 = legitimate government-scheme-style content
    1 = phishing / scam-style content impersonating a scheme

No public dataset of labelled phishing-page body text exists to download,
so this script generates a templated-but-varied synthetic corpus: dozens of
sentence fragments per class are combinatorially assembled into thousands
of unique "page texts". This is a standard, transparent approach for a
student/prototype NLP model — swap in real scraped+labelled data before
any production use.

Run:
    python generate_nlp_dataset.py
Produces:
    data/page_text_dataset.csv
"""

import csv
import random

random.seed(42)

SCHEMES = [
    "PM Kisan Samman Nidhi", "MGNREGA", "Ayushman Bharat", "PM Awas Yojana",
    "Ujjwala Yojana", "PM Jan Dhan Yojana", "Atal Pension Yojana",
    "Sukanya Samriddhi Yojana", "Stand Up India", "Skill India Mission",
    "PM Fasal Bima Yojana", "National Scholarship Portal",
]

LEGIT_OPENERS = [
    "Government of India, Ministry of Rural Development",
    "Official portal of the Government of India",
    "This is the official website for beneficiaries of",
    "An initiative by the Government of India under",
    "Department for Promotion of scheme:",
]
LEGIT_BODY = [
    "Eligible beneficiaries can check their status using their registered mobile number.",
    "Applications are processed through the Common Service Centre network.",
    "For grievance redressal, please contact your nearest block office or use the official helpline.",
    "Beneficiary list is published on the official portal and updated quarterly.",
    "No fee is charged for registration under this scheme.",
    "Please read the eligibility criteria carefully before applying.",
    "Aadhaar seeding with your bank account is required for direct benefit transfer.",
    "The scheme aims to support rural households and improve livelihoods.",
    "You can download the official mobile application from the Google Play Store listed on this page.",
    "For any clarification, refer to the FAQ section or the citizen charter.",
    "This portal does not ask for OTP or bank password over phone or email.",
    "Status of your application can be tracked using your registration number.",
]
LEGIT_FOOTERS = [
    "Website Content Managed by respective Ministry / Department.",
    "Last updated as per Government of India guidelines.",
    "This site is best viewed in latest browsers and is compliant with GIGW guidelines.",
    "Copyright Government of India. All rights reserved.",
]

PHISH_OPENERS = [
    "URGENT: Your application is incomplete, act now to avoid cancellation",
    "Congratulations! You have been selected to receive a special government bonus",
    "Limited time offer — claim your pending scheme amount today",
    "Final notice: verify your account within 24 hours or lose eligibility",
    "Breaking: New cash bonus announced for scheme beneficiaries, apply now",
]
PHISH_BODY = [
    "Enter your Aadhaar number, bank account number, and OTP to unlock your payment.",
    "Click the link below and login with your net banking password to confirm your identity.",
    "Share your debit card number and CVV to receive the amount instantly.",
    "This offer expires in 2 hours, do not miss out on your free cash reward.",
    "Forward this message to 10 friends to unlock your bonus and speed up processing.",
    "Pay a small processing fee of Rs 199 to release your pending subsidy immediately.",
    "Download this APK file to install the official-looking app and complete verification.",
    "Your account will be permanently suspended unless you verify within 24 hours.",
    "Enter your UPI PIN on the next screen to receive your cashback instantly.",
    "We noticed suspicious activity, confirm your password and OTP to secure your account.",
    "Winners must pay a small registration charge before the prize money is released.",
    "Act immediately, only a few slots remain for this exclusive government reward.",
]
PHISH_FOOTERS = [
    "This message was sent to you because you are eligible for a special reward.",
    "Offer valid only for today, share and claim before it's gone.",
    "For fast processing, do not tell anyone else about this private offer.",
    "Contact our WhatsApp support agent directly for faster approval.",
]


def make_sample(openers, bodies, footers, n_body=3):
    parts = [random.choice(openers)]
    parts += random.sample(bodies, k=min(n_body, len(bodies)))
    parts.append(random.choice(footers))
    random.shuffle(parts)
    return " ".join(parts)


def main(n_per_class=600):
    rows = []
    for _ in range(n_per_class):
        scheme = random.choice(SCHEMES)
        text = make_sample(LEGIT_OPENERS, LEGIT_BODY, LEGIT_FOOTERS)
        text = f"{scheme}. {text}"
        rows.append((text, 0))

    for _ in range(n_per_class):
        scheme = random.choice(SCHEMES)
        text = make_sample(PHISH_OPENERS, PHISH_BODY, PHISH_FOOTERS)
        text = f"{scheme} — special update. {text}"
        rows.append((text, 1))

    random.shuffle(rows)
    with open("data/page_text_dataset.csv", "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["text", "label"])
        writer.writerows(rows)

    print(f"Wrote {len(rows)} rows to data/page_text_dataset.csv "
          f"({n_per_class} legitimate, {n_per_class} phishing)")


if __name__ == "__main__":
    main()
