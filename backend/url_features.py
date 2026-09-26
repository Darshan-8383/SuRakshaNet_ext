"""
url_features.py
------------------
Extracts URL/domain/network-level features and rule-based flags. This is
the "URL pattern" signal referenced in the project spec (alongside NLP page
content and visual similarity).

IMPORTANT — false-positive fix:
Earlier versions of this project sometimes flagged *real* government sites
as suspicious because scheme-name keywords (e.g. "kisan", "yojana") in a
URL were penalised even on legitimate .gov.in domains, and short-lived
network checks (WHOIS/SSL) failed silently and were scored as if they had.
This version fixes that by:
  1. Maintaining a small allowlist of verified official domains that are
     given an automatic high baseline (extend this list as needed).
  2. Only penalising scheme-name keywords on NON-government domains.
  3. Treating failed/unavailable network checks as neutral (unknown),
     never as a negative signal by default.
"""

import re
import socket
import ssl
import ipaddress
import datetime
from urllib.parse import urlparse

import requests

try:
    import whois
except ImportError:
    whois = None

# Known, manually verified official Indian government scheme domains.
# Extend this list as more schemes are verified. Any exact match (or
# subdomain of one of these) is treated as a trusted government source.
VERIFIED_GOV_DOMAINS = {
    "pmkisan.gov.in", "nrega.nic.in", "india.gov.in", "mygov.in",
    "uidai.gov.in", "digitalindia.gov.in", "pmjay.gov.in", "pmjdy.gov.in",
    "epfindia.gov.in", "incometax.gov.in", "passportindia.gov.in",
    "ncs.gov.in", "swachhbharatmission.gov.in", "jansuraksha.gov.in",
    "pmuy.gov.in", "csc.gov.in", "nsdl.co.in",
}

GOV_TLDS = (".gov.in", ".nic.in", ".gov", ".ac.in", ".mil")

URGENCY_KEYWORDS = {
    "verify", "update", "secure", "confirm", "login", "signin",
    "webscr", "ebayisapi", "free", "bonus", "prize", "lottery",
    "gift", "urgent", "suspend", "reward", "claim-now", "act-now",
}
SCHEME_KEYWORDS = {
    "kisan", "yojana", "mnrega", "nrega", "scheme", "subsidy", "aadhaar",
    "pan-card", "gramin", "awas", "ujjwala", "shram", "pension",
}
SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd",
    "buff.ly", "adf.ly", "cutt.ly", "rebrand.ly",
}


def is_verified_gov_domain(domain: str) -> bool:
    domain = domain.lower()
    if domain in VERIFIED_GOV_DOMAINS:
        return True
    return any(domain == d or domain.endswith("." + d) for d in VERIFIED_GOV_DOMAINS)


def is_gov_tld(domain: str) -> bool:
    return domain.lower().endswith(GOV_TLDS)


def is_ip_address(host):
    try:
        ipaddress.ip_address(host)
        return True
    except Exception:
        return False


def get_domain_age_days(domain, timeout=3):
    """Returns (activation_days, expiration_days) or (None, None) if WHOIS
    is unavailable. None is treated as *unknown*, not suspicious, by the
    predictor — never penalise a site just because a lookup failed."""
    if whois is None:
        return None, None
    try:
        w = whois.whois(domain, timeout=timeout)
        created, expires = w.creation_date, w.expiration_date
        if isinstance(created, list):
            created = created[0]
        if isinstance(expires, list):
            expires = expires[0]
        now = datetime.datetime.now()
        activation_days = (now - created).days if created else None
        expiration_days = (expires - now).days if expires else None
        return activation_days, expiration_days
    except Exception:
        return None, None


def check_ssl(hostname, port=443, timeout=3):
    """Returns True/False/None (None = could not determine, e.g. no
    outbound access) — None is never treated as a negative signal."""
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                return bool(ssock.getpeercert())
    except (socket.timeout, socket.gaierror, ConnectionRefusedError, OSError):
        return None
    except Exception:
        return False


def check_nameservers_mx(domain, timeout=3):
    try:
        import dns.resolver
        resolver = dns.resolver.Resolver()
        resolver.lifetime = timeout
        resolver.timeout = timeout
        try:
            ns = len(resolver.resolve(domain, "NS"))
        except Exception:
            ns = None
        try:
            mx = len(resolver.resolve(domain, "MX"))
        except Exception:
            mx = None
        return ns, mx
    except ImportError:
        return None, None


def extract_features(url: str) -> dict:
    url = url.strip()
    if not re.match(r"^https?://", url, re.IGNORECASE):
        url = "http://" + url

    parsed = urlparse(url)
    host = parsed.netloc.split(":")[0]
    domain = host

    length_url = len(url)
    qty_dot_url = url.count(".")
    qty_hyphen_url = url.count("-")
    qty_underline_url = url.count("_")
    qty_slash_url = url.count("/")
    qty_at_url = url.count("@")
    qty_questionmark_url = url.count("?")
    qty_equal_url = url.count("=")
    qty_and_url = url.count("&")

    domain_length = len(domain)
    qty_dot_domain = domain.count(".")
    qty_hyphen_domain = domain.count("-")
    domain_in_ip = 1 if is_ip_address(host) else 0

    verified = is_verified_gov_domain(domain)
    gov_tld = is_gov_tld(domain)
    is_gov = verified or gov_tld

    if domain_in_ip:
        activation_days, expiration_days = None, None
        ssl_ok = check_ssl(host, timeout=2)
        ns_count, mx_count = None, None
        qty_redirects, http_status = 0, None
    else:
        activation_days, expiration_days = get_domain_age_days(domain)
        ssl_ok = check_ssl(host)
        ns_count, mx_count = check_nameservers_mx(domain)
        qty_redirects, http_status = 0, None
        try:
            resp = requests.get(url, timeout=(3, 4), allow_redirects=True,
                                 headers={"User-Agent": "SuRakshaNet-Scanner/1.0"})
            qty_redirects = len(resp.history)
            http_status = resp.status_code
        except Exception:
            http_status = None

    url_shortened = 1 if any(s in domain for s in SHORTENER_DOMAINS) else 0

    # Neutral (median-like) fallbacks ONLY for the ML feature vector — the
    # human-readable flags below keep the real None/"unknown" values so the
    # report never claims certainty it doesn't have.
    ml_features = {
        "length_url": length_url, "qty_dot_url": qty_dot_url,
        "qty_hyphen_url": qty_hyphen_url, "qty_underline_url": qty_underline_url,
        "qty_slash_url": qty_slash_url, "qty_at_url": qty_at_url,
        "qty_questionmark_url": qty_questionmark_url, "qty_equal_url": qty_equal_url,
        "qty_and_url": qty_and_url, "domain_length": domain_length,
        "qty_dot_domain": qty_dot_domain, "qty_hyphen_domain": qty_hyphen_domain,
        "domain_in_ip": domain_in_ip,
        "time_domain_activation": activation_days if activation_days is not None else 730,
        "time_domain_expiration": expiration_days if expiration_days is not None else 180,
        "tls_ssl_certificate": 1 if ssl_ok else 0,
        "qty_redirects": qty_redirects, "url_shortened": url_shortened,
        "url_google_index": 0, "domain_google_index": 0,
        "qty_nameservers": ns_count if ns_count is not None else 2,
        "qty_mx_servers": mx_count if mx_count is not None else 1,
    }

    lower_url = url.lower()
    urgency_found = [k for k in URGENCY_KEYWORDS if k in lower_url]
    scheme_found = [k for k in SCHEME_KEYWORDS if k in lower_url]
    subdomain_count = max(qty_dot_domain - 1, 0)

    flags = {
        "domain": domain,
        "is_verified_gov_domain": verified,
        "is_gov_tld": gov_tld,
        "is_gov_domain": is_gov,
        "has_https": parsed.scheme == "https",
        "ssl_valid": ssl_ok,          # True / False / None(unknown)
        "domain_age_days": activation_days,  # int or None(unknown)
        "is_ip_url": bool(domain_in_ip),
        "is_shortened": bool(url_shortened),
        "urgency_keywords_found": urgency_found,
        "scheme_keywords_found": scheme_found,
        "subdomain_count": subdomain_count,
        "url_length": length_url,
        "redirect_count": qty_redirects,
        "http_status": http_status,
        "nameserver_count": ns_count,
        "mx_record_count": mx_count,
    }

    return {"ml_features": ml_features, "flags": flags}
