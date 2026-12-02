from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from typing import Any
from urllib.parse import urlparse

PROTECTED_BRANDS = (
    "paypal",
    "google",
    "microsoft",
    "apple",
    "amazon",
    "github",
    "cloudflare",
    "coinbase",
    "binance",
    "netflix",
    "chase",
    "stripe",
)

HIGH_RISK_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "top", "xyz", "icu", "buzz", "click", "work", "support", "zip",
}

LURE_TOKENS = (
    "login", "signin", "verify", "secure", "security", "update", "account",
    "billing", "wallet", "confirm", "recover", "auth", "banking", "webscr",
)

CONFUSABLE_MAP = str.maketrans({
    "0": "o",
    "1": "l",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "$": "s",
})


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return round(-sum((c / length) * math.log2(c / length) for c in counts.values()), 3)


def levenshtein(a: str, b: str) -> int:
    if len(a) < len(b):
        return levenshtein(b, a)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ch_a in enumerate(a):
        curr = [i + 1]
        for j, ch_b in enumerate(b):
            cost = 0 if ch_a == ch_b else 1
            curr.append(min(curr[j] + 1, prev[j + 1] + 1, prev[j] + cost))
        prev = curr
    return prev[-1]


def extract_hostname(raw_input: str) -> tuple[str, str]:
    cleaned = raw_input.strip()
    if "://" in cleaned:
        parsed = urlparse(cleaned)
        host = parsed.hostname or cleaned
        path_part = parsed.path or ""
    else:
        host = cleaned.split("/", 1)[0].split(":", 1)[0]
        path_part = "/" + cleaned.split("/", 1)[1] if "/" in cleaned else ""
    return host.lower().strip("."), path_part


def normalize_homoglyph(token: str) -> str:
    skeleton = token.translate(CONFUSABLE_MAP)
    return skeleton.replace("rn", "m").replace("vv", "w")


def detect_typosquatting(labels: list[str]) -> tuple[str, float]:
    """Detects brand impersonation via substring match, homoglyph normalization, or Levenshtein <= 2."""
    best_brand = ""
    best_score = 0.0
    # Ignore exact legitimate apex domains (brand.<trusted-tld>)
    if len(labels) >= 2 and labels[-2] in PROTECTED_BRANDS and labels[-1] in ("com", "org", "net", "io", "dev"):
        return "", 0.0

    for idx, label in enumerate(labels[:-1] if len(labels) > 1 else labels):
        norm = normalize_homoglyph(label)
        parts = [p for p in re.split(r"[-_]", norm) if p]
        for brand in PROTECTED_BRANDS:
            if brand in norm:
                score = 1.0
            else:
                dists = [levenshtein(p, brand) for p in parts] + [levenshtein(norm, brand)]
                min_d = min(dists)
                if min_d <= 1 and len(norm) >= 4:
                    score = 0.92
                elif min_d == 2 and len(brand) >= 6:
                    score = 0.72
                else:
                    score = 0.0
            if score > best_score:
                best_score = score
                best_brand = brand
    return best_brand, best_score


def extract_lexical_features(raw_input: str) -> dict[str, Any]:
    hostname, path_part = extract_hostname(raw_input)
    is_punycode = "xn--" in hostname
    try:
        ipaddress.ip_address(hostname)
        is_ip_host = True
    except ValueError:
        is_ip_host = False

    labels = [p for p in hostname.split(".") if p]
    tld = labels[-1] if labels else ""
    body = ".".join(labels[:-1]) if len(labels) > 1 else hostname

    digits = sum(ch.isdigit() for ch in hostname)
    hyphens = hostname.count("-")
    subdomains = max(0, len(labels) - 2)
    digit_ratio = round(digits / max(1, len(hostname)), 3)
    entropy = shannon_entropy(body)
    suspicious_tld = tld in HIGH_RISK_TLDS
    lure_hits = [tok for tok in LURE_TOKENS if tok in hostname or tok in path_part.lower()]
    matched_brand, typosquat_score = detect_typosquatting(labels)

    return {
        "hostname": hostname,
        "length": len(hostname),
        "subdomain_depth": subdomains,
        "hyphen_count": hyphens,
        "digit_ratio": digit_ratio,
        "shannon_entropy": entropy,
        "is_punycode": is_punycode,
        "is_ip_host": is_ip_host,
        "suspicious_tld": suspicious_tld,
        "lure_count": len(lure_hits),
        "lure_tokens": lure_hits[:6],
        "typosquat_score": typosquat_score,
        "matched_brand": matched_brand,
        "tld": tld,
    }
