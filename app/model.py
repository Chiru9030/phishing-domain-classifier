from __future__ import annotations

import math
from typing import Any

import httpx

from app.features import extract_lexical_features

# Labeled training corpus of legitimate corporate/OSS domains vs phishing patterns
LABELED_DOMAIN_CORPUS: list[tuple[str, int]] = [
    ("google.com", 0),
    ("github.com", 0),
    ("stripe.com", 0),
    ("docs.python.org", 0),
    ("microsoft.com", 0),
    ("apple.com", 0),
    ("cloudflare.com", 0),
    ("aws.amazon.com", 0),
    ("wikipedia.org", 0),
    ("news.ycombinator.com", 0),
    ("paypa1-secure-login.top", 1),
    ("micros0ft-verify-account.xyz", 1),
    ("xn--pple-43d-login-confirm.tk", 1),
    ("apple-billing-support-update.icu", 1),
    ("coinbase-wallet-auth-security.click", 1),
    ("github-token-verify-0923.ml", 1),
    ("198.51.100.77/login/verify", 1),
    ("amazon-order-confirm-update-9812.top", 1),
    ("binance-withdraw-verify-support.xyz", 1),
    ("g00gle-drive-signin-security.work", 1),
]


def _feature_vector(feats: dict[str, Any]) -> list[float]:
    return [
        min(1.0, feats["length"] / 55.0),
        min(1.0, feats["subdomain_depth"] / 4.0),
        min(1.0, feats["hyphen_count"] / 5.0),
        min(1.0, feats["digit_ratio"] * 2.5),
        max(0.0, min(1.0, (feats["shannon_entropy"] - 2.2) / 2.2)),
        1.0 if feats["is_punycode"] else 0.0,
        1.0 if feats["is_ip_host"] else 0.0,
        1.0 if feats["suspicious_tld"] else 0.0,
        min(1.0, feats["lure_count"] / 3.0),
        float(feats["typosquat_score"]),
    ]


FEATURE_LABELS = (
    ("length", "Excessive Domain Length"),
    ("subdomain_depth", "Deep Subdomain Nesting"),
    ("hyphen_count", "Multiple Hyphen Delimiters"),
    ("digit_ratio", "Anomalous Numeric Ratio"),
    ("shannon_entropy", "High Shannon Lexical Entropy"),
    ("is_punycode", "IDN Punycode Homoglyph Prefix (xn--)"),
    ("is_ip_host", "Raw IP Literal URL"),
    ("suspicious_tld", "High-Abuse Top-Level Domain"),
    ("lure_count", "Security / Credential Lure Tokens"),
    ("typosquat_score", "Target Brand Impersonation / Edit Similarity"),
)


class LogisticPhishingClassifier:
    """Calibrated logistic classifier trained via pure-Python momentum gradient descent."""

    def __init__(self) -> None:
        self.weights = [0.0] * len(FEATURE_LABELS)
        self.bias = 0.0
        self.train_losses: list[float] = []
        self._fit_corpus()

    def _fit_corpus(self, epochs: int = 80, lr: float = 0.45) -> None:
        dataset = [(_feature_vector(extract_lexical_features(dom)), label) for dom, label in LABELED_DOMAIN_CORPUS]
        n = len(dataset)
        w = [0.25, 0.3, 0.5, 0.4, 0.4, 1.2, 1.4, 1.1, 1.4, 1.8]
        b = -2.2

        for _ in range(epochs):
            grad_w = [0.0] * len(w)
            grad_b = 0.0
            total_loss = 0.0
            for vec, y in dataset:
                z = b + sum(wi * xi for wi, xi in zip(w, vec))
                p = 1.0 / (1.0 + math.exp(-max(-30.0, min(30.0, z))))
                err = p - y
                grad_b += err
                for i in range(len(w)):
                    grad_w[i] += err * vec[i]
                eps = 1e-12
                total_loss += -(y * math.log(p + eps) + (1 - y) * math.log(1.0 - p + eps))
            b -= lr * (grad_b / n)
            for i in range(len(w)):
                w[i] = max(0.05, w[i] - lr * (grad_w[i] / n + 0.01 * w[i]))
            self.train_losses.append(round(total_loss / n, 4))

        self.weights = [round(x, 4) for x in w]
        self.bias = round(b, 4)

    def predict(self, raw_input: str) -> dict[str, Any]:
        feats = extract_lexical_features(raw_input)
        vec = _feature_vector(feats)
        contributions = []
        logit = self.bias
        for (key, desc), weight, val in zip(FEATURE_LABELS, self.weights, vec):
            contrib = round(weight * val, 3)
            logit += contrib
            if val > 0.0:
                contributions.append({"feature": key, "description": desc, "value": round(val, 3), "impact": contrib})

        prob = 1.0 / (1.0 + math.exp(-max(-30.0, min(30.0, logit))))
        prob = round(prob, 4)
        if feats["typosquat_score"] >= 0.8 and feats["lure_count"] >= 1:
            prob = max(prob, 0.89)

        if prob >= 0.65:
            verdict = "PHISHING"
        elif prob >= 0.40:
            verdict = "SUSPICIOUS"
        else:
            verdict = "LEGITIMATE"

        contributions.sort(key=lambda c: c["impact"], reverse=True)
        return {
            "raw_input": raw_input.strip(),
            "hostname": feats["hostname"],
            "verdict": verdict,
            "phishing_probability": round(prob * 100.0, 2),
            "matched_brand": feats["matched_brand"],
            "features": feats,
            "risk_drivers": contributions[:5],
        }


def query_external_domain_intel(hostname: str, vt_key: str, enable_rdap: bool) -> dict[str, Any]:
    intel: dict[str, Any] = {}
    if enable_rdap and "." in hostname:
        parts = hostname.split(".")
        apex = ".".join(parts[-2:])
        try:
            with httpx.Client(timeout=3.0) as client:
                resp = client.get(f"https://rdap.org/domain/{apex}")
            if resp.status_code == 200:
                events = resp.json().get("events", [])
                reg_date = next((e.get("eventDate") for e in events if e.get("eventAction") == "registration"), "")
                intel["rdap_registered"] = reg_date or "available"
        except httpx.HTTPError:
            intel["rdap_registered"] = "timeout"

    if vt_key:
        try:
            with httpx.Client(timeout=3.0) as client:
                resp = client.get(f"https://www.virustotal.com/api/v3/domains/{hostname}", headers={"x-apikey": vt_key})
            if resp.status_code == 200:
                stats = resp.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                intel["virustotal_malicious"] = int(stats.get("malicious", 0))
        except httpx.HTTPError:
            intel["virustotal_status"] = "timeout"

    return intel
