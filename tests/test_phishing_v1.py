from __future__ import annotations

from fastapi.testclient import TestClient

from app.api import create_app
from app.config import Settings
from app.model import LogisticPhishingClassifier
from app.storage import ClassificationStore


def _build_settings(tmp_path) -> Settings:
    return Settings(
        host="127.0.0.1",
        port=8000,
        data_dir=str(tmp_path),
        classifier_api_key="test-phish-operator-key-32-chars",
        session_secret="test-phish-hmac-secret-32-chars!",
        virustotal_api_key="",
        enable_rdap_lookup=False,
        rate_limit_rpm=120,
        log_level="WARNING",
        app_base_url="",
    )


def test_calibrated_model_distinguishes_spoofed_domains_from_trusted():
    model = LogisticPhishingClassifier()
    assert model.train_losses[-1] < model.train_losses[0]

    phish = model.predict("https://paypa1-secure-login.top/update")
    assert phish["verdict"] == "PHISHING"
    assert phish["matched_brand"] == "paypal"
    assert phish["phishing_probability"] >= 80.0

    puny = model.predict("xn--micros0ft-verify-account.tk")
    assert puny["verdict"] == "PHISHING"
    assert puny["features"]["is_punycode"] is True

    legit = model.predict("https://github.com/Chiru9030")
    assert legit["verdict"] == "LEGITIMATE"
    assert legit["phishing_probability"] < 35.0


def test_phishing_api_auth_batch_and_sqlite_persistence(tmp_path):
    cfg = _build_settings(tmp_path)
    app = create_app(cfg)
    client = TestClient(app)

    h = client.get("/readyz")
    assert h.status_code == 200
    assert h.headers["x-frame-options"] == "DENY"
    assert h.headers["x-content-type-options"] == "nosniff"

    assert client.get("/api/classifications").status_code == 401

    auth = client.post("/api/auth/session", json={"api_key": cfg.classifier_api_key})
    assert auth.status_code == 200
    headers = {"Authorization": f"Bearer {auth.json()['token']}"}

    single = client.post("/api/classify", headers=headers, json={"domain_or_url": "https://g00gle-login-confirm.xyz"})
    assert single.status_code == 201
    assert single.json()["verdict"] == "PHISHING"

    batch = client.post(
        "/api/classify/batch",
        headers=headers,
        json={"domains": ["stripe.com", "coinbase-wallet-auth-security.click"]},
    )
    assert batch.status_code == 201
    assert batch.json()["count"] == 2

    app.state.store.close()
    reopened = ClassificationStore(str(tmp_path))
    assert len(reopened.list_results()) == 3
    reopened.close()
