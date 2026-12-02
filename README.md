# Phishing Domain Classifier (`v1.0.0`)

![Python](https://img.shields.io/badge/Python-3.12%2B%20Lexical%20ML-3776AB?style=for-the-badge&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-Pydantic%20v2-009688?style=for-the-badge&logo=fastapi&logoColor=white)
![NLP Security](https://img.shields.io/badge/Detection-Homoglyph%20%2B%20Typosquatting-22D3EE?style=for-the-badge)
![SQLite WAL](https://img.shields.io/badge/SQLite-WAL%20Persistence-003B57?style=for-the-badge&logo=sqlite&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Non--Root%20Read--Only-2496ED?style=for-the-badge&logo=docker&logoColor=white)

A zero-day phishing domain and URL detection engine combining **Shannon lexical entropy**, **IDN Punycode (`xn--`) & homoglyph normalization**, **Levenshtein edit distance typosquatting detection**, a **gradient-descent calibrated logistic scorer** with per-feature attribution drivers, optional RDAP/VirusTotal enrichment, and **SQLite WAL** persistence.

## Live Demo & Screenshots

![Phishing Domain Classifier Screenshot](docs/screenshot.png)

<details>
<summary>Watch Live Homoglyph Detection, Spoof vs Trusted Comparison & Batch Triage Walkthrough (GIF)</summary>

![Phishing Domain Classifier Live Demo](docs/demo.gif)

</details>

## Architecture

```mermaid
flowchart LR
  Input["URL / Hostname / Batch CSV"] --> Parse["Hostname & Punycode Normalizer"]
  Parse --> Feat["Lexical Feature Extractor (Entropy + Levenshtein + Lure Tokens)"]
  Feat --> ML["Calibrated Logistic Classifier + Feature Attribution"]
  ML --> Ext["Optional RDAP & VirusTotal Enrichment"]
  API["FastAPI + scrypt JWT Auth + Sliding Rate Limit"] --> ML
  ML --> DB[("SQLite WAL (domain_classifications)")]
  UI["Zero-Day Triage Console (CSP-Strict)"] --> API
```

## Capabilities

- **Zero-Day Lexical Signals**: Measures Shannon entropy, digit/hyphen density, subdomain depth, raw IP hosts, high-abuse TLDs, and credential-lure tokens without signature latency.
- **Homoglyph & Brand Spoof Engine**: Normalizes confusable substitutions (`0->o`, `1->l`, `rn->m`, `vv->w`) and checks Levenshtein edit distance against top protected targets (`paypal`, `microsoft`, `google`, `apple`, `github`, `coinbase`, etc.).
- **Batch Triage & Explainability**: Explains every classification via top additive log-odds feature drivers and persists results to SQLite WAL.

## Quick Start

### 1. Local Setup (Python 3.12+)

```bash
cp .env.example .env
pip install -r requirements.txt
pytest -v

# Start web dashboard + REST API
uvicorn app.main:app --host 0.0.0.0 --port 8000

# Classify via CLI
python main.py classify "https://paypa1-secure-login.top"
```

### 2. Docker (`--read-only` Non-Root)

```bash
docker compose up --build -d
```

Or run standalone container using `.env`:

```bash
docker build -t phishing-domain-classifier:v1.0.0 .
docker run -d --name phishing-classifier \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  --tmpfs /app/data:rw,uid=1000,gid=1000 \
  --env-file .env \
  -p 8000:8000 \
  phishing-domain-classifier:v1.0.0
```

### 3. Kubernetes, Render & Ubuntu VM

```bash
kubectl apply -f k8s/
sudo bash deploy/vm/bootstrap.sh
```

Render blueprint included in [`render.yaml`](render.yaml).
