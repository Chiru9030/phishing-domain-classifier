from __future__ import annotations

import secrets
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from app.config import Settings, load_settings
from app.logger import get_logger
from app.model import LogisticPhishingClassifier, query_external_domain_intel
from app.security import ClassifierAuthManager, SlidingRateLimiter
from app.storage import ClassificationStore


class AuthRequest(BaseModel):
    api_key: str = Field(..., min_length=8, max_length=256)


class DomainClassifyRequest(BaseModel):
    domain_or_url: str = Field(..., min_length=3, max_length=512)
    check_external: bool = False


class BatchClassifyRequest(BaseModel):
    domains: list[str] = Field(..., min_length=1, max_length=50)


def create_app(custom_settings: Settings | None = None) -> FastAPI:
    cfg = custom_settings or load_settings()
    logger = get_logger("phishing-domain-classifier", cfg.log_level)
    store = ClassificationStore(cfg.data_dir)
    auth = ClassifierAuthManager(cfg.classifier_api_key, cfg.session_secret)
    limiter = SlidingRateLimiter(cfg.rate_limit_rpm, 60)
    classifier = LogisticPhishingClassifier()

    app = FastAPI(title="Phishing Domain Classifier", version="1.0.0")
    app.state.store = store
    app.state.settings = cfg
    app.state.classifier = classifier

    @app.middleware("http")
    async def security_and_throttle(request: Request, call_next) -> Response:
        if request.url.path.startswith("/api/"):
            ip = request.client.host if request.client else "unknown"
            if not limiter.allow(ip):
                return JSONResponse(status_code=429, content={"error": "Rate limit exceeded"})
        response = await call_next(request)
        response.headers["X-Request-ID"] = secrets.token_hex(6)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "connect-src 'self'; frame-ancestors 'none'"
        )
        return response

    def require_operator(
        authorization: str | None = Header(default=None),
        x_api_key: str | None = Header(default=None),
    ) -> str:
        if x_api_key and auth.verify_api_key(x_api_key.strip()):
            return "api-key-ml"
        if authorization and authorization.lower().startswith("bearer "):
            claims = auth.verify_jwt(authorization[7:].strip())
            if claims:
                return str(claims.get("sub", "soc-ml-analyst"))
        raise HTTPException(status_code=401, detail="Operator authentication required (Bearer JWT or X-API-Key)")

    def health_payload() -> JSONResponse:
        try:
            store.ping()
            return JSONResponse(
                status_code=200,
                content={
                    "status": "ok",
                    "service": "phishing-domain-classifier",
                    "version": "v1.0.0",
                    "final_train_loss": classifier.train_losses[-1],
                },
            )
        except Exception as exc:
            logger.error("health failure: %s", exc)
            return JSONResponse(status_code=503, content={"status": "degraded"})

    @app.get("/healthz")
    def healthz():
        return health_payload()

    @app.get("/readyz")
    def readyz():
        return health_payload()

    @app.get("/api/health")
    def api_health():
        return health_payload()

    @app.post("/api/auth/session")
    def create_session(req: AuthRequest):
        if not auth.verify_api_key(req.api_key.strip()):
            store.record_event("anonymous", "AUTH_FAILURE", "invalid classifier API key")
            raise HTTPException(status_code=401, detail="Invalid operator API key")
        token = auth.issue_jwt()
        store.record_event("soc-ml-analyst", "AUTH_SUCCESS", "issued HS256 session JWT")
        return {"token": token, "actor": "soc-ml-analyst", "expires_in": 28800}

    @app.post("/api/classify", status_code=201)
    def classify_single(req: DomainClassifyRequest, actor: str = Depends(require_operator)):
        prediction = classifier.predict(req.domain_or_url)
        ext = (
            query_external_domain_intel(prediction["hostname"], cfg.virustotal_api_key, cfg.enable_rdap_lookup)
            if req.check_external
            else {}
        )
        saved = store.save_result({**prediction, "external_intel": ext})
        store.record_event(actor, "CLASSIFY", f"{saved['hostname']} -> {saved['verdict']} ({saved['phishing_probability']}%)")
        logger.info("classified domain=%s verdict=%s prob=%.2f", saved["hostname"], saved["verdict"], saved["phishing_probability"])
        return saved

    @app.post("/api/classify/batch", status_code=201)
    def classify_batch(req: BatchClassifyRequest, actor: str = Depends(require_operator)):
        items = []
        for raw in req.domains:
            clean = raw.strip()
            if len(clean) < 3:
                continue
            pred = classifier.predict(clean)
            items.append(store.save_result({**pred, "external_intel": {}}))
        store.record_event(actor, "BATCH_CLASSIFY", f"count={len(items)}")
        return {"count": len(items), "results": items}

    @app.get("/api/classifications")
    def list_classifications(actor: str = Depends(require_operator)):
        return {
            "results": store.list_results(40),
            "events": store.list_events(20),
            "model": {"weights": classifier.weights, "final_loss": classifier.train_losses[-1]},
        }

    static_dir = Path(__file__).resolve().parent.parent / "static"
    if static_dir.exists():
        app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

        @app.get("/")
        def serve_index():
            return FileResponse(str(static_dir / "index.html"))

    return app
