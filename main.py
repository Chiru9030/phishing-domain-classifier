from __future__ import annotations

import argparse
import json
import sys

import uvicorn

from app.config import load_settings
from app.model import LogisticPhishingClassifier


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Phishing Domain Classifier v1.0")
    sub = parser.add_subparsers(dest="cmd")

    cls_p = sub.add_parser("classify", help="Classify a URL or hostname lexically")
    cls_p.add_argument("target", help="URL or hostname")

    sub.add_parser("serve", help="Run FastAPI ML classification workbench")
    args = parser.parse_args(argv)

    if args.cmd == "classify":
        model = LogisticPhishingClassifier()
        rep = model.predict(args.target)
        sys.stdout.write(json.dumps(rep, indent=2) + "\n")
        return 1 if rep["verdict"] == "PHISHING" else 0

    cfg = load_settings()
    uvicorn.run("app.main:app", host=cfg.host, port=cfg.port, log_level=cfg.log_level.lower())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
