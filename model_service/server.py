"""Local DistilBERT-SVM inference service for the detection gateway."""

from __future__ import annotations

import hashlib
import json
import os
import pickle
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import numpy as np
import torch
from sklearn.svm import SVC
from transformers import DistilBertModel, DistilBertTokenizerFast

MODEL_VERSION = "distilbert-svm-samples-black-white-seed42-v1"
ENCODER_NAME = os.getenv("SQLI_DISTILBERT_MODEL", "distilbert-base-uncased")
EXPECTED_MODEL_SHA256 = "A1DDFDA411857413140F1FEE50BB7BCB3A5B38D91788CBB0171939E73C16D108"
MAX_BODY_BYTES = 2 * 1024 * 1024
EMBED_BATCH_SIZE = 16


class SVMInference:
    def __init__(self, model_path: Path):
        if not model_path.is_file():
            raise FileNotFoundError(f"SVM artifact not found: {model_path}")

        digest = hashlib.sha256(model_path.read_bytes()).hexdigest().upper()
        if digest != EXPECTED_MODEL_SHA256:
            raise ValueError(
                "SVM artifact SHA-256 does not match the verified seed42 artifact"
            )

        # Only deserialize the exact artifact verified against the model project's
        # release manifest. The pickle contains an sklearn SVC, not its encoder.
        with model_path.open("rb") as handle:
            model = pickle.load(handle)
        if not isinstance(model, SVC):
            raise TypeError("expected a scikit-learn SVC artifact")
        if getattr(model, "n_features_in_", None) != 768:
            raise ValueError("SVM must accept 768-dimensional DistilBERT features")

        classes = [int(value) for value in model.classes_]
        if 1 not in classes:
            raise ValueError("training labels must use 1 for SQLi")

        torch.set_num_threads(max(1, int(os.getenv("SQLI_SVM_TORCH_THREADS", "4"))))
        self.device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
        self.tokenizer = DistilBertTokenizerFast.from_pretrained(ENCODER_NAME)
        self.encoder = DistilBertModel.from_pretrained(ENCODER_NAME).to(self.device).eval()
        if self.encoder.config.hidden_size != 768:
            raise ValueError("DistilBERT encoder hidden size must be 768")

        self.model = model
        self.positive_index = classes.index(1)
        self.lock = threading.Lock()
        self.artifact_sha256 = digest.lower()

        # Initialize the tokenizer and transformer kernels before the gateway
        # health check reports ready.
        self._scores([""])

    def _scores(self, texts: list[str]) -> list[float]:
        scores: list[float] = []
        for start in range(0, len(texts), EMBED_BATCH_SIZE):
            batch_texts = texts[start : start + EMBED_BATCH_SIZE]
            encoded = self.tokenizer(
                batch_texts,
                max_length=128,
                padding=True,
                truncation=True,
                return_tensors="pt",
            ).to(self.device)
            with torch.inference_mode():
                vectors = self.encoder(**encoded).last_hidden_state[:, 0, :]
            features = vectors.cpu().numpy().astype(np.float32, copy=False)
            batch_scores = self.model.predict_proba(features)[:, self.positive_index]
            scores.extend(float(score) for score in batch_scores)
        return scores

    def detect(self, body: dict) -> dict:
        request = body.get("request") or {}
        candidates = request.get("candidates") or body.get("candidates") or []
        if not isinstance(candidates, list):
            raise ValueError("request.candidates must be a list")

        threshold = (body.get("options") or {}).get("threshold", 0.5)
        if isinstance(threshold, bool) or not isinstance(threshold, (int, float)) or not 0 <= threshold <= 1:
            raise ValueError("options.threshold must be between 0 and 1")

        inputs = []
        for index, candidate in enumerate(candidates):
            if not isinstance(candidate, dict):
                continue
            raw = candidate.get("raw")
            if not isinstance(raw, str):
                continue
            # run_chain.sh trains from text.lower().strip(); use the normalized
            # request's raw value instead of applying an additional decode layer.
            text = raw.lower().strip()
            if text:
                inputs.append((index, candidate, text))

        if not inputs:
            return {
                "label": "benign",
                "score": 0.0,
                "hits": [],
                "evidence": {},
                "model_version": MODEL_VERSION,
            }

        with self.lock:
            scores = self._scores([item[2] for item in inputs])
        best_index = max(range(len(scores)), key=scores.__getitem__)
        score = scores[best_index]
        original_index, candidate, _ = inputs[best_index]
        detected = score >= float(threshold)
        return {
            "label": "sqli" if detected else "benign",
            "score": round(score, 6),
            "hits": ["distilbert_svm"] if detected else [],
            "evidence": {
                "distilbert_svm": {
                    "candidate_index": original_index,
                    "location": candidate.get("location", ""),
                    "name": candidate.get("name", ""),
                    "score": round(score, 6),
                }
            },
            "model_version": MODEL_VERSION,
        }


class Handler(BaseHTTPRequestHandler):
    server_version = "ArtexSVM/1"

    def _send(self, status: int, data: dict) -> None:
        encoded = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("content-type", "application/json; charset=utf-8")
        self.send_header("content-length", str(len(encoded)))
        self.send_header("cache-control", "no-store")
        self.end_headers()
        self.wfile.write(encoded)

    def do_GET(self) -> None:
        if self.path != "/health":
            self._send(404, {"error": "not found"})
            return
        inference: SVMInference = self.server.inference  # type: ignore[attr-defined]
        self._send(
            200,
            {
                "ready": True,
                "model_version": MODEL_VERSION,
                "artifact_sha256": inference.artifact_sha256,
                "encoder": ENCODER_NAME,
                "feature_dimensions": 768,
                "device": str(inference.device),
            },
        )

    def do_POST(self) -> None:
        if self.path != "/v1/detect":
            self._send(404, {"error": "not found"})
            return
        try:
            size = int(self.headers.get("content-length", "0"))
            if size <= 0 or size > MAX_BODY_BYTES:
                raise ValueError("request body size is invalid")
            body = json.loads(self.rfile.read(size))
            if not isinstance(body, dict):
                raise ValueError("request body must be a JSON object")
            inference: SVMInference = self.server.inference  # type: ignore[attr-defined]
            self._send(200, inference.detect(body))
        except (ValueError, json.JSONDecodeError) as exc:
            self._send(400, {"error": str(exc)})
        except Exception as exc:  # noqa: BLE001 - keep gateway response actionable
            self._send(500, {"error": f"model inference failed: {type(exc).__name__}"})

    def log_message(self, format: str, *args) -> None:
        print("[model-service] " + format % args, flush=True)


def main() -> None:
    model_path = Path(os.environ.get("SQLI_SVM_MODEL_PATH", ""))
    inference = SVMInference(model_path)
    host = os.getenv("SQLI_SVM_HOST", "127.0.0.1")
    port = int(os.getenv("SQLI_SVM_PORT", "8091"))
    server = ThreadingHTTPServer((host, port), Handler)
    server.daemon_threads = True
    server.inference = inference  # type: ignore[attr-defined]
    print(f"{MODEL_VERSION} ready at http://{host}:{port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
