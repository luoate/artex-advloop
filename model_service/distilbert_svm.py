"""DistilBERT [CLS] feature extractor + scikit-learn SVM classifier backend."""

from __future__ import annotations

import pickle
import threading
from pathlib import Path

import numpy as np
import torch
from sklearn.svm import SVC
from transformers import DistilBertModel, DistilBertTokenizerFast

EMBED_BATCH_SIZE = 16


class DistilBertSVM:
    """Loads one DistilBERT+SVM artifact and scores normalized candidates.

    ``model_path`` is a single ``sklearn.svm.SVC`` pickled artifact; features
    are the 768-dimensional ``[CLS]`` vectors of the frozen DistilBERT encoder,
    matching the training pipeline (``text.lower().strip()``).
    """

    def __init__(self, model_path: Path, *, model_version: str,
                 encoder_name: str = "distilbert-base-uncased", torch_threads: int = 4):
        if not model_path.is_file():
            raise FileNotFoundError(f"SVM artifact not found: {model_path}")
        if not model_version:
            raise ValueError("model_version is required")

        with model_path.open("rb") as handle:
            model = pickle.load(handle)
        if not isinstance(model, SVC):
            raise TypeError("expected a scikit-learn SVC artifact")
        if getattr(model, "n_features_in_", None) != 768:
            raise ValueError("SVM must accept 768-dimensional DistilBERT features")

        classes = [int(value) for value in model.classes_]
        if 1 not in classes:
            raise ValueError("training labels must use 1 for SQLi")

        torch.set_num_threads(max(1, int(torch_threads)))
        self.device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
        self.tokenizer = DistilBertTokenizerFast.from_pretrained(encoder_name)
        self.encoder = DistilBertModel.from_pretrained(encoder_name).to(self.device).eval()
        if self.encoder.config.hidden_size != 768:
            raise ValueError("DistilBERT encoder hidden size must be 768")

        self.model = model
        self.positive_index = classes.index(1)
        self.lock = threading.Lock()
        self.model_version = model_version
        self.encoder_name = encoder_name

        # Initialize the tokenizer and transformer kernels before the gateway
        # health check reports ready.
        self._scores([""])

    def health(self) -> dict:
        return {
            "model_version": self.model_version,
            "encoder": self.encoder_name,
            "feature_dimensions": 768,
            "device": str(self.device),
        }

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
            text = raw.lower().strip()
            if text:
                inputs.append((index, candidate, text))

        if not inputs:
            return {
                "label": "benign",
                "score": 0.0,
                "hits": [],
                "evidence": {},
                "model_version": self.model_version,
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
            "model_version": self.model_version,
        }
