"""Entry point for the local DistilBERT-SVM inference service.

Run as ``python -m model_service.server``. Configuration comes from the
environment so one module serves any number of model profiles declared in
``config/models.json`` (one process / port per profile):

- ``SQLI_SVM_MODEL_PATH``: path to a pickled ``sklearn.svm.SVC`` artifact (required)
- ``SQLI_SVM_MODEL_VERSION``: version reported by ``/health`` and ``/v1/detect`` (required)
- ``SQLI_SVM_HOST`` / ``SQLI_SVM_PORT``: listen address, default ``127.0.0.1:8091``
- ``SQLI_DISTILBERT_MODEL``: encoder name, default ``distilbert-base-uncased``
- ``SQLI_SVM_TORCH_THREADS``: torch CPU threads, default 4
"""

from __future__ import annotations

import os
from pathlib import Path

from model_service.distilbert_svm import DistilBertSVM
from model_service.http_api import run_service


def main() -> None:
    model_path = Path(os.environ.get("SQLI_SVM_MODEL_PATH", ""))
    model_version = os.environ.get("SQLI_SVM_MODEL_VERSION", "").strip()
    inference = DistilBertSVM(
        model_path,
        model_version=model_version,
        encoder_name=os.getenv("SQLI_DISTILBERT_MODEL", "distilbert-base-uncased"),
        torch_threads=int(os.getenv("SQLI_SVM_TORCH_THREADS", "4")),
    )
    run_service(
        inference,
        host=os.getenv("SQLI_SVM_HOST", "127.0.0.1"),
        port=int(os.getenv("SQLI_SVM_PORT", "8091")),
    )


if __name__ == "__main__":
    main()
