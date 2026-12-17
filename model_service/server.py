"""本地 DistilBERT-SVM 推理服务的启动入口。

通过 ``python -m model_service.server`` 运行。配置全部来自环境变量，
因此同一个模块可以为 ``config/models.json`` 中声明的任意多个模型配置
分别启动进程/端口：

- ``SQLI_SVM_MODEL_PATH``：pickle 格式的 ``sklearn.svm.SVC`` 模型路径（必填）
- ``SQLI_SVM_MODEL_VERSION``：``/health`` 与 ``/v1/detect`` 返回的版本号（必填）
- ``SQLI_SVM_HOST`` / ``SQLI_SVM_PORT``：监听地址，默认 ``127.0.0.1:8091``
- ``SQLI_DISTILBERT_MODEL``：编码器名称，默认 ``distilbert-base-uncased``
- ``SQLI_SVM_TORCH_THREADS``：PyTorch CPU 线程数，默认 4
"""

from __future__ import annotations

import os
from pathlib import Path

from model_service.distilbert_svm import DistilBertSVM
from model_service.http_api import run_service
from project_config import load_dotenv


def main() -> None:
    """读取环境变量、构建推理后端并启动 HTTP 服务。

    副作用:
        加载模型文件与编码器（可能耗时较长），随后阻塞运行 HTTP 服务。
        环境变量缺失/非法时，由 ``DistilBertSVM`` 或 ``int``/``Path`` 抛出异常退出。
    """
    # 直接手动启动本模块时也可从项目根目录 .env 读取模型路径与端口（不覆盖已有环境变量）。
    load_dotenv(root=Path(__file__).resolve().parents[1])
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
