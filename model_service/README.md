# 本地模型推理服务（model_service）

本目录存放本地模型推理服务的代码。平台只要求一个统一的 HTTP 协议（`http-v1`），**不限定模型的算法或框架**：任何模型（sklearn、PyTorch、XGBoost、ONNX、LLM 规则…）只要在 `model_service/` 下提供一个推理脚本，并在 `config/models.json` 里登记一条 profile，就可以被检测网关调用。

## 目录结构

| 文件 | 作用 |
| --- | --- |
| `http_api.py` | 通用 `http-v1` HTTP 外壳：提供 `GET /health`、`POST /v1/detect` 和 `run_service(inference, host, port)` |
| `distilbert_svm.py` | DistilBERT `[CLS]` 768 维特征 + sklearn SVM 分类器后端（现有模型实现，可作示例） |
| `server.py` | DistilBERT-SVM 的启动入口 `python -m model_service.server`，从环境变量读取权重路径、版本与端口 |

新增模型时**不要改** `distilbert_svm.py` 或 `server.py`，而是新建自己的后端模块。

## 接入一个其他模型

### 1. 在 `model_service/` 新建推理脚本

后端只需实现两个方法：

- `health() -> dict`：健康信息，至少包含 `model_version`（字符串）。可附带 `encoder`、`feature_dimensions`、`device` 等展示字段。
- `detect(body: dict) -> dict`：对一次归一化请求打分，返回 `label`（`sqli` 或 `benign`）、0–1 的 `score`、`model_version`，可选 `hits`（字符串列表）与 `evidence`（对象）。

`body` 是网关发来的 `http-v1` 请求：

```json
{
  "request": {
    "request_id": "r-xxxx",
    "method": "POST",
    "path": "/login",
    "candidates": [
      {"location": "body-json", "name": "username", "raw": "admin' OR '1'='1", "decoded": "admin' OR '1'='1", "skeleton": "admin' OR '1'='1"}
    ]
  },
  "options": {"threshold": 0.5, "return_features": true}
}
```

`candidates` 是从请求里归一化提取出的参数值，每个候选有 `location`、`name`、`raw`、`decoded`、`skeleton`；`options.threshold` 是网关当前阈值（返回的 `score` 是原始 0–1 概率，网关会按自己的阈值重新判定）。

示例 `model_service/my_model.py`：

```python
import os
from pathlib import Path

from model_service.http_api import run_service


class MyModel:
    def __init__(self, model_path: Path, model_version: str):
        # 加载自己的模型文件（任意框架、任意格式）
        self.model = load_my_model(model_path)
        self.model_version = model_version

    def health(self) -> dict:
        return {"model_version": self.model_version}

    def detect(self, body: dict) -> dict:
        candidates = (body.get("request") or {}).get("candidates") or []
        threshold = float((body.get("options") or {}).get("threshold", 0.5))
        texts = [c.get("raw", "") for c in candidates if isinstance(c, dict) and c.get("raw")]
        scores = self.model.predict_proba(texts)      # 你的推理调用，返回 0~1
        best = max(scores, default=0.0)
        detected = best >= threshold
        return {
            "label": "sqli" if detected else "benign",
            "score": round(float(best), 6),
            "hits": ["my_model"] if detected else [],
            "evidence": {},
            "model_version": self.model_version,
        }


if __name__ == "__main__":
    run_service(
        MyModel(Path(os.environ["MY_MODEL_PATH"]), os.environ.get("MY_MODEL_VERSION", "my-model-v1")),
        host=os.environ.get("MY_MODEL_HOST", "127.0.0.1"),
        port=int(os.environ["MY_MODEL_PORT"]),
    )
```

`run_service` 负责监听端口、解析 JSON、处理 400/500 错误；你的类只负责加载模型和打分。阈值判定、版本核对、超时和调用失败降级由网关统一执行，服务返回原始概率与版本号即可。

### 2. 在 `config/models.json` 添加 profile

```json
{
  "id": "my-model-v1",
  "name": "My Model",
  "description": "",
  "adapter": "http-v1",
  "base_url": "http://127.0.0.1:8101",
  "timeout_s": 3.0,
  "expected_model_version": "my-model-v1",
  "runtime": {
    "kind": "command",
    "working_dir": ".",
    "command": ["{env:MY_MODEL_PYTHON:-{venv_python}}", "-m", "model_service.my_model"],
    "env": {
      "MY_MODEL_PATH": "{models}/my_model/weights.pkl",
      "MY_MODEL_VERSION": "my-model-v1",
      "MY_MODEL_HOST": "127.0.0.1",
      "MY_MODEL_PORT": "8101"
    },
    "health_timeout_s": 120
  }
}
```

要点：

- `command[0]` 是运行该脚本的 Python 解释器：默认 `{venv_python}` 指向项目 `.venv`（跨平台自动选择 `Scripts/python.exe` 或 `bin/python`）；依赖装在别的虚拟环境（如带 torch 的环境）时，在 `.env` 设置 `MY_MODEL_PYTHON` 指向那个环境的解释器。模型权重放 `{models}/...`（`MODELS_DIR` 可改目录），不要写死本机绝对路径；其余占位符见 [`docs/model-profiles.md`](../docs/model-profiles.md)。
- 模型依赖不随基础安装引入，在所用解释器中执行 `pip install -e ".[model]"`（或只装自己的依赖）。修改配置后运行 `.venv\Scripts\python.exe -m project_config check` 自检。
- `base_url` 的端口要和 `MY_MODEL_PORT` 一致，且不能与已有 profile 重复（配置校验会拒绝重复的 `base_url`）。
- `expected_model_version` 要和脚本 `health()` 返回的 `model_version` 完全一致；不想核对就留空。
- `profiles` 可放任意数量的模型，各自独立进程与端口；检测器配置页下拉框选中后即可单独启动、测试、应用。
- 如果模型服务已经在别处运行、不想改它，可以用 `adapter: "http-json"` 在 `options` 里配置路径和字段映射，不必放进 `model_service/`，详见 `docs/model-profiles.md`。

### 3. 启动与验证

控制台「检测器配置」页点击「重读配置」→ 选择新 profile →「启动模型服务」→「测试选中模型」，通过后点击「应用并重启网关」。

也可以命令行验证：

```powershell
.venv\Scripts\python.exe -m gateway.detector.runtime start my-model-v1 --root .
.venv\Scripts\python.exe -m gateway.detector.runtime status my-model-v1 --root .
.venv\Scripts\python.exe -m gateway.detector.runtime stop my-model-v1 --root .
```

运行时日志在 `logs/runtime/<id>.out.log` 与 `.err.log`，PID 记录在 `.local/runtime/<id>.pid.json`。

## DistilBERT-SVM 后端

`model_service/server.py` 的环境变量：

| 变量 | 说明 |
| --- | --- |
| `SQLI_SVM_MODEL_PATH` | pickled `sklearn.svm.SVC` 权重文件路径（必填） |
| `SQLI_SVM_MODEL_VERSION` | `/health` 与 `/v1/detect` 返回的版本，需与 profile 的 `expected_model_version` 一致（必填） |
| `SQLI_SVM_HOST` / `SQLI_SVM_PORT` | 监听地址，默认 `127.0.0.1:8091` |
| `SQLI_DISTILBERT_MODEL` | 编码器名称，默认 `distilbert-base-uncased` |
| `SQLI_SVM_TORCH_THREADS` | torch CPU 线程数，默认 4 |

推理预处理与训练脚本对齐：候选值先 `lower().strip()`，由 `DistilBertTokenizerFast` 截断到 128 token，取最后一层 `[CLS]` 的 768 维向量，再用 SVC 的 `predict_proba` 打分。

## 通用配置说明

模型配置文件 `config/models.json` 的完整字段、适配器（`http-v1` / `http-json`）、运行时与排查说明见 [`docs/model-profiles.md`](../docs/model-profiles.md)。
