# 模型接入配置

Dashboard、检测网关与启动脚本共用两份本地配置：

- 模型配置文件：[`config/models.json`](../config/models.json)，唯一来源，不再读取 `.local/models.json` 覆盖。只描述"模型是什么、怎么调用、怎么启动"。
- 检测器设置文件：`.local/detector.json`，只描述"当前网关用哪个检测器、阈值、模式"，由检测器配置页写入。

## models.json 结构

顶层为 `schema_version: 1`、可选的 `default_profile` 和 `profiles` 数组。每个 profile 字段：

| 字段 | 用途 |
| --- | --- |
| `id` | 稳定且唯一的模型标识，归档、网关健康状态和设置文件都引用它 |
| `name` / `description` | 页面显示名称与说明 |
| `adapter` | 适配器 ID：内置 `http-v1` 与 `http-json` |
| `base_url` | 模型服务根地址，不包含 `/health`、`/v1/detect` 等路径 |
| `timeout_s` | 单次推理超时，0.1–60 秒 |
| `expected_model_version` | 服务必须报告的版本；为空表示不核对 |
| `on_error` | 调用失败（超时、连接错误、响应不符、版本不符）时的降级动作：`allow`（默认，判为 benign 并记录 `model_error` 证据）或 `block`（判为 sqli） |
| `options` | 适配器专属选项，见下文 |
| `runtime` | 运行时：`{"kind": "external"}`（默认，只连接已启动的服务）或 `command`（由平台启动/停止本地进程） |

`runtime.kind` 为 `command` 时：

| 字段 | 用途 |
| --- | --- |
| `working_dir` | 工作目录，相对路径基于项目根目录；支持全部占位符 |
| `command` | 非空字符串数组；第一个元素为可执行文件，相对路径基于 `working_dir` |
| `env` | 追加到子进程环境的键值；值支持全部占位符 |
| `health_timeout_s` | 启动后等待 `base_url` 健康检查通过的最长秒数，默认 120 |

占位符（路径字段与 `env` 值均可用，运行时先加载项目根目录 `.env`，进程环境变量优先）：

| 占位符 | 解析结果 |
| --- | --- |
| `{root}` | 项目根目录绝对路径 |
| `{working_dir}` | 解析后的工作目录 |
| `{models}` | 模型权重目录：`MODELS_DIR`（相对路径基于项目根目录），默认 `<root>/models` |
| `{venv_python}` | 项目虚拟环境解释器：Windows 为 `.venv/Scripts/python.exe`，其他平台为 `.venv/bin/python` |
| `{env:NAME}` | 环境变量 `NAME` 的值；未设置时校验报错 |
| `{env:NAME:-默认值}` | 环境变量未设置或为空时使用默认值，默认值内可继续写其他占位符 |

必填环境变量缺失只会让对应 profile 不可用（控制台启动模型和 `project_config check` 给出提示），检测网关仍会回退到规则检测器。

示例（当前仓库自带的 DistilBERT-SVM 配置，仓库外路径全部从 `.env` 读取）：

```json
{
  "schema_version": 1,
  "default_profile": "distilbert-svm-seed42",
  "profiles": [
    {
      "id": "distilbert-svm-seed42",
      "name": "DistilBERT-SVM · seed42",
      "description": "基于 DistilBERT [CLS] 768 维向量的 SVM 检测器。",
      "adapter": "http-v1",
      "base_url": "http://127.0.0.1:8091",
      "timeout_s": 3.0,
      "expected_model_version": "distilbert-svm-samples-black-white-seed42-v1",
      "runtime": {
        "kind": "command",
        "working_dir": ".",
        "command": [
          "{env:SQLI_SVM_PYTHON:-{venv_python}}",
          "-m",
          "model_service.server"
        ],
        "env": {
          "SQLI_SVM_MODEL_PATH": "{env:SQLI_SVM_MODEL_PATH}",
          "SQLI_SVM_MODEL_VERSION": "distilbert-svm-samples-black-white-seed42-v1",
          "SQLI_SVM_HOST": "127.0.0.1",
          "SQLI_SVM_PORT": "8091",
          "SQLI_SVM_TORCH_THREADS": "4"
        },
        "health_timeout_s": 180
      }
    }
  ]
}
```

对应的项目 `.env`（`python -m advloop bootstrap` 检测到相邻 `webdetect` 项目时会自动补全；Windows 的 `deploy.ps1` 只是它的薄包装）：

```dotenv
SQLI_SVM_PYTHON={root}/../webdetect/Final-project-SQL-injection-pipeline/.eval_venv/Scripts/python.exe
SQLI_SVM_MODEL_PATH={root}/../webdetect/Final-project-SQL-injection-pipeline/release_assets_retrained/svm/main_svm_seed42.pkl
```

权重放在其他位置时只需修改 `.env`。模型推理依赖不随基础安装引入，需要时执行 `pip install -e ".[model]"` 安装 `numpy`、`scikit-learn`、`torch`、`transformers`。

多模型约定：

- `profiles` 可以放任意数量的模型，不限定算法；所有 profile 的 `id` 与 `base_url` 必须唯一（同一端口不能服务两个模型），启动校验会拒绝重复项。
- 每个 `command` 运行时对应一个独立进程与端口：PID 记录在 `.local/runtime/<id>.pid.json`，日志在 `logs/runtime/<id>.out.log` / `.err.log`。
- 可以同时启动多个模型；检测器配置页下拉框选择当前模型，应用后网关指向该 profile 的 `base_url`。启动/停止只影响当前选中的 profile。

## 本地模型服务（model_service/）

本地模型推理服务统一放在 `model_service/`，每个模型一个后端模块；`model_service/` 只提供通用的 `http-v1` HTTP 外壳，不限定算法框架。目录与接入步骤见 [`model_service/README.md`](../model_service/README.md)。

- `model_service/http_api.py`：通用 HTTP 接口（`GET /health`、`POST /v1/detect`），提供 `run_service(inference, host, port)`。
- `model_service/distilbert_svm.py`：现有的 DistilBERT [CLS] + SVM 后端（示例实现）。
- `model_service/server.py`：DistilBERT-SVM 的启动入口 `python -m model_service.server`，从环境变量读取权重路径、版本与端口。

接入其他模型摘要：

1. 在 `model_service/` 新建模块，实现 `health() -> dict`（至少含 `model_version`）与 `detect(body: dict) -> dict`（返回 `label`、0–1 的 `score`、`model_version`，可选 `hits`/`evidence`），入口调用 `run_service(...)`。
2. 在 `config/models.json` 的 `profiles` 中加一条 profile：`adapter: "http-v1"`、`base_url` 指向脚本监听端口、`expected_model_version` 与脚本返回的版本一致、`runtime.kind = "command"` 指定解释器、`-m model_service.<模块>` 及环境变量。
3. 控制台「检测器配置」页重读配置 → 启动模型服务 → 测试选中模型 → 应用并重启网关。

完整示例代码与字段说明见 [`model_service/README.md`](../model_service/README.md)；如果已有服务不想改代码，可用下面的 `http-json` 适配器。

## 适配器

适配器只负责把统一归一化请求翻译成某个推理服务的协议；阈值判定、版本核对与失败降级由 `ModelDetector` 统一封装，写入检测结果的字段结构对每个模型保持一致。

### `http-v1`

- `GET {base_url}/health` 返回 JSON 且包含 `ready: true`，可附带 `model_version`、`encoder`、`feature_dimensions`、`device`。
- `POST {base_url}/v1/detect` 接收归一化请求与候选参数，返回 `label`（`benign`/`sqli`）与 0–1 的 `score`，可选 `hits`、`evidence`、`model_version`。
- 阈值判定、版本核对和调用失败策略由网关统一执行，服务只需按 `score` 返回原始概率与版本号。

请求示例：

```json
{"request":{"request_id":"...","method":"GET","path":"/","candidates":[{"location":"query","name":"id","raw":"1","decoded":"1","skeleton":"1"}]},"options":{"threshold":0.5,"return_features":true}}
```

响应示例：

```json
{"label":"benign","score":0.08,"hits":[],"evidence":{},"model_version":"your-model-v1"}
```

### `http-json`

面向自定义 JSON 接口，无需改代码，通过 `options` 配置：

| 选项 | 默认 | 说明 |
| --- | --- | --- |
| `detect_path` | `/v1/detect` | 推理路径 |
| `health_path` | `/health` | 健康检查路径；设为 `""` 跳过健康检查 |
| `health_ready_path` | `ready` | 健康响应中表示就绪的字段路径（点分路径，支持数组下标）；设为 `""` 表示 HTTP 200 即就绪 |
| `request_shape` | `candidates` | 请求体形状：`advloop`（同 `http-v1`）、`candidates`（候选对象数组）、`texts`（候选文本数组） |
| `request_key` | `candidates` / `texts` | 非 `advloop` 形状时外层 JSON 字段名 |
| `score_path` | `score` | 推理响应中 0–1 分数的字段路径，如 `result.probability` |
| `version_path` | `model_version` | 模型版本字段路径；设为 `""` 不读取版本 |
| `headers` | `{}` | 额外请求头 |

示例：

```json
{
  "id": "custom-json-v1",
  "name": "自定义 JSON 模型",
  "adapter": "http-json",
  "base_url": "http://127.0.0.1:9200",
  "timeout_s": 3.0,
  "expected_model_version": "custom-v1",
  "options": {
    "detect_path": "/predict",
    "health_path": "/ping",
    "health_ready_path": "",
    "request_shape": "texts",
    "request_key": "inputs",
    "score_path": "result.probability",
    "version_path": "model"
  },
  "runtime": { "kind": "external" }
}
```

### 新协议

在 `gateway/detector/adapters/` 新增一个继承 `ModelAdapter` 的文件，实现 `infer(req)` 与类方法 `probe(profile, timeout_s=..., threshold=...)`，可选实现 `validate_options(profile)`；然后在 `gateway/detector/adapters/__init__.py` 的 `ADAPTERS` 中注册名称。配置校验、网关调用、接口测试和运行时控制会自动使用新适配器。

## 运行时与生命周期

修改配置文件或 `.env` 后先运行配置自检（检查 JSON、占位符、解释器、工作目录与权重路径）：

```powershell
.venv\Scripts\python.exe -m project_config check
```

```powershell
# 启动配置中的模型（省略 ID 时用 .local/detector.json 的 model_id 或 default_profile）
.venv\Scripts\python.exe -m gateway.detector.runtime start [profile_id] --root .
# 查看进程与健康探测结果
.venv\Scripts\python.exe -m gateway.detector.runtime status [profile_id] --root .
# 停止
.venv\Scripts\python.exe -m gateway.detector.runtime stop [profile_id] --root .
# 停止所有 command 类型运行时
.venv\Scripts\python.exe -m gateway.detector.runtime stop-all --root .
```

- `command` 运行时的日志写入 `logs/runtime/<profile_id>.out.log` 与 `.err.log`，PID 记录在 `.local/runtime/<profile_id>.pid.json`。
- `python -m advloop up`（Windows 启动脚本最终调用的也是它）在模型检测器模式下调用 `runtime start`，失败（未就绪）时自动回退 Rules 并停止刚启动的进程；`python -m advloop down` 调用 `runtime stop-all`。
- 每次启动时网关进程自行读取 `.local/detector.json` 与模型配置文件；`GATEWAY_MODE` / `GATEWAY_DETECTOR` / `GATEWAY_THRESHOLD` / `GATEWAY_MODEL_PROFILE` 仅作为进程级覆盖。
- 检测器配置页的「测试选中模型」调用所选适配器的 `probe`（健康检查 + 一次无害推理探测），通过后才允许应用；应用会写入 `.local/detector.json` 并重启网关。
- 检测器配置页的「启动模型服务」「停止模型服务」仅对 `command` 运行时可用，分别调用 `POST /api/detector/models/<id>/runtime/start` 和 `/runtime/stop`（内部复用 `start_profile` / `stop_profile`）。启动会等待健康检查通过后返回；停止在当前实验正在使用该模型时会被拒绝。外部推理服务（`external`）不由控制台启停。
- 多模型切换：在页面选中另一个 profile 测试通过后点击「应用并重启网关」即可；网关重启成功后，原模型若仍在运行会被自动停止。

## 接入新模型的流程

1. 本地新模型：在 `model_service/` 新增一个推理脚本（实现 `health()` 与 `detect(body)` 并调用 `run_service`，步骤见 [`model_service/README.md`](../model_service/README.md)），再在 `config/models.json` 新增一条 profile，填好 `id`、`base_url`、`expected_model_version`（与脚本返回的版本一致）和 `runtime`。
2. 自定义 JSON 服务：使用 `http-json` 适配器，用 `options` 描述路径与字段映射。
3. 新协议：新增适配器文件并注册。
4. 打开检测器配置页点击「重读配置」，选择新 profile 并点击「测试选中模型」，通过后应用。

## 安全与维护

模型配置文件来自受信任的本地配置：它会决定网关访问的 `base_url`，`command` 运行时还会启动本地进程，不要把不可信配置放入项目目录。替换模型或权重后请更新 `expected_model_version` 并重新执行接口测试和离线版本评估。
