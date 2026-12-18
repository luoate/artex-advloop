# 模型接入配置

Dashboard、检测网关与启动脚本共用两份本地配置：

- 检测服务清单：[`config/models.json`](../config/models.json)，唯一来源。只描述"检测服务地址、超时、期望版本与失败策略"。
- 检测器设置文件：`.local/detector.json`，只描述"当前网关用哪个检测器、阈值、模式、模型 ID"，由检测器配置页写入。模型超时属于服务 profile 的 `timeout_s`。

所有检测服务统一使用 `advloop-detect-v1` 协议（网关侧不再有适配器概念），检测服务由外部独立部署和启停（本机或其他机器均可）；本项目与控制台不启动或停止服务进程。

## models.json 结构

顶层为 `schema_version: 1`、可选的 `default_profile` 和 `profiles` 数组。每个 profile 字段：

| 字段 | 用途 |
| --- | --- |
| `id` | 稳定且唯一的服务标识，归档、网关健康状态和设置文件都引用它 |
| `name` / `description` | 页面显示名称与说明 |
| `base_url` | 服务根地址，不包含 `/health`、`/v1/detect` 等路径 |
| `timeout_s` | 单次推理超时，0.1–60 秒 |
| `expected_model_version` | 服务必须报告的版本；为空表示不核对 |
| `on_error` | 调用失败（超时、连接错误、响应不符、版本不符）时的降级动作：`allow`（默认，判为 benign 并记录 `model_error` 证据）或 `block`（判为 sqli） |

示例（当前仓库自带的 DistilBERT-SVM 配置）：

```json
{
  "schema_version": 1,
  "default_profile": "distilbert-svm-seed42",
  "profiles": [
    {
      "id": "distilbert-svm-seed42",
      "name": "DistilBERT-SVM · seed42",
      "description": "基于 DistilBERT [CLS] 768 维向量的 SVM 检测器。",
      "base_url": "http://127.0.0.1:8091",
      "timeout_s": 3.0,
      "expected_model_version": "distilbert-svm-samples-black-white-seed42-v1"
    }
  ]
}
```

多模型约定：

- `profiles` 可以放任意数量的检测服务，不限定算法；所有 profile 的 `id` 与 `base_url` 必须唯一（同一端口不能服务两个模型），配置校验会拒绝重复项。
- 每个 HTTP 服务独立运行、独立端口，可以同时部署多个；检测器配置页下拉框选择当前服务并应用后，网关热加载指向该 profile 的 `base_url`，无需重启网关。

## 统一协议（`advloop-detect-v1`）

所有检测服务使用同一套字段；阈值判定、版本核对与失败降级由网关统一封装，写入检测结果的字段结构对每个模型保持一致。

### `GET {base_url}/health`

返回 JSON，必须包含：

- `protocol_version`: `1`
- `ready`: `true`
- `model_version`: 非空字符串，用于核对 `expected_model_version`

可选 `service_name`（展示名）与 `metadata`（对象，例如 `encoder`、`feature_dimensions`、`device`）。

### `POST {base_url}/v1/detect`

请求示例（字段固定）：

```json
{
  "protocol_version": 1,
  "request_id": "r-xxxx",
  "method": "GET",
  "path": "/",
  "candidates": [
    {"location": "query", "name": "id", "raw": "1", "decoded": "1", "skeleton": "1"}
  ],
  "options": {"return_features": true}
}
```

响应示例：

```json
{
  "protocol_version": 1,
  "request_id": "r-xxxx",
  "model_version": "your-model-v1",
  "score": 0.08,
  "hits": [],
  "evidence": {},
  "latency_ms": 3.2
}
```

- `protocol_version` 必须为 `1`，`score` 必须是 0–1 的有限数字，`model_version` 必须是非空字符串；`hits`、`evidence`、`latency_ms` 可选。
- 服务只返回原始分数，不返回判定标签、也不按阈值判定；阈值由网关执行。
- 错误响应统一为 `{"error": {"code": "...", "message": "..."}}`；非 200 视为推理失败并按 `on_error` 降级。

## 参考模型服务（DistilBERT-SVM）

随仓库配套的模型脚本位于相邻项目 `webdetect/Final-project-SQL-injection-pipeline/advloop_detect_service.py`，只依赖该项目的 `.eval_venv` 与 `release_assets_retrained/svm/main_svm_seed42.pkl`。脚本全部通过命令行参数配置，不读取 `.env` 或任何模型环境变量：

```bash
# 在 webdetect/Final-project-SQL-injection-pipeline 目录下
.eval_venv/Scripts/python.exe advloop_detect_service.py \
  --host 127.0.0.1 --port 8091 \
  --model-version distilbert-svm-samples-black-white-seed42-v1
```

参数：`--model-path`（默认 `release_assets_retrained/svm/main_svm_seed42.pkl`）、`--model-version`、`--service-name`、`--encoder`（默认 `distilbert-base-uncased`）、`--host`、`--port`、`--threads`。其他语言或框架的服务只要实现上述两个接口即可接入，无需在 advloop 项目中新增代码。

## 生命周期与热切换

修改配置文件后先运行配置自检（检查 JSON、ID 与 `base_url` 唯一性）：

```powershell
.venv\Scripts\python.exe -m project_config check
```

- 检测服务独立于本项目运行，控制台与 `advloop up` / `advloop down` 只管理控制台和检测网关，不启动或停止任何模型服务。
- 每次启动时网关进程自行读取 `.local/detector.json` 与 `config/models.json`；检测器类型、模式、阈值和模型选择都以这两份文件为准，不再读取进程级覆盖环境变量。
- 检测器配置页可以新增、修改、删除 HTTP 检测服务（写回 `config/models.json`）；「测试选中服务」按统一协议执行健康检查与一次无害推理探测并显示结果。
- 点击「应用配置」写入 `.local/detector.json` 后，8080–8086 网关自动热加载新检测器，不重启网关进程；运行中的实验不受影响，失败时控制台回滚旧配置。正在使用的服务会被拒绝删除。
- 多服务切换：在页面选中另一个服务测试后点击「应用配置」即可，网关在下一个请求前完成切换。

## 接入新服务的流程

1. 按统一协议实现 `GET /health` 与 `POST /v1/detect`，并在独立环境中启动服务（本机或远程均可）。
2. 打开检测器配置页，在“新增 HTTP 服务”中填写服务地址并点击“添加”，服务会写入 `config/models.json`。
3. 点击「测试选中服务」，通过后点击「应用配置」。

## 安全与维护

模型配置文件来自受信任的本地配置：它会决定网关访问的 `base_url`，不要把不可信配置放入项目目录。替换模型或权重后请更新 `expected_model_version` 并重新执行接口测试和离线版本评估。
