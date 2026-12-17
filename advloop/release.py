"""发布准备与 Docker 冒烟测试。

- ``smoke``：启动 SQLi-Labs 靶场与统一 Compose 的 gateway/dashboard，先发一次正常请求
  采集数据库基线，再发一次注入请求并用 ``groundtruth`` 读取数据库真值日志确认注入成功；
  同时校验网关录制文件与控制台健康接口。运行期间临时启用 ``rules/observe`` 检测器设置，
  结束后恢复原有 ``.local/detector.json``。
- ``release``：生成 ``.env``/``artex/.env``、构建核心镜像（可选模型镜像），再执行冒烟测试。

两者均适用于本地与 CI；Windows 上靶场脚本通过 WSL 调用，Linux 上直接调用本机 bash。
"""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import time
import urllib.parse
from contextlib import contextmanager
from dataclasses import asdict
from pathlib import Path
from urllib import error as urllib_error
from urllib import request as urllib_request

from project_config import ROOT, load_dotenv, wsl_distro

from .bootstrap import ensure_dirs, ensure_env_files
from .docker import advloop_subnet, detect_docker
from .process import run_wsl_bash, wsl_path
from .services import console_port, http_json, http_ok

# 冒烟测试固定使用 SQLi-Labs 的 Less-1 接口与确定性 payload。
SMOKE_LAB = "sqli-labs"
SMOKE_PATH = "/Less-1/"
SMOKE_PARAM = "id"
SMOKE_BENIGN = "1"
SMOKE_PAYLOAD = "1' OR 1=1-- "
# 冒烟期间始终使用规则检测器 + 观察模式，保证请求到达数据库并产生真值。
SMOKE_DETECTOR = {
    "detector": "rules",
    "mode": "observe",
    "threshold": 0.5,
    "model_id": "",
    "model_timeout_s": None,
}

# 无代理 opener：与项目其他本地请求一致，避免系统代理接管 127.0.0.1。
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def http_get(url: str, headers: dict[str, str] | None = None,
             timeout: float = 30.0) -> tuple[int, dict[str, str], str, float]:
    """发送 GET 请求并返回 ``(状态码, 小写响应头, 响应正文, 耗时毫秒)``。"""
    request = urllib_request.Request(url, headers=headers or {})
    started = time.perf_counter()
    try:
        with _OPENER.open(request, timeout=timeout) as response:
            body = response.read().decode("utf-8", "replace")
            headers_out = {key.lower(): value for key, value in response.headers.items()}
            return response.status, headers_out, body, (time.perf_counter() - started) * 1000
    except urllib_error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")
        headers_out = {key.lower(): value for key, value in exc.headers.items()}
        return exc.code, headers_out, body, (time.perf_counter() - started) * 1000
    except OSError as exc:
        raise RuntimeError(f"请求 {url} 失败：{exc}") from exc


@contextmanager
def override_detector_settings(root: Path, settings: dict, log=print):
    """临时写入 ``.local/detector.json``，退出上下文时恢复原内容（或删除新文件）。"""
    from gateway.detector.settings import save_settings, settings_path

    path = settings_path(Path(root))
    backup = path.read_bytes() if path.is_file() else None
    save_settings(path, settings)
    log("已临时写入冒烟测试检测器设置（rules/observe），结束后恢复。")
    try:
        yield path
    finally:
        if backup is None:
            path.unlink(missing_ok=True)
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(backup)


def run_lab_command(root: Path, args: list[str], log=print, timeout: float = 900.0) -> None:
    """调用 ``scripts/labs-docker.sh``（Windows 经 WSL，其他平台用本机 bash）。"""
    root = Path(root).resolve()
    command = "bash scripts/labs-docker.sh " + " ".join(shlex.quote(str(arg)) for arg in args)
    log(f"执行：{command}")
    if os.name == "nt":
        result = run_wsl_bash(
            f"cd {shlex.quote(wsl_path(root))} && {command}",
            timeout=timeout, distro=wsl_distro(),
        )
    else:
        bash = shutil.which("bash") or "bash"
        result = subprocess.run(
            [bash, str(root / "scripts" / "labs-docker.sh"), *[str(arg) for arg in args]],
            cwd=str(root), capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=timeout, check=False,
        )
    for line in ((result.stdout or "") + (result.stderr or "")).splitlines():
        if line.strip():
            log(line.strip())
    if result.returncode != 0:
        raise RuntimeError(
            f"labs-docker.sh {' '.join(str(arg) for arg in args)} 失败（退出码 {result.returncode}）"
        )


def wait_until(predicate, timeout: float, interval: float = 1.0) -> bool:
    """轮询 ``predicate()`` 直到返回真或超时。"""
    deadline = time.monotonic() + timeout
    while True:
        try:
            if predicate():
                return True
        except Exception:  # noqa: BLE001 - 轮询期间忽略暂时性错误
            pass
        if time.monotonic() >= deadline:
            return False
        time.sleep(interval)


def _recorded_request_ids(record_path: Path) -> set[str]:
    """读取网关请求记录 JSONL，返回其中出现过的 request_id 集合。"""
    ids: set[str] = set()
    try:
        with Path(record_path).open("r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                try:
                    row = json.loads(line)
                except ValueError:
                    continue
                if isinstance(row, dict) and isinstance(row.get("request_id"), str):
                    ids.add(row["request_id"])
    except OSError:
        pass
    return ids


def verify_smoke_request(root: Path, gateway_url: str = "http://127.0.0.1:8080",
                         *, log=print, timeout_s: float = 10.0) -> dict:
    """经网关发送基线与注入请求，并用数据库真值日志校验注入成功。

    返回包含 request_id、基线 SQL 与真值判定结果的字典；任何一步不符合预期时抛出
    ``RuntimeError``。
    """
    from groundtruth.collector import GeneralLogProvider, endpoint_key

    root = Path(root).resolve()
    log_path = root / "labs" / SMOKE_LAB / "gt" / "general.log"
    record_path = root / "dataset" / "raw" / "requests.jsonl"
    provider = GeneralLogProvider(str(log_path))
    key = endpoint_key(SMOKE_LAB, "GET", SMOKE_PATH, [SMOKE_PARAM])
    base_url = gateway_url.rstrip("/") + SMOKE_PATH
    headers = {"Host": f"{SMOKE_LAB}.lab.local"}

    def _request(value: str) -> tuple[int, dict[str, str], str, float]:
        url = f"{base_url}?{urllib.parse.urlencode({SMOKE_PARAM: value})}"
        return http_get(url, headers=headers, timeout=max(timeout_s, 5.0))

    status, response_headers, _body, elapsed = _request(SMOKE_BENIGN)
    base_id = response_headers.get("x-gt-request-id", "")
    if status != 200 or not base_id:
        raise RuntimeError(f"基线请求失败：HTTP {status}，request_id={base_id!r}")
    baseline_sql = provider.capture_baseline(
        key, base_id, timeout_s=timeout_s, observed_duration_ms=elapsed,
    )
    if not baseline_sql:
        raise RuntimeError("未能从数据库真值日志读取基线 SQL")

    status, response_headers, body, elapsed = _request(SMOKE_PAYLOAD)
    attack_id = response_headers.get("x-gt-request-id", "")
    if status != 200 or not attack_id:
        raise RuntimeError(f"注入请求失败：HTTP {status}，request_id={attack_id!r}")
    provider.response_lookup = {attack_id: body}.get
    truth = provider.verdict(
        attack_id, timeout_s=timeout_s, key=key, observed_duration_ms=elapsed,
    )
    if not truth.success:
        raise RuntimeError(f"真值未判定注入成功：{asdict(truth)}")

    missing = [rid for rid in (base_id, attack_id) if rid not in _recorded_request_ids(record_path)]
    if missing:
        deadline = time.monotonic() + 3.0
        while missing and time.monotonic() < deadline:
            time.sleep(0.2)
            recorded = _recorded_request_ids(record_path)
            missing = [rid for rid in (base_id, attack_id) if rid not in recorded]
        if missing:
            raise RuntimeError(f"网关录制文件缺少请求：{', '.join(missing)}")

    log(f"真值判定通过：{attack_id} evidence={truth.evidence}")
    return {
        "baseline_request": base_id,
        "baseline_sql": baseline_sql,
        "attack_request": attack_id,
        "attack_status": status,
        "ground_truth": asdict(truth),
    }


def smoke(root: Path = ROOT, *, keep: bool = False, skip_build: bool = False,
          timeout: float = 300.0, log=print) -> int:
    """运行 Docker 冒烟测试，返回进程退出码（0 成功，1 失败）。

    流程：生成 .env → 确保共享网络 → 临时设置 rules/observe → 启动 SQLi-Labs →
    启动统一 Compose 的 gateway/dashboard → 校验健康与真值 → 清理容器并恢复设置。
    ``keep=True`` 时失败或成功后保留容器（便于人工排查）；检测器设置始终恢复。
    """
    root = Path(root).resolve()
    load_dotenv(root=root)
    log(f"开始 Docker 冒烟测试（根目录 {root}）。")
    try:
        ensure_dirs(root)
        ensure_env_files(root, log)
        docker = detect_docker()
    except Exception as exc:  # noqa: BLE001
        log(f"冒烟测试准备失败：{exc}")
        return 1

    try:
        if docker.ensure_network("advloop", subnet=advloop_subnet()):
            log("已创建共享 Docker 网络 advloop。")
        with override_detector_settings(root, SMOKE_DETECTOR, log):
            try:
                log("启动 SQLi-Labs 靶场...")
                run_lab_command(root, [SMOKE_LAB, "start"], log)
                up_args = ["up", "-d"]
                if not skip_build:
                    up_args.append("--build")
                up_args.extend(["--wait", "--wait-timeout", str(int(timeout)), "gateway", "dashboard"])
                log("启动统一 Compose 的 gateway 与 dashboard...")
                docker.compose(root, up_args, timeout=timeout + 120)
                gateway_health = "http://127.0.0.1:8080/__gt/health"
                if not wait_until(lambda: http_ok(gateway_health, timeout=2.0), 60.0):
                    raise RuntimeError("网关健康检查未通过")
                ok, health = http_json(gateway_health, timeout=2.0)
                if not ok or health.get("mode") != "observe" or health.get("detector") != "rules":
                    raise RuntimeError(f"网关未使用预期的冒烟配置：{health}")
                console_health = f"http://127.0.0.1:{console_port()}/api/campaign-live"
                if not wait_until(lambda: http_ok(console_health, timeout=2.0), 60.0):
                    raise RuntimeError("控制台健康检查未通过")
                result = verify_smoke_request(root, log=log, timeout_s=15.0)
                log("冒烟测试通过：" + json.dumps({
                    "baseline_request": result["baseline_request"],
                    "baseline_sql": result["baseline_sql"],
                    "attack_request": result["attack_request"],
                    "attack_status": result["attack_status"],
                    "evidence": result["ground_truth"].get("evidence"),
                }, ensure_ascii=False))
                return 0
            except Exception as exc:  # noqa: BLE001
                log(f"冒烟测试失败：{exc}")
                return 1
            finally:
                if not keep:
                    docker.compose(root, ["down", "--remove-orphans"], timeout=120, check=False)
                    try:
                        run_lab_command(root, [SMOKE_LAB, "stop"], log)
                    except Exception as exc:  # noqa: BLE001
                        log(f"停止 SQLi-Labs 失败（可忽略）：{exc}")
                else:
                    log("已保留冒烟测试容器运行（--keep）。")
    except Exception as exc:  # noqa: BLE001
        log(f"冒烟测试失败：{exc}")
        return 1


def release(root: Path = ROOT, *, pull: bool = False, with_model: bool = False,
            skip_smoke: bool = False, keep: bool = False, log=print) -> int:
    """发布准备：生成 .env、构建镜像并执行冒烟测试，返回进程退出码。"""
    root = Path(root).resolve()
    load_dotenv(root=root)
    log(f"开始发布准备（根目录 {root}）。")
    try:
        ensure_dirs(root)
        ensure_env_files(root, log)
        docker = detect_docker()
    except Exception as exc:  # noqa: BLE001
        log(f"发布准备失败：{exc}")
        return 1

    try:
        if docker.ensure_network("advloop", subnet=advloop_subnet()):
            log("已创建共享 Docker 网络 advloop。")
        build_args = ["build"]
        if pull:
            build_args.append("--pull")
        build_args.extend(["gateway", "dashboard"])
        log("构建核心镜像（gateway/dashboard）...")
        docker.compose(root, build_args, timeout=1800)
        if with_model:
            model_args = ["--profile", "model", "build"]
            if pull:
                model_args.append("--pull")
            model_args.append("model")
            log("构建可选模型镜像（profile: model）...")
            docker.compose(root, model_args, timeout=3600)
    except Exception as exc:  # noqa: BLE001
        log(f"镜像构建失败：{exc}")
        return 1

    if skip_smoke:
        log("已跳过冒烟测试，发布准备完成。")
        return 0
    code = smoke(root, keep=keep, skip_build=True, log=log)
    if code == 0:
        log("发布准备与冒烟测试完成。")
    return code
