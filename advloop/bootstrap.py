"""部署准备：虚拟环境、依赖、.env 生成与靶场镜像构建。

把原 ``scripts/deploy.ps1`` 中的通用逻辑迁移到 Python，Windows 与 Linux 共用：
- 创建/复用 ``.venv`` 并安装项目依赖（可选安装 ``.[model]`` 本地模型依赖）；
- 从模板生成根目录 ``.env`` 与 ``artex/.env``，自动填入随机密钥与本机数据目录；
- 检测相邻 ``webdetect`` 项目并写入带 ``{root}`` 占位符的模型路径；
- 运行配置自检；按需构建六个靶场镜像（仍复用 ``scripts/labs-docker.sh``）。
"""

from __future__ import annotations

import os
import re
import secrets
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

from project_config import ROOT, check_config, load_dotenv, venv_python, wsl_distro

from .process import run_wsl_bash, wsl_path

# 六个 Docker 靶场 ID，与 scripts/labs-docker.sh 保持一致。
LAB_IDS = ("sqli-labs", "dvna", "dvwa", "juice-shop", "bwapp", "vulnado")


def random_secret(length: int = 32) -> str:
    """生成指定长度的随机字母数字串，用于本地 .env 中的初始密码/令牌。"""
    alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    return "".join(secrets.choice(alphabet) for _ in range(length))


def set_env_value(text: str, key: str, value: str) -> str:
    """在 .env 文本中设置 ``KEY=VALUE``：已有同名行则整行替换，否则追加到末尾。

    只匹配行首的未注释赋值行，保留其余注释与配置不变。
    """
    pattern = re.compile(rf"(?m)^{re.escape(key)}=.*$")
    if pattern.search(text):
        return pattern.sub(lambda _match: f"{key}={value}", text, count=1)
    return text.rstrip("\n") + f"\n{key}={value}\n"


def _has_env_value(text: str, key: str) -> bool:
    """判断 .env 文本中是否已存在非空的 ``KEY=值`` 行。"""
    return bool(re.search(rf"(?m)^{re.escape(key)}=\S+", text))


def _read_template(path: Path) -> str:
    """读取 .env 模板；不存在时返回空串。"""
    try:
        return path.read_text(encoding="utf-8-sig")
    except OSError:
        return ""


def ensure_dirs(root: Path) -> None:
    """创建运行所需目录（日志、本地状态、数据与报告目录）。"""
    for rel in ("logs", ".local", "dataset/raw", "dataset/samples", "reports", "artex/data"):
        (Path(root) / rel).mkdir(parents=True, exist_ok=True)


def _detect_external_model_paths(root: Path) -> tuple[str, str]:
    """探测相邻 webdetect 项目的 DistilBERT-SVM 解释器与权重。

    返回 ``(python_value, model_value)``；未找到时为空串。路径使用 ``{root}``
    占位符，换机器后由模型运行时按实际根目录展开。
    """
    project = Path(root).parent / "webdetect" / "Final-project-SQL-injection-pipeline"
    model = project / "release_assets_retrained" / "svm" / "main_svm_seed42.pkl"
    for relative in (Path(".eval_venv/Scripts/python.exe"), Path(".eval_venv/bin/python")):
        python = project / relative
        if python.is_file() and model.is_file():
            rel_python = "../webdetect/Final-project-SQL-injection-pipeline/" + relative.as_posix()
            rel_model = "../webdetect/Final-project-SQL-injection-pipeline/release_assets_retrained/svm/main_svm_seed42.pkl"
            return "{root}/" + rel_python, "{root}/" + rel_model
    return "", ""


def ensure_env_files(root: Path, log=print) -> None:
    """生成根目录 ``.env`` 与 ``artex/.env`` 并补全默认密钥/路径。

    - 根目录 ``.env`` 缺失时从 ``.env.example`` 复制；若相邻 webdetect 项目存在
      且模型路径尚未配置，则写入带 ``{root}`` 占位符的模型配置。
    - ``artex/.env`` 缺失时从 ``artex/.env.example`` 复制，并自动替换模板中
      的占位密码、空令牌与宿主机数据目录。
    已存在的用户配置不会被覆盖。
    """
    root = Path(root).resolve()
    env_path = root / ".env"
    changed = False
    if not env_path.is_file():
        text = _read_template(root / ".env.example")
        env_path.write_text(text, encoding="utf-8")
        log("已从 .env.example 创建 .env。")
        changed = True
    else:
        text = env_path.read_text(encoding="utf-8-sig")
    python_value, model_value = _detect_external_model_paths(root)
    if python_value and model_value:
        if not _has_env_value(text, "SQLI_SVM_PYTHON"):
            text = set_env_value(text, "SQLI_SVM_PYTHON", python_value)
            changed = True
        if not _has_env_value(text, "SQLI_SVM_MODEL_PATH"):
            text = set_env_value(text, "SQLI_SVM_MODEL_PATH", model_value)
            changed = True
    if changed and env_path.is_file():
        env_path.write_text(text, encoding="utf-8")

    artex_dir = root / "artex"
    artex_env = artex_dir / ".env"
    artex_changed = False
    if not artex_env.is_file():
        template = artex_dir / ".env.example"
        artex_env.write_text(_read_template(template), encoding="utf-8")
        log("已从 artex/.env.example 创建 artex/.env。")
    artex_text = artex_env.read_text(encoding="utf-8-sig")

    # 只在仍是模板默认值或空值时补全，避免覆盖用户已修改的凭据。
    secrets_to_fill = (
        ("POSTGRES_PASSWORD", r"(?m)^POSTGRES_PASSWORD=(change-me-please)?\s*$", lambda: random_secret(32)),
        ("ARTEX_GATEWAY_TOKEN", r"(?m)^ARTEX_GATEWAY_TOKEN=\s*$", lambda: random_secret(32)),
        ("ARTEX_DOCKER_PROXY_TOKEN", r"(?m)^ARTEX_DOCKER_PROXY_TOKEN=\s*$", lambda: random_secret(32)),
    )
    for key, pattern, factory in secrets_to_fill:
        if re.search(pattern, artex_text):
            artex_text = set_env_value(artex_text, key, factory())
            artex_changed = True
    data_dir = wsl_path(artex_dir / "data") if os.name == "nt" else str((artex_dir / "data").resolve())
    if re.search(r"(?m)^ARTEX_HOST_DATA_DIR=(/path/to/ARTEX/data)?\s*$", artex_text):
        artex_text = set_env_value(artex_text, "ARTEX_HOST_DATA_DIR", data_dir)
        artex_changed = True
    if artex_changed:
        artex_env.write_text(artex_text, encoding="utf-8")
        log("已更新 artex/.env：随机密钥与宿主机数据目录已写入。")


def create_venv(root: Path, log=print) -> Path:
    """确保项目虚拟环境存在，返回其中的 Python 解释器路径。"""
    root = Path(root).resolve()
    python = venv_python(root)
    if python.is_file():
        log(f"复用已有虚拟环境：{python}")
        return python
    log("创建 Python 虚拟环境 .venv ...")
    result = subprocess.run(
        [sys.executable, "-m", "venv", str(root / ".venv")],
        cwd=str(root), capture_output=True, text=True, encoding="utf-8", errors="replace",
        check=False,
    )
    if result.returncode != 0 or not python.is_file():
        detail = ((result.stderr or "") + (result.stdout or "")).strip()[-400:]
        raise RuntimeError(f"创建虚拟环境失败：{detail or result.returncode}")
    return python


def install_dependencies(root: Path, *, dev: bool = True, model: bool = False, log=print) -> None:
    """在项目虚拟环境中以可编辑模式安装依赖。

    dev=True 安装 ``.[dev]``；model=True 额外安装 ``.[model]`` 本地推理依赖。
    """
    root = Path(root).resolve()
    python = venv_python(root)
    extras = []
    if dev:
        extras.append("dev")
    if model:
        extras.append("model")
    spec = ".[" + ",".join(extras) + "]" if extras else "."
    log(f"安装 Python 依赖：{spec} ...")
    result = subprocess.run(
        [str(python), "-m", "pip", "install", "--disable-pip-version-check", "-q", "-e", spec],
        cwd=str(root), capture_output=True, text=True, encoding="utf-8", errors="replace",
        check=False,
    )
    if result.returncode != 0:
        detail = ((result.stderr or "") + (result.stdout or "")).strip()[-600:]
        raise RuntimeError(f"安装 Python 依赖失败（{spec}）：{detail or result.returncode}")


def build_lab_images(root: Path, *, proxy_port: int = 0, log=print) -> None:
    """依次构建六个靶场镜像。

    Windows 上通过 WSL 调用 ``scripts/labs-docker.sh``（Docker Engine 位于 WSL）；
    其他平台直接调用本机 bash。``proxy_port > 0`` 时先在 Docker 所在环境配置
    拉取代理（仅 Windows/WSL 使用 ``scripts/setup-docker-proxy.sh``）。
    """
    root = Path(root).resolve()
    if os.name == "nt":
        distro = wsl_distro()
        wsl_root = wsl_path(root)
        if proxy_port > 0:
            log(f"配置 Docker 拉取代理端口 {proxy_port}...")
            result = run_wsl_bash(f"cd {shlex.quote(wsl_root)} && bash scripts/setup-docker-proxy.sh {int(proxy_port)}", timeout=120, distro=distro)
            for line in ((result.stdout or "") + (result.stderr or "")).splitlines():
                if line.strip():
                    log(line.strip())
            if result.returncode != 0:
                log("Docker 代理配置失败，继续尝试部署；镜像拉取可能较慢。")
        for lab in LAB_IDS:
            log(f"构建靶场 {lab} ...")
            command = f"cd {shlex.quote(wsl_root)} && bash scripts/labs-docker.sh {shlex.quote(lab)} build"
            result = run_wsl_bash(command, distro=distro)
            for line in ((result.stdout or "") + (result.stderr or "")).splitlines():
                if line.strip():
                    log(line.strip())
            if result.returncode != 0:
                raise RuntimeError(f"靶场 {lab} 镜像构建失败；可检查 Docker 代理或网络后重试。")
        return

    bash = shutil.which("bash")
    if not bash:
        raise RuntimeError("未找到 bash，无法调用 scripts/labs-docker.sh 构建靶场镜像。")
    for lab in LAB_IDS:
        log(f"构建靶场 {lab} ...")
        result = subprocess.run(
            [bash, str(root / "scripts" / "labs-docker.sh"), lab, "build"],
            cwd=str(root), capture_output=True, text=True, encoding="utf-8", errors="replace",
            check=False,
        )
        for line in ((result.stdout or "") + (result.stderr or "")).splitlines():
            if line.strip():
                log(line.strip())
        if result.returncode != 0:
            raise RuntimeError(f"靶场 {lab} 镜像构建失败。")


def bootstrap(root: Path = ROOT, *, install: bool = True, model: bool = False,
              build_labs: bool = True, proxy_port: int = 0, log=print) -> int:
    """执行完整部署准备流程，返回退出码（0 成功，1 失败）。"""
    root = Path(root).resolve()
    log(f"开始部署 ARTEX AdvLoop：{root}")
    try:
        create_venv(root, log)
        if install:
            install_dependencies(root, dev=True, model=model, log=log)
        ensure_dirs(root)
        ensure_env_files(root, log)
        load_dotenv(root=root)
    except Exception as exc:  # noqa: BLE001 - 统一转为部署错误
        log(f"部署准备失败：{exc}")
        return 1

    items = check_config(root, check_wsl=True, check_ports=False)
    labels = {"ok": "OK", "warn": "WARN", "error": "ERROR"}
    for entry in items:
        log(f"[{labels[entry['level']]:5}] {entry['item']}: {entry['message']}")
    errors = sum(1 for entry in items if entry["level"] == "error")
    if errors:
        log(f"配置自检存在 {errors} 个错误，已中止部署。")
        return 1

    if build_labs:
        try:
            build_lab_images(root, proxy_port=proxy_port, log=log)
        except Exception as exc:  # noqa: BLE001
            log(f"部署失败：{exc}")
            return 1
    else:
        log("已跳过靶场镜像构建。")
    log("部署准备完成。")
    return 0
