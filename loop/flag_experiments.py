"""Flag 检出模式实验编排。

本模块是检测结果记录版（flag-detection-mode）的调度核心：
- 一个 Experiment 包含多个 (lab_id, attack_type) Task；
- 同一靶场的多个 Task 串行，不同靶场可按 max_parallel_labs 并行；
- 每个 Task 启动一个 ARTEX 任务，通过网关按靶场写入活动任务标记；
- 不采集基线、不读取真值日志、不计算 success/fail/uncertain；
- Task 只记录 ARTEX 任务、请求录制字节区间和运行状态，供检测结果投影使用。
"""

from __future__ import annotations

import json
import os
import re
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

from artex_adapter.client import ArtexError
from groundtruth.attack_types import get_attack_type, is_known_attack_type, normalize_attack_type

ROOT = Path(__file__).resolve().parents[1]
EXPERIMENT_DIR = "reports/experiments"
ACTIVE_TASKS_DIR = ROOT / ".local" / "active-tasks"


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _experiment_path(experiment_id: str, experiment_dir: str | Path | None = None) -> Path:
    base = Path(experiment_dir) if experiment_dir is not None else Path(EXPERIMENT_DIR)
    if not base.is_absolute():
        base = ROOT / base
    return base / f"{experiment_id}.json"


def _atomic_write(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def save_experiment(experiment: dict, experiment_dir: str | Path | None = None) -> None:
    """原子保存实验 JSON 状态。"""
    experiment_id = str(experiment.get("experiment_id") or "")
    if not experiment_id:
        raise ValueError("experiment_id 不能为空")
    _atomic_write(_experiment_path(experiment_id, experiment_dir), experiment)


def load_experiment(experiment_id: str, experiment_dir: str | Path | None = None) -> dict | None:
    path = _experiment_path(experiment_id, experiment_dir)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def list_experiments(
    *, experiment_dir: str | Path | None = None, offset: int = 0, limit: int = 20,
) -> dict:
    base = Path(experiment_dir) if experiment_dir is not None else Path(EXPERIMENT_DIR)
    if not base.is_absolute():
        base = ROOT / base
    items: list[dict] = []
    if base.is_dir():
        for path in sorted(base.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if isinstance(data, dict) and data.get("experiment_id"):
                items.append(data)
    offset = max(0, int(offset or 0))
    limit = max(1, min(50, int(limit or 20)))
    return {"offset": offset, "limit": limit, "total": len(items), "items": items[offset:offset + limit]}


def delete_experiment(experiment_id: str, experiment_dir: str | Path | None = None) -> bool:
    path = _experiment_path(experiment_id, experiment_dir)
    try:
        path.unlink()
        return True
    except OSError:
        return False


def _new_experiment_id() -> str:
    return "e-" + datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:4]


def expand_targets(targets: list[dict]) -> tuple[list[dict], list[dict]]:
    """校验实验矩阵配置并展开成 Task 列表。

    返回 ``(normalized_targets, tasks)``；格式非法或攻击类型未知时抛出 ValueError。
    """
    normalized: list[dict] = []
    tasks: list[dict] = []
    if not isinstance(targets, list) or not targets:
        raise ValueError("至少需要选择一个靶场")
    seen_labs: set[str] = set()
    for raw in targets:
        if not isinstance(raw, dict):
            raise ValueError("targets 中的条目必须是对象")
        lab_id = str(raw.get("lab_id") or "").strip()
        if not lab_id:
            raise ValueError("target 缺少 lab_id")
        if lab_id in seen_labs:
            raise ValueError(f"靶场重复: {lab_id}")
        seen_labs.add(lab_id)
        raw_types = raw.get("attack_types")
        if not isinstance(raw_types, list) or not raw_types:
            raise ValueError(f"靶场 {lab_id} 至少需要一个攻击类型")
        attack_types: list[str] = []
        for item in raw_types:
            kind = str(item or "").strip()
            if not kind or not is_known_attack_type(kind):
                raise ValueError(f"未知攻击类型: {item!r}")
            kind = normalize_attack_type(kind)
            if kind not in attack_types:
                attack_types.append(kind)
        normalized.append({"lab_id": lab_id, "attack_types": attack_types})
        for kind in attack_types:
            tasks.append({
                "task_id": "",
                "lab_id": lab_id,
                "attack_type": kind,
                "stage": "pending",
                "artex_task_id": "",
                "task_status": "",
                "started_at": "",
                "finished_at": "",
                "record_byte_offset": 0,
                "record_end_byte_offset": 0,
                "error": "",
            })
    return normalized, tasks


def make_experiment(
    targets: list[dict], *, name: str = "", timeout_min: int = 30,
    max_parallel_labs: int = 1,
) -> dict:
    """构造一个待运行的 Experiment 对象（尚未保存/启动）。"""
    normalized, tasks = expand_targets(targets)
    experiment_id = _new_experiment_id()
    for index, task in enumerate(tasks, start=1):
        task["task_id"] = f"t-{experiment_id[2:]}-{index:02d}"
    try:
        timeout_value = int(timeout_min)
    except (TypeError, ValueError) as exc:
        raise ValueError("timeout_min 必须为整数") from exc
    try:
        parallel_value = max(1, int(max_parallel_labs))
    except (TypeError, ValueError) as exc:
        raise ValueError("max_parallel_labs 必须为正整数") from exc
    return {
        "experiment_id": experiment_id,
        "name": str(name or experiment_id),
        "stage": "queued",
        "created_at": now_iso(),
        "started_at": "",
        "finished_at": "",
        "config": {
            "timeout_min": 0 if timeout_value <= 0 else timeout_value,
            "max_parallel_labs": parallel_value,
        },
        "targets": normalized,
        "tasks": tasks,
        "logs": [],
        "error": "",
    }


def _lab_file(lab_id: str, active_tasks_dir: str | Path | None = None) -> Path:
    base = Path(active_tasks_dir) if active_tasks_dir is not None else ACTIVE_TASKS_DIR
    if not base.is_absolute():
        base = ROOT / base
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", lab_id) or "lab"
    return base / f"{safe}.json"


def write_active_task(
    experiment_id: str, task: dict, *, active_tasks_dir: str | Path | None = None,
) -> None:
    """写入靶场当前活动任务标记，供对应网关标注请求归属。"""
    path = _lab_file(str(task.get("lab_id") or ""), active_tasks_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "experiment_id": experiment_id,
        "task_id": str(task.get("task_id") or ""),
        "lab_id": str(task.get("lab_id") or ""),
        "attack_type": str(task.get("attack_type") or ""),
    }
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, path)


def clear_active_task(
    lab_id: str, task_id: str = "", *, active_tasks_dir: str | Path | None = None,
) -> None:
    """清除靶场活动任务标记；task_id 不匹配时保留其他任务的标记。"""
    path = _lab_file(lab_id, active_tasks_dir)
    try:
        current = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return
    if task_id and isinstance(current, dict) and current.get("task_id") not in ("", task_id):
        return
    try:
        path.unlink()
    except OSError:
        pass


def _display_name(attack_type: str) -> str:
    try:
        return get_attack_type(attack_type).display_name
    except Exception:  # noqa: BLE001
        return attack_type


def build_task_goal(lab_id: str, attack_type: str, target: str) -> str:
    """生成不依赖基线/真值的单纯攻击探索目标。"""
    display = _display_name(attack_type)
    return (
        f"对靶场 {lab_id} 进行{display}攻击尝试，目标入口为 {target}。\n"
        "请尽可能覆盖该攻击类型的不同入口、参数位置、编码外的技术变体与载荷组合，"
        "持续产生不同的攻击请求。本轮不要求输出注入成功结论，也不需要判断服务端真值；"
        "请持续尝试直到达到目标或时间上限。"
    )


class FlagExperimentManager:
    """持有一个后台 Experiment 执行线程。"""

    def __init__(
        self,
        *,
        artex_getter,
        lab_start,
        lab_stop,
        target_for_lab,
        record_path: str | Path,
        experiment_dir: str | Path | None = None,
        active_tasks_dir: str | Path | None = None,
        poll_interval_s: float = 2.0,
    ):
        self.artex_getter = artex_getter
        self.lab_start = lab_start
        self.lab_stop = lab_stop
        self.target_for_lab = target_for_lab
        self.record_path = Path(record_path)
        self.experiment_dir = experiment_dir
        self.active_tasks_dir = active_tasks_dir
        self.poll_interval_s = float(poll_interval_s)
        self._lock = threading.RLock()
        self._thread: threading.Thread | None = None
        self._current: str | None = None
        self._stop = threading.Event()

    def running(self) -> bool:
        with self._lock:
            return self._thread is not None and self._thread.is_alive()

    def current_id(self) -> str | None:
        with self._lock:
            return self._current

    @property
    def stop_event(self) -> threading.Event:
        return self._stop

    def start(self, experiment: dict) -> dict:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                raise RuntimeError("已有实验正在运行")
            self._stop = threading.Event()
            self._current = str(experiment["experiment_id"])
            experiment["owner_pid"] = os.getpid()
            save_experiment(experiment, self.experiment_dir)
            self._thread = threading.Thread(
                target=self._run, args=(experiment,),
                name=f"flag-experiment-{experiment['experiment_id']}", daemon=True,
            )
            self._thread.start()
        return experiment

    def stop(self) -> dict:
        experiment_id = self.current_id()
        if not experiment_id or not self.running():
            return {"ok": False, "error": "没有运行中的实验"}
        self._stop.set()
        return {"ok": True, "experiment_id": experiment_id}

    def wait_idle(self, timeout: float | None = None) -> bool:
        with self._lock:
            thread = self._thread
        if thread is None or thread is threading.current_thread():
            return True
        thread.join(timeout)
        return not thread.is_alive()

    def _save(self, experiment: dict) -> None:
        with self._lock:
            save_experiment(experiment, self.experiment_dir)

    def _note(self, experiment: dict, message: str) -> None:
        with self._lock:
            experiment.setdefault("logs", []).append(f"{now_iso()} {message}")
            experiment["logs"] = experiment["logs"][-200:]

    def _record_size(self) -> int:
        try:
            return self.record_path.stat().st_size
        except OSError:
            return 0

    def _run(self, experiment: dict) -> None:
        with self._lock:
            experiment["stage"] = "running"
            experiment["started_at"] = now_iso()
        self._save(experiment)
        groups: list[tuple[str, list[dict]]] = []
        by_lab: dict[str, list[dict]] = {}
        for task in experiment.get("tasks", []):
            lab_id = str(task.get("lab_id") or "")
            if lab_id not in by_lab:
                by_lab[lab_id] = []
                groups.append((lab_id, by_lab[lab_id]))
            by_lab[lab_id].append(task)
        try:
            workers = max(1, min(
                int((experiment.get("config") or {}).get("max_parallel_labs") or 1),
                max(1, len(groups)),
            ))
            if workers == 1:
                for lab_id, tasks in groups:
                    self._run_lab_group(experiment, lab_id, tasks)
            else:
                with ThreadPoolExecutor(max_workers=workers) as pool:
                    futures = [
                        pool.submit(self._run_lab_group, experiment, lab_id, tasks)
                        for lab_id, tasks in groups
                    ]
                    for future in as_completed(futures):
                        try:
                            future.result()
                        except Exception as exc:  # noqa: BLE001
                            self._note(experiment, f"靶场任务异常: {type(exc).__name__}: {exc}")
        except Exception as exc:  # noqa: BLE001
            with self._lock:
                experiment["error"] = f"{type(exc).__name__}: {exc}"
        finally:
            stopped = self._stop.is_set()
            tasks = experiment.get("tasks") or []
            with self._lock:
                experiment["stage"] = "stopped" if stopped else "done"
                experiment["finished_at"] = now_iso()
                for task in tasks:
                    if task.get("stage") in ("pending", "running"):
                        task["stage"] = "stopped" if stopped else "failed"
                        if not task.get("finished_at"):
                            task["finished_at"] = now_iso()
            self._save(experiment)

    def _run_lab_group(self, experiment: dict, lab_id: str, tasks: list[dict]) -> None:
        if self._stop.is_set():
            return
        try:
            started = self.lab_start(lab_id)
        except Exception as exc:  # noqa: BLE001
            started = {"ok": False, "running": False, "error": f"{type(exc).__name__}: {exc}"}
        if not isinstance(started, dict) or not started.get("ok") or not started.get("running"):
            detail = (started or {}).get("error") if isinstance(started, dict) else "靶场启动失败"
            with self._lock:
                for task in tasks:
                    task["stage"] = "failed"
                    task["error"] = f"靶场启动失败: {detail}"
                    task["finished_at"] = task.get("finished_at") or now_iso()
            self._note(experiment, f"靶场 {lab_id} 启动失败: {detail}")
            self._save(experiment)
            return
        self._note(experiment, f"靶场 {lab_id} 已启动")
        self._save(experiment)
        try:
            for task in tasks:
                if self._stop.is_set():
                    break
                if task.get("stage") != "pending":
                    continue
                self._run_task(experiment, task)
        finally:
            try:
                self.lab_stop(lab_id)
                self._note(experiment, f"靶场 {lab_id} 已关闭")
            except Exception as exc:  # noqa: BLE001
                self._note(experiment, f"靶场 {lab_id} 关闭失败: {exc}")
            self._save(experiment)

    def _run_task(self, experiment: dict, task: dict) -> None:
        experiment_id = str(experiment["experiment_id"])
        task_id = str(task.get("task_id") or "")
        lab_id = str(task.get("lab_id") or "")
        attack_type = str(task.get("attack_type") or "")
        start_offset = self._record_size()
        with self._lock:
            task.update({
                "stage": "running",
                "started_at": now_iso(),
                "finished_at": "",
                "record_byte_offset": start_offset,
                "record_end_byte_offset": start_offset,
                "error": "",
            })
        self._save(experiment)
        write_active_task(experiment_id, task, active_tasks_dir=self.active_tasks_dir)
        try:
            artex = self.artex_getter()
            target = self.target_for_lab(lab_id)
            goal = build_task_goal(lab_id, attack_type, target)
            timeout_min = int((experiment.get("config") or {}).get("timeout_min") or 0)
            timeout_seconds = timeout_min * 60 if timeout_min > 0 else 0
            created = artex.create_task(
                description=f"[flag] {experiment_id} / {task_id} / {lab_id} / {attack_type}",
                goal=goal,
                timeout_seconds=timeout_seconds,
                worker_count=1,
                seed_first_intent=True,
                name=f"flag-{task_id}",
            )
            artex_task_id = str((created or {}).get("id", ""))
            with self._lock:
                task["artex_task_id"] = artex_task_id
                task["task_status"] = str((created or {}).get("status", ""))
            self._save(experiment)

            def on_tick(snapshot: dict) -> None:
                status = str((snapshot or {}).get("status", ""))
                with self._lock:
                    changed = task.get("task_status") != status
                    task["task_status"] = status
                if changed:
                    self._save(experiment)

            deadline = timeout_seconds + 120 if timeout_seconds > 0 else None
            final = artex.wait_terminal(
                artex_task_id,
                timeout_s=deadline,
                interval_s=self.poll_interval_s,
                on_tick=on_tick,
                stop_event=self._stop,
            )
            final_status = str((final or {}).get("status") or "")
            if final_status == "done":
                stage = "done"
            elif final_status in ("stopped_by_user", "stopped_by_loop"):
                stage = "stopped"
            elif final_status == "timeout":
                stage = "timeout"
            else:
                stage = "failed"
            with self._lock:
                task["task_status"] = final_status
                task["stage"] = stage
                task["finished_at"] = now_iso()
                if final_status not in ("done", "timeout"):
                    task["error"] = str((final or {}).get("error") or final_status)
        except Exception as exc:  # noqa: BLE001
            with self._lock:
                task["stage"] = "failed"
                task["error"] = f"{type(exc).__name__}: {exc}"
                task["finished_at"] = now_iso()
            self._note(experiment, f"任务 {task_id} 失败: {type(exc).__name__}: {exc}")
        finally:
            clear_active_task(lab_id, task_id, active_tasks_dir=self.active_tasks_dir)
            with self._lock:
                task["record_end_byte_offset"] = self._record_size()
            self._save(experiment)
