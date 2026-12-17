"""追加式（append-only）的本地人工复核决策记录。

设计约束：原始采集/归档文件（dataset/samples/<campaign_id>.jsonl）始终只读、
不被修改；复核面板里人工给出的每一条标签都单独追加写入 SQLite 日志文件
（versions/annotations/<campaign_id>.sqlite3），并通过指纹与归档版本号实现
乐观并发控制，避免后提交者覆盖先提交者的判断。

本模块与以下模块协作：
- dashboard/review.py：读取 ``decisions`` 与 ``revision``，把人工决策叠加到
  只读评审投影上；
- dashboard/server.py：在 ``POST /api/campaigns/{campaign_id}/annotations``
  中调用 ``append_decision`` 落盘人工标注；
- dashboard/export.py / 数据集冻结流程：按 request_id 导出带标签样本。
"""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path


class Conflict(ValueError):
    """并发或业务校验冲突。

    当待标注的请求 ID 不唯一、或归档/标注日志在读取之后又被更新（版本号不匹配）
    时抛出。继承自 ``ValueError``，调用方（HTTP 接口层）据此返回 409。
    """
    pass


def journal(path: Path) -> Path:
    """根据某轮实验归档文件路径推导出对应的标注日志 SQLite 路径。

    归档文件位于 ``dataset/samples/<campaign_id>.jsonl``，其 ``parent.parent``
    即项目根目录，日志统一放在 ``<root>/versions/annotations/<campaign_id>.sqlite3``。
    参数 ``path`` 为归档 JSONL 文件路径；返回日志文件 Path（不保证已存在）。
    """
    return path.parent.parent / "versions" / "annotations" / (path.stem + ".sqlite3")


def _stamp(path: Path) -> str:
    """生成文件“戳”，用于判断文件是否在两次读取之间发生变化。

    戳由 inode 编号、纳秒级修改时间与字节大小拼接而成：任一变化都会使版本号
    改变。文件不存在时返回固定的 ``"missing"``，表示归档尚未生成。
    """
    try:
        stat = path.stat()
    except FileNotFoundError:
        return "missing"
    return f"{stat.st_ino}-{stat.st_mtime_ns}-{stat.st_size}"


def revision(path: Path) -> str:
    """返回归档与标注日志联合的版本号（用于乐观并发控制与缓存键）。

    归档不存在时只返回 ``"missing"``；否则为 ``归档戳.日志戳`` 组合字符串。
    归档变更或新增一条标注都会改变该值，前端提交标注时需携带它。
    """
    archive = _stamp(path)
    return archive if archive == "missing" else archive + "." + _stamp(journal(path))


def fingerprint(sample: dict) -> str:
    """计算整条样本（含标签、预测、证据等全部字段）的稳定 SHA-256 指纹。

    使用 ``sort_keys=True`` 与紧凑分隔符保证同一内容在不同次序列化下哈希一致；
    ``ensure_ascii=False`` 保留原始 Unicode，与 JSON 内容语义对齐。该指纹用于把
    人工决策绑定到具体样本内容上（归档行重排或追加不会错位）。
    """
    content = json.dumps(sample, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return sha256(content.encode()).hexdigest()


def source_fingerprint(sample: dict) -> str:
    """只对请求源内容（request 与 payload）计算指纹，忽略 ID、标签、预测与证据。

    用于识别“同一请求内容”在不改变源信息时仅标注/证据变化的场景；当 request
    与 payload 都缺失时返回空字符串，表示无法生成源指纹。
    （原英文 docstring：Fingerprint request content without IDs, labels, predictions or evidence.）
    """
    material = {"request": sample.get("request") or {}, "payload": sample.get("payload") or {}}
    if not material["request"] and not material["payload"]:
        return ""
    content = json.dumps(material, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return sha256(content.encode()).hexdigest()


def decisions(path: Path) -> dict[str, list[dict]]:
    """读取某轮实验归档对应的全部人工复核决策，并按样本指纹分组。

    返回值：``{fingerprint: [event, ...]}``。SQL 按 ``seq DESC`` 排序，因此每个
    列表的首元素（``events[0]``）即该样本最新的一次决策；review.py 正是用
    ``events[0]`` 覆盖归档中的原始标签。日志文件不存在时返回空字典。
    使用 ``closing`` 确保只读连接在迭代后关闭；``sqlite3.Row`` 便于转 dict。
    注意：只取最新一条的用法要求按 seq 降序，因此不要随意改变排序。
    """
    file = journal(path)
    if not file.is_file():
        return {}
    events = {}
    with closing(sqlite3.connect(file)) as db:
        db.row_factory = sqlite3.Row
        for row in db.execute("SELECT * FROM decisions ORDER BY seq DESC"):
            event = dict(row)
            # 从事件字典中弹出 fingerprint 作为分组键，避免在每条事件里重复携带。
            events.setdefault(event.pop("fingerprint"), []).append(event)
    return events


def append_decision(path: Path, row: dict, expected: str, label: str, reviewer: str, reference: str) -> dict:
    """向标注日志追加一条人工复核决策（只追加，不修改历史记录）。

    参数：
    - ``path``：该轮实验的样本归档 JSONL 路径，用于定位日志与校验版本；
    - ``row``：来自评审投影的单行样本（至少含 ``identifiable``、
      ``_fingerprint``、``request_id``、``decision_seq``）；
    - ``expected``：调用方读取时持有的归档版本号（``revision(path)``）；
    - ``label``：人工判定标签，取值 ``benign`` 或 ``sqli``；
    - ``reviewer``：复核人标识；
    - ``reference``：复核依据编号（如外部工单/证据编号）。

    返回：包含 ``request_id``、``seq``（新日志序号）与 ``recorded_at`` 的字典。
    异常：请求标识不唯一或归档/标注已被更新时抛出 ``Conflict``；数据库繁忙或
    写入失败时可能抛出 ``sqlite3.Error``/``OSError``。
    """
    # 只有能唯一定位到归档行的请求才允许标注，防止重复 request_id 被错误关联。
    if not row["identifiable"]:
        raise Conflict("请求标识不唯一")
    # 乐观锁第一层：确认归档文件与标注日志在读取之后都没有变化。
    if revision(path) != expected:
        raise Conflict("归档或标注已有更新，请重新读取后复核")
    file = journal(path)
    file.parent.mkdir(parents=True, exist_ok=True)
    # ``closing`` 负责关闭连接，``with db`` 负责在异常时回滚事务。
    with closing(sqlite3.connect(file, timeout=5)) as db, db:
        # 立即获取写锁，保证并发提交时“读取上一条序号 + 插入”是原子的。
        db.execute("BEGIN IMMEDIATE")
        db.execute("""CREATE TABLE IF NOT EXISTS decisions (
            seq INTEGER PRIMARY KEY, fingerprint TEXT NOT NULL, request_id TEXT NOT NULL,
            label TEXT NOT NULL, reviewer TEXT NOT NULL, reference TEXT NOT NULL, recorded_at TEXT NOT NULL
        )""")
        # 乐观锁第二层：在写锁内再次核对该样本的决策序号与归档戳，防止在
        # 取得锁之前已有别的请求插入新决策或更新了归档。
        previous = db.execute("SELECT MAX(seq) FROM decisions WHERE fingerprint=?", (row["_fingerprint"],)).fetchone()[0]
        if (previous or 0) != row["decision_seq"] or _stamp(path) != expected.split(".")[0]:
            raise Conflict("请求已被更新，请重新读取后复核")
        # 以 UTC ISO-8601 记录时间，便于跨时区排序与审计。
        recorded = datetime.now(timezone.utc).isoformat()
        cursor = db.execute(
            "INSERT INTO decisions(fingerprint,request_id,label,reviewer,reference,recorded_at) VALUES(?,?,?,?,?,?)",
            (row["_fingerprint"], row["request_id"], label, reviewer, reference, recorded),
        )
        return {"request_id": row["request_id"], "seq": cursor.lastrowid, "recorded_at": recorded}
