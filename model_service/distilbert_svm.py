"""DistilBERT [CLS] 特征提取 + scikit-learn SVM 分类器推理后端。

整体流程：对每个候选请求片段做与训练一致的小写化/去空白规范化，送入冻结的
DistilBERT 编码器取首词元（[CLS]）的 768 维向量，再用已训练好的 SVC 模型
预测 SQL 注入（标签 1）的概率；服务对一批候选取最高分作为最终判定。
"""

from __future__ import annotations

import pickle
import threading
from pathlib import Path

import numpy as np
import torch
from sklearn.svm import SVC
from transformers import DistilBertModel, DistilBertTokenizerFast

# 分批提取特征，限制一次送入编码器的文本数量。
EMBED_BATCH_SIZE = 16


class DistilBertSVM:
    """加载单个 DistilBERT+SVM 模型产物并对规范化后的候选片段打分。

    ``model_path`` 指向一个通过 pickle 保存的 ``sklearn.svm.SVC`` 模型；
    特征来自冻结 DistilBERT 编码器输出的 768 维 ``[CLS]`` 向量，与训练管线
    （``text.lower().strip()``）保持一致。

    线程安全：tokenizer/encoder/SVC 共享实例通过锁串行推理，避免并发调用
    底层库时出现竞态。
    """

    def __init__(self, model_path: Path, *, model_version: str,
                 encoder_name: str = "distilbert-base-uncased", torch_threads: int = 4):
        """加载并校验模型、初始化编码器，并进行一次预热推理。

        参数:
            model_path: pickle 格式的 SVM 产物路径。
            model_version: 模型版本号（必填），随健康检查和检测结果返回。
            encoder_name: HuggingFace 上的 DistilBERT 编码器名称。
            torch_threads: PyTorch CPU 推理线程数（至少为 1）。

        异常:
            FileNotFoundError: 模型文件不存在。
            ValueError: 版本为空、特征维数不匹配、缺少正类标签或编码器维度不为 768。
            TypeError: 反序列化对象不是 ``SVC``。
            pickle/transformers 相关异常: 模型文件损坏或编码器加载失败。
        """
        # 初始化时检查权重文件和版本信息，避免服务以不完整的配置启动。
        if not model_path.is_file():
            raise FileNotFoundError(f"SVM artifact not found: {model_path}")
        if not model_version:
            raise ValueError("model_version is required")

        # 反序列化后核对分类器类型及输入维数，确保与编码器输出一致。
        with model_path.open("rb") as handle:
            model = pickle.load(handle)
        if not isinstance(model, SVC):
            raise TypeError("expected a scikit-learn SVC artifact")
        if getattr(model, "n_features_in_", None) != 768:
            raise ValueError("SVM must accept 768-dimensional DistilBERT features")

        # 通过类别数组定位正类概率列，不假定其固定处于某一列。
        classes = [int(value) for value in model.classes_]
        if 1 not in classes:
            raise ValueError("training labels must use 1 for SQLi")

        # 至少使用一个计算线程，并根据设备可用性选择计算设备。
        torch.set_num_threads(max(1, int(torch_threads)))
        self.device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
        self.tokenizer = DistilBertTokenizerFast.from_pretrained(encoder_name)
        # eval() 关闭 dropout，保证推理结果可复现；模型整体移到目标设备。
        self.encoder = DistilBertModel.from_pretrained(encoder_name).to(self.device).eval()
        if self.encoder.config.hidden_size != 768:
            raise ValueError("DistilBERT encoder hidden size must be 768")

        self.model = model
        self.positive_index = classes.index(1)
        # 多个请求可能同时到达，使用锁串行访问共享的推理对象。
        self.lock = threading.Lock()
        self.model_version = model_version
        self.encoder_name = encoder_name

        # 在报告就绪前预热分词器和编码器，提前触发首次计算所需的初始化。
        self._scores([""])

    def health(self) -> dict:
        """返回服务健康检查/自描述信息。

        返回:
            包含模型版本、编码器名称、特征维度与运行设备的字典；不包含敏感信息。
        """
        # 返回模型版本、编码器和运行设备等只读信息，供健康检查使用。
        return {
            "model_version": self.model_version,
            "encoder": self.encoder_name,
            "feature_dimensions": 768,
            "device": str(self.device),
        }

    def _scores(self, texts: list[str]) -> list[float]:
        """对一批文本计算 SQL 注入正类的预测概率。

        参数:
            texts: 已规范化的文本列表。

        返回:
            与输入顺序一一对应的浮点概率列表（每个值在 0~1 之间）。
        """
        # 按批处理文本，保持输出分数与输入顺序一致。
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
            # 推理阶段关闭梯度记录，减少额外内存开销。
            with torch.inference_mode():
                # last_hidden_state 形状为 [batch, seq, hidden]，取位置 0（[CLS]）。
                vectors = self.encoder(**encoded).last_hidden_state[:, 0, :]
            # 取首个词元的向量，转为分类器接收的浮点数组。
            features = vectors.cpu().numpy().astype(np.float32, copy=False)
            # 仅取正类（SQLi）对应的概率列。
            batch_scores = self.model.predict_proba(features)[:, self.positive_index]
            scores.extend(float(score) for score in batch_scores)
        return scores

    def detect(self, body: dict) -> dict:
        """对请求体中的候选片段进行 SQLi 检测。

        参数:
            body: 符合 ``http-v1`` 协议的请求体。候选列表位于
                ``request.candidates`` 或顶层 ``candidates``；每个候选是包含
                ``raw``、可选 ``location``/``name`` 的字典。阈值位于
                ``options.threshold``，默认 0.5。

        返回:
            符合协议的检测结果字典，包含 ``label``（sqli/benign）、``score``、
            ``hits``、``evidence`` 与 ``model_version``。当没有可评分的文本时
            返回 benign/0.0 的默认结果。

        异常:
            ValueError: 候选列表不是 list，或 threshold 不是 [0,1] 内的数值。
        """
        # 读取候选文本和阈值，先检查数据结构与数值范围。
        request = body.get("request") or {}
        candidates = request.get("candidates") or body.get("candidates") or []
        if not isinstance(candidates, list):
            raise ValueError("request.candidates must be a list")

        threshold = (body.get("options") or {}).get("threshold", 0.5)
        # bool 是 int 的子类，需显式排除，避免 True/False 被当成合法阈值。
        if isinstance(threshold, bool) or not isinstance(threshold, (int, float)) or not 0 <= threshold <= 1:
            raise ValueError("options.threshold must be between 0 and 1")

        # 保留有效文本及其原始位置，用于将评分关联回输入记录。
        inputs = []
        for index, candidate in enumerate(candidates):
            if not isinstance(candidate, dict):
                continue
            raw = candidate.get("raw")
            if not isinstance(raw, str):
                continue
            # 与训练时的文本规范化方式保持一致。
            text = raw.lower().strip()
            if text:
                inputs.append((index, candidate, text))

        # 没有可评分文本时返回约定的默认结果。
        if not inputs:
            return {
                "label": "benign",
                "score": 0.0,
                "hits": [],
                "evidence": {},
                "model_version": self.model_version,
            }

        # 在锁内执行推理，保护共享的 tokenizer/encoder/SVC。
        with self.lock:
            scores = self._scores([item[2] for item in inputs])
        # 选取最高分并按阈值生成判定，同时保留对应的来源信息。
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
                    # location/name 缺省时返回空字符串，保持响应结构稳定。
                    "location": candidate.get("location", ""),
                    "name": candidate.get("name", ""),
                    "score": round(score, 6),
                }
            },
            "model_version": self.model_version,
        }
