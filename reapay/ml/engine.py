"""Machine Learning similarity, clustering, and anomaly engine (reapay.ml)."""

from __future__ import annotations

import math
from collections import Counter


class MLEngine:
    """CPU-friendly feature vector cosine similarity and entropy anomaly scoring."""

    def byte_histogram(self, data: bytes) -> list[float]:
        if not data:
            return [0.0] * 16
        buckets = [0] * 16
        for b in data:
            buckets[b >> 4] += 1
        total = float(len(data))
        return [round(c / total, 6) for c in buckets]

    def cosine_similarity(self, vec_a: list[float], vec_b: list[float]) -> float:
        dot = sum(a * b for a, b in zip(vec_a, vec_b))
        mag_a = math.sqrt(sum(a * a for a in vec_a))
        mag_b = math.sqrt(sum(b * b for b in vec_b))
        if mag_a == 0.0 or mag_b == 0.0:
            return 0.0
        return round(dot / (mag_a * mag_b), 4)

    def binary_similarity(self, sample_a: bytes, sample_b: bytes) -> dict[str, object]:
        va = self.byte_histogram(sample_a)
        vb = self.byte_histogram(sample_b)
        score = self.cosine_similarity(va, vb)
        return {
            "prediction_type": "statistical-similarity",
            "similarity_score": score,
            "deterministic": False,
        }

    def anomaly_score(self, values: list[float]) -> dict[str, object]:
        if not values:
            return {"mean": 0.0, "stddev": 0.0, "anomalies": []}
        mean = sum(values) / len(values)
        var = sum((v - mean) ** 2 for v in values) / len(values)
        std = math.sqrt(var)
        anomalies = [
            {"index": i, "value": v}
            for i, v in enumerate(values)
            if std > 0 and abs(v - mean) > 2.0 * std
        ]
        return {"mean": round(mean, 4), "stddev": round(std, 4), "anomalies": anomalies}

    def token_frequency_profile(self, tokens: list[str]) -> dict[str, int]:
        return dict(Counter(tokens).most_common(20))
