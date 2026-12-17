"""AI Infrastructure, VRAM sizing, quantization, and model registry (reapay.ai_infrastructure)."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any


@dataclass(slots=True)
class ModelRegistryEntry:
    model_id: str
    architecture: str
    params_billion: float
    quantization: str
    recommended_runtime: str


class AIInfrastructureEngine:
    """Model registry, VRAM estimator, and serving compatibility checks."""

    BYTES_PER_PARAM = {
        "FP32": 4.0,
        "FP16": 2.0,
        "BF16": 2.0,
        "INT8": 1.0,
        "Q8_0": 1.05,
        "Q4_K_M": 0.58,
        "Q4_0": 0.55,
    }

    def __init__(self) -> None:
        self._registry: dict[str, ModelRegistryEntry] = {}

    def register(self, entry: ModelRegistryEntry) -> None:
        self._registry[entry.model_id] = entry

    def list_models(self) -> list[dict[str, Any]]:
        return [asdict(v) for v in self._registry.values()]

    def estimate_vram_gb(
        self,
        params_billion: float,
        quantization: str = "Q4_K_M",
        kv_overhead_factor: float = 1.2,
    ) -> float:
        bpp = self.BYTES_PER_PARAM.get(quantization.upper(), 2.0)
        raw_gb = params_billion * bpp
        return round(raw_gb * kv_overhead_factor, 2)
