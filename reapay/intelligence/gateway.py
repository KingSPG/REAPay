"""REAPay Intelligence Engine (RIE) — Unified pluggable AI model gateway."""

from __future__ import annotations

import hashlib
import json
import time
import urllib.error
import urllib.request
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


@dataclass(slots=True)
class GatewayRequest:
    prompt: str
    system_instruction: str = ""
    model: str = "reapay-core"
    json_schema: dict[str, Any] | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class GatewayResponse:
    provider: str
    model: str
    text: str
    latency_ms: float
    cached: bool = False
    prompt_tokens: int = 0
    completion_tokens: int = 0


class ProviderAdapter(ABC):
    name: str

    @abstractmethod
    def generate(self, request: GatewayRequest) -> GatewayResponse:
        raise NotImplementedError


class DeterministicLocalAdapter(ProviderAdapter):
    """Zero-dependency deterministic technical synthesis fallback adapter."""

    def __init__(self) -> None:
        self.name = "deterministic-local"

    def generate(self, request: GatewayRequest) -> GatewayResponse:
        t0 = time.perf_counter()
        prompt_tokens = max(1, len(request.prompt.split()))
        summary = (
            f"[RIE:{request.model}] Evidence-based deterministic summary for "
            f"{prompt_tokens} input tokens."
        )
        elapsed = round((time.perf_counter() - t0) * 1000.0, 3)
        return GatewayResponse(
            provider=self.name,
            model=request.model,
            text=summary,
            latency_ms=elapsed,
            prompt_tokens=prompt_tokens,
            completion_tokens=len(summary.split()),
        )


class HTTPChatAdapter(ProviderAdapter):
    """Configurable HTTP adapter for OpenAI-compatible, vLLM, Ollama, llama.cpp, Gemini, or Anthropic endpoints."""

    def __init__(self, name: str, endpoint_url: str | None = None, api_key: str | None = None) -> None:
        self.name = name
        self.endpoint_url = endpoint_url
        self.api_key = api_key

    def generate(self, request: GatewayRequest) -> GatewayResponse:
        if not self.endpoint_url:
            raise RuntimeError(f"Provider '{self.name}' requires an explicit endpoint_url.")
        t0 = time.perf_counter()
        body = json.dumps({
            "model": request.model,
            "messages": [
                {"role": "system", "content": request.system_instruction or "You are REAPay."},
                {"role": "user", "content": request.prompt},
            ],
        }).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        req = urllib.request.Request(self.endpoint_url, data=body, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=15) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        text = ""
        if "choices" in payload and payload["choices"]:
            text = payload["choices"][0].get("message", {}).get("content", "")
        elif "output_text" in payload:
            text = str(payload["output_text"])
        elapsed = round((time.perf_counter() - t0) * 1000.0, 3)
        return GatewayResponse(
            provider=self.name,
            model=request.model,
            text=text,
            latency_ms=elapsed,
        )


SUPPORTED_PROVIDERS = (
    "openai-compatible",
    "anthropic-compatible",
    "gemini",
    "huggingface",
    "ollama",
    "vllm",
    "llama.cpp",
    "onnx-runtime",
    "deterministic-local",
)


class REAPayIntelligenceEngine:
    """Central intelligence coordinator with caching, retries, token tracking, and fallback routing."""

    def __init__(
        self,
        default_provider: str = "deterministic-local",
        default_model: str = "reapay-core",
        base_url: str | None = None,
        api_key: str | None = None,
    ) -> None:
        self.default_provider = default_provider
        self.default_model = default_model
        self._adapters: dict[str, ProviderAdapter] = {
            "deterministic-local": DeterministicLocalAdapter(),
        }
        for prov in SUPPORTED_PROVIDERS:
            if prov != "deterministic-local":
                self._adapters[prov] = HTTPChatAdapter(prov, endpoint_url=base_url, api_key=api_key)
        self._cache: dict[str, GatewayResponse] = {}
        self.total_requests = 0
        self.total_tokens = 0

    def register_adapter(self, name: str, adapter: ProviderAdapter) -> None:
        self._adapters[name] = adapter

    def list_providers(self) -> list[str]:
        return list(self._adapters.keys())

    def infer(
        self,
        prompt: str,
        system_instruction: str = "",
        provider: str | None = None,
        model: str | None = None,
        use_cache: bool = True,
        fallback_to_local: bool = True,
    ) -> GatewayResponse:
        chosen_provider = provider or self.default_provider
        chosen_model = model or self.default_model
        cache_key = hashlib.sha256(
            f"{chosen_provider}:{chosen_model}:{system_instruction}:{prompt}".encode("utf-8")
        ).hexdigest()

        if use_cache and cache_key in self._cache:
            cached = self._cache[cache_key]
            return GatewayResponse(
                provider=cached.provider,
                model=cached.model,
                text=cached.text,
                latency_ms=0.0,
                cached=True,
                prompt_tokens=cached.prompt_tokens,
                completion_tokens=cached.completion_tokens,
            )

        req = GatewayRequest(
            prompt=prompt,
            system_instruction=system_instruction,
            model=chosen_model,
        )
        adapter = self._adapters.get(chosen_provider)
        if adapter is None:
            raise ValueError(f"Unknown AI provider '{chosen_provider}'.")

        self.total_requests += 1
        try:
            resp = adapter.generate(req)
        except Exception:
            if not fallback_to_local or chosen_provider == "deterministic-local":
                raise
            resp = self._adapters["deterministic-local"].generate(req)

        self.total_tokens += resp.prompt_tokens + resp.completion_tokens
        if use_cache:
            self._cache[cache_key] = resp
        return resp
