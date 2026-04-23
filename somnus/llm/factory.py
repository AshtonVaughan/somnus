"""LLM factory: pick a backend from env or explicit args."""
from __future__ import annotations

import os

from somnus.llm.base import LLMClient
from somnus.llm.ollama import OllamaClient
from somnus.llm.openai_compat import OpenAICompatClient


def build_client(
    provider: str | None = None,
    model: str | None = None,
    host: str | None = None,
) -> LLMClient:
    """
    provider:
      "ollama"      -> OllamaClient (default)
      "openai"      -> OpenAICompatClient (llama.cpp/vLLM/LM Studio)
    """
    provider = (provider or os.environ.get("SOMNUS_LLM", "ollama")).lower()
    if provider == "ollama":
        return OllamaClient(
            model=model or os.environ.get("SOMNUS_OLLAMA_MODEL", "qwen3:8b"),
            host=host,
        )
    if provider in ("openai", "openai_compat", "llamacpp", "vllm", "lmstudio"):
        return OpenAICompatClient(
            model=model,
            base_url=host,
        )
    raise ValueError(f"unknown provider: {provider}")
