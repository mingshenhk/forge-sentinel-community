#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""DeepSeek-compatible cloud LLM integration.

Cloud use is explicit opt-in. The default CLI provider is local, and
privacy_mode=local-only rejects cloud providers before any request is made.
"""

from __future__ import annotations

import os
from typing import Optional

from . import LlamaClient


DEEPSEEK_BASE_URL = "https://api.deepseek.com"
DEEPSEEK_MODEL = "deepseek-chat"
DEEPSEEK_API_KEY_ENV = "DEEPSEEK_API_KEY"


def get_deepseek_api_key() -> Optional[str]:
    """Get the DeepSeek API key from the environment."""
    return os.environ.get(DEEPSEEK_API_KEY_ENV)


def create_deepseek_client(
    api_key: Optional[str] = None,
    model: str = DEEPSEEK_MODEL,
    base_url: str = DEEPSEEK_BASE_URL,
) -> LlamaClient:
    """Create an OpenAI-compatible client for DeepSeek."""
    key = api_key or get_deepseek_api_key()
    if not key:
        raise ValueError(
            "DeepSeek API key not provided. Set DEEPSEEK_API_KEY or pass api_key."
        )
    return LlamaClient(
        host="api.deepseek.com",
        port=443,
        api_key=key,
        base_url=base_url,
        model=model,
    )


def check_deepseek_available() -> bool:
    """Return True when DEEPSEEK_API_KEY is set and a small request succeeds."""
    key = get_deepseek_api_key()
    if not key:
        return False
    try:
        client = create_deepseek_client()
        resp = client.chat(messages=[{"role": "user", "content": "Hello"}], max_tokens=10)
        return bool(resp.strip())
    except Exception:
        return False
