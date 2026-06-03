#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Base LLM client interface for ForgeSentinel Community.

Supports both local (llama-server) and cloud (DeepSeek API) backends.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from .. import utils as ut


class LlamaClient:
    """Base LLM client that communicates with an OpenAI-compatible API.

    Can target either a local llama-server or a cloud API like DeepSeek.
    """

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 8080,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
        model: str = "default",
    ):
        self.host = host
        self.port = port
        self.api_key = api_key
        self.model = model
        if base_url:
            self.base_url = base_url.rstrip("/")
        else:
            self.base_url = f"http://{host}:{port}"

    def chat(
        self,
        messages: List[Dict[str, str]],
        max_tokens: int = 2048,
        temperature: float = 0.0,
        top_p: float = 0.8,
    ) -> str:
        """Send a chat completion request and return the response text."""
        url = f"{self.base_url}/v1/chat/completions"
        payload: Dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "max_tokens": max_tokens,
            "temperature": temperature,
            "top_p": top_p,
            "stream": False,
        }
        headers = {}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        try:
            resp = ut.http_json(url, method="POST", payload=payload, headers=headers)
            choices = resp.get("choices", [])
            if choices:
                return choices[0].get("message", {}).get("content", "")
            return ""
        except Exception as ex:
            raise RuntimeError(f"LLM chat request failed: {ex}") from ex
