#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Local llama-server manager for running LLM inference locally.

This module manages the local llama-server process:
  - Finding the llama-server binary and GGUF model files
  - Starting/stopping the server
  - Health checking
  - GPU detection and configuration
"""

from __future__ import annotations

import atexit
import os
import shutil
import subprocess
import time
from pathlib import Path
from typing import Optional

from .. import utils as ut


class LlamaServerManager:
    """Manages a local llama-server process for LLM inference.

    Handles server discovery, startup, health checks, and shutdown.
    Designed to work with GGUF quantized models (like Qwen3.5-4B).
    """

    def __init__(
        self,
        host: str,
        port: int,
        llama_server_path: Optional[Path] = None,
        model_path: Optional[Path] = None,
        context_size: int = 8192,
        gpu_layers: str = "auto",
        keep_server: bool = False,
    ):
        self.host = host
        self.port = port
        self.llama_server_path = llama_server_path or self.find_llama_server()
        self.model_path = model_path or self.find_model()
        self.context_size = context_size
        self.gpu_layers = gpu_layers
        self.keep_server = keep_server
        self.process: Optional[subprocess.Popen] = None
        self.started_by_us = False

    @staticmethod
    def find_llama_server() -> Path:
        """Find the llama-server binary in common locations."""
        bases = [Path.cwd(), ut.script_dir(), ut.script_dir().parent]
        env_root = os.environ.get("FORGE_SENTINEL_HOME")
        if env_root:
            bases.insert(0, Path(env_root))
        candidates = []
        for base in bases:
            candidates.extend([
                base / "bin" / "llama-server.exe",
                base / "bin" / "llama-server",
                base / "llama-server.exe",
                base / "llama-server",
            ])
        for p in candidates:
            if p.exists():
                return p
        found = shutil.which("llama-server")
        if found:
            return Path(found)
        raise FileNotFoundError(
            "Cannot find llama-server. "
            "Please place llama-server.exe in the bin/ directory "
            "next to the script, or install it in your PATH."
        )

    @staticmethod
    def find_model() -> Path:
        """Find a GGUF model file in the models/ directory."""
        bases = [Path.cwd(), ut.script_dir(), ut.script_dir().parent]
        env_root = os.environ.get("FORGE_SENTINEL_HOME")
        if env_root:
            bases.insert(0, Path(env_root))
        ggufs = []
        for base in bases:
            d = base / "models"
            if d.exists():
                ggufs.extend(sorted(d.glob("*.gguf")))
        if not ggufs:
            raise FileNotFoundError("Cannot find GGUF model in models/ directory. Set FORGE_SENTINEL_HOME or pass --model.")
        bad = [
            "vision", "mmproj", "clip", "projector",
            "encoder", "image", "vl", "embedding",
        ]
        ggufs = [
            p for p in ggufs
            if not any(x in p.name.lower() for x in bad)
        ]
        if not ggufs:
            raise FileNotFoundError(
                "No available GGUF model files in models/ "
                "(excluded vision/mmproj/embedding)."
            )
        model = ggufs[0]
        print(f"[model] Using model: {model.name}")
        return model

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def health_ok(self) -> bool:
        """Check if the llama-server is healthy."""
        try:
            ut.http_json(self.url + "/v1/models", timeout=3)
            return True
        except Exception:
            return False

    def start(self) -> None:
        """Start the llama-server process."""
        if self.health_ok():
            print(f"[model] Detected existing llama-server: {self.url}")
            return
        if ut.is_port_open(self.host, self.port):
            raise RuntimeError(
                f"Port {self.host}:{self.port} is occupied but /v1/models "
                f"is not available."
            )

        cmd = [
            str(self.llama_server_path),
            "-m", str(self.model_path),
            "--host", self.host,
            "--port", str(self.port),
            "-c", str(self.context_size),
            "-b", "512",
            "-ub", "128",
            "--temp", "0.0",
            "--top-p", "0.8",
        ]

        # Auto-detect GPU
        if self.gpu_layers == "auto":
            use_gpu = shutil.which("nvidia-smi") is not None
        else:
            use_gpu = self.gpu_layers not in ("cpu", "0", "none", "false")

        if use_gpu:
            cmd += ["-ngl", "99", "--flash-attn", "on"]

        log_root = os.environ.get("FORGE_SENTINEL_LOG_DIR")
        logs_dir = Path(log_root).expanduser() if log_root else (Path.cwd() / ".forge-sentinel" / "logs")
        logs_dir.mkdir(parents=True, exist_ok=True)
        log_file = (logs_dir / "llama-server.log").open("a", encoding="utf-8")

        flags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
        self.process = subprocess.Popen(
            cmd,
            stdout=log_file,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            creationflags=flags,
        )
        self.started_by_us = True

        # Wait for server to be ready (up to 90 seconds)
        deadline = time.time() + 90
        while time.time() < deadline:
            if self.process.poll() is not None:
                raise RuntimeError(
                    "llama-server exited prematurely. Check logs/llama-server.log"
                )
            if self.health_ok():
                print(
                    f"[model] llama-server ready: {self.url} "
                    f"model={self.model_path.name}"
                )
                atexit.register(self.stop)
                return
            time.sleep(1)

        self.stop()
        raise RuntimeError("llama-server health check timed out (90s).")

    def stop(self) -> None:
        """Stop the llama-server process."""
        if (
            self.keep_server
            or not self.process
            or self.process.poll() is not None
            or not self.started_by_us
        ):
            return
        try:
            self.process.terminate()
            time.sleep(1)
            if self.process.poll() is None:
                self.process.kill()
        except Exception:
            pass
