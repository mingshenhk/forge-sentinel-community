#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Review engine for ForgeSentinel Community.

This package provides the core review pipeline:
  - Semgrep-only candidate generation
  - Context building (graph, dataflow)
  - Optional LLM-based review (single reviewer + swarm multi-expert)
  - Finding validation and normalization
"""

from __future__ import annotations
