#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Empty local heuristic registry for ForgeSentinel Community.

ForgeSentinel Community is Semgrep-only. The older regex/heuristic skill
engine was removed to reduce false positives and keep reports grounded in
Semgrep YAML rules. The small compatibility class below exists only so older
LLM-review and graph-context code can ask for rule metadata without crashing.
"""

from __future__ import annotations

from typing import List, Optional

from ..models import SecuritySkill


class SkillRegistry:
    """Compatibility registry with no local heuristic skills."""

    def __init__(self) -> None:
        self._skills: dict[str, SecuritySkill] = {}
        self._packs: dict[str, list[str]] = {}

    def all_skills(self) -> List[SecuritySkill]:
        return []

    def pack_names(self) -> List[str]:
        return []

    def skills_in_pack(self, pack: str) -> List[SecuritySkill]:
        return []

    def maybe_get(self, sid: str) -> Optional[SecuritySkill]:
        return None

    def get(self, sid: str) -> SecuritySkill:
        raise KeyError(f"Local heuristic skills were removed from Community: {sid}")

    def select_by_ids(self, ids) -> List[SecuritySkill]:
        return []

    def select_by_packs(self, packs) -> List[SecuritySkill]:
        return []
