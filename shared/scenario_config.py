"""Shared configuration loader for VulnForge Security Lab scenarios."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any


DEFAULT_CONFIG_PATH = Path(__file__).resolve().parent.parent / "config" / "scenarios.json"


class ScenarioConfig:
    """Loads and evaluates scenario activation rules from config/scenarios.json."""

    def __init__(self, config_path: str | Path | None = None, profile_override: str | None = None) -> None:
        env_path = os.environ.get("SCENARIOS_CONFIG_PATH")
        self.config_path = Path(config_path or env_path or DEFAULT_CONFIG_PATH)
        self.profile_override = profile_override or os.environ.get("LAB_PROFILE")
        self._data: dict[str, Any] = {}
        self.reload()

    def reload(self) -> None:
        """Reload configuration from disk."""
        with self.config_path.open("r", encoding="utf-8") as fh:
            self._data = json.load(fh)

    @property
    def lab_name(self) -> str:
        return str(self._data.get("lab_name", "VulnForge Security Lab"))

    @property
    def lab_mode(self) -> str:
        return str(self._data.get("lab_mode", "SIMULATED_AUTHORIZED_TESTING"))

    @property
    def active_profile(self) -> str:
        return self.profile_override or str(self._data.get("default_profile", "full"))

    def enabled_categories(self) -> dict[str, bool]:
        """Return effective category enablement combining profile and explicit flags."""
        base = dict(self._data.get("enabled_categories", {}))
        profiles = self._data.get("profiles", {})
        if self.active_profile in profiles:
            allowed = set(profiles[self.active_profile].get("categories", []))
            for cat in list(base.keys()):
                base[cat] = base[cat] and (cat in allowed)
        return base

    def is_enabled(self, scenario_id: str) -> bool:
        """Return True if both the scenario and its category are enabled."""
        scenarios = self._data.get("scenarios", {})
        scenario = scenarios.get(scenario_id)
        if not scenario or not scenario.get("enabled", False):
            return False
        cat = scenario.get("category")
        return bool(self.enabled_categories().get(cat, False))

    def get_scenario(self, scenario_id: str) -> dict[str, Any] | None:
        scenario = self._data.get("scenarios", {}).get(scenario_id)
        if not scenario:
            return None
        result = dict(scenario)
        result["effectively_enabled"] = self.is_enabled(scenario_id)
        return result

    def list_scenarios(self, only_enabled: bool = False) -> list[dict[str, Any]]:
        """List all configured scenarios with effective enablement state."""
        items: list[dict[str, Any]] = []
        for sid, raw in self._data.get("scenarios", {}).items():
            enabled = self.is_enabled(sid)
            if only_enabled and not enabled:
                continue
            item = dict(raw)
            item["effectively_enabled"] = enabled
            items.append(item)
        return items

    def summary(self) -> dict[str, Any]:
        all_items = self.list_scenarios(only_enabled=False)
        enabled_items = [item for item in all_items if item["effectively_enabled"]]
        return {
            "lab_name": self.lab_name,
            "lab_mode": self.lab_mode,
            "active_profile": self.active_profile,
            "enabled_categories": self.enabled_categories(),
            "total_scenarios": len(all_items),
            "enabled_scenarios": len(enabled_items),
        }
