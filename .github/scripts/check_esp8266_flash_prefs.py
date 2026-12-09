"""Guardrail against ESP8266 flash preferences shifting Captive Portal Wi-Fi credentials."""

from __future__ import annotations

import re
import subprocess
import sys
from typing import Any

import yaml

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*m")
_RAW_FLASH_PREF_RE = re.compile(r"\bmake_preference\s*(?:<[^>]*>)?\s*\([^)]*,\s*true\s*\)")


class _ESPHomeLoader(yaml.SafeLoader):
    """YAML SafeLoader that unwraps ESPHome custom tags (!lambda, !secret, etc.)."""


def _construct_unknown_tag(loader: _ESPHomeLoader, _tag_suffix: str, node: yaml.Node) -> Any:
    if isinstance(node, yaml.ScalarNode):
        return loader.construct_scalar(node)
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node)
    if isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node)
    return None


_ESPHomeLoader.add_multi_constructor("!", _construct_unknown_tag)


def load_resolved_config(path: str) -> dict[str, Any]:
    """Run `esphome config` on `path` and parse its resolved YAML output."""
    proc = subprocess.run(
        [sys.executable, "-m", "esphome", "config", path],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"esphome config failed for {path}:\n{proc.stderr.strip()}")
    cleaned = _ANSI_ESCAPE_RE.sub("", proc.stdout)
    parsed = yaml.load(cleaned, Loader=_ESPHomeLoader)
    if not isinstance(parsed, dict):
        raise RuntimeError(f"Unexpected esphome config output for {path}")
    return parsed


def _walk_config(node: Any, path: str, *, skip_storage: bool, errors: list[str]) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            key_str = str(key)
            child_path = f"{path}.{key_str}" if path else key_str
            child_skip_storage = skip_storage or (not path and key_str == "wifi")

            if (
                not child_skip_storage
                and key_str == "storage"
                and isinstance(value, str)
                and value.strip().lower() == "flash"
            ):
                errors.append(
                    f"{child_path} = 'flash' can shift WiFiComponent off flash_offset 0 (see #27)"
                )

            _walk_config(value, child_path, skip_storage=child_skip_storage, errors=errors)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _walk_config(item, f"{path}[{idx}]", skip_storage=skip_storage, errors=errors)
    elif isinstance(node, str) and _RAW_FLASH_PREF_RE.search(node):
        errors.append(
            f"{path}: raw flash make_preference(..., true) can shift WiFiComponent off flash_offset 0 (see #27)"
        )


def check_resolved_config(cfg: dict[str, Any]) -> list[str]:
    """Return guardrail violations for an ESP8266 Captive Portal config."""
    esp8266 = cfg.get("esp8266")
    wifi = cfg.get("wifi")
    if not isinstance(esp8266, dict) or not isinstance(wifi, dict):
        return []
    if wifi.get("ssid") or wifi.get("networks"):
        return []

    errors: list[str] = []
    if esp8266.get("restore_from_flash"):
        errors.append(
            "esp8266.restore_from_flash must be false on Captive Portal ESP8266 configs "
            "(shifts WiFiComponent off flash_offset 0; see #27)"
        )

    _walk_config(cfg, "", skip_storage=False, errors=errors)
    return errors


def main(argv: list[str]) -> int:
    if not argv:
        print("Usage: check_esp8266_flash_prefs.py <config.yaml> [...]", file=sys.stderr)
        return 2

    failed = False
    for path in argv:
        cfg = load_resolved_config(path)
        errors = check_resolved_config(cfg)
        if errors:
            failed = True
            print(f"FAIL: {path}")
            for err in errors:
                print(f"  - {err}")
        else:
            print(f"OK: {path}")

    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
