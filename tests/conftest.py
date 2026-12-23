"""Pytest bootstrap allowing direct testing of Openix core modules without full HA install."""

from __future__ import annotations

import sys
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OPENIX_DIR = ROOT / "custom_components" / "openix"

# Stub minimal homeassistant.components.http / homeassistant.core for provisioning.py import
if "homeassistant" not in sys.modules:
    ha = types.ModuleType("homeassistant")
    ha_comp = types.ModuleType("homeassistant.components")
    ha_http = types.ModuleType("homeassistant.components.http")
    ha_core = types.ModuleType("homeassistant.core")

    class HomeAssistantView:  # noqa: D101
        pass

    class HomeAssistant:  # noqa: D101
        pass

    ha_http.HomeAssistantView = HomeAssistantView
    ha_core.HomeAssistant = HomeAssistant
    sys.modules["homeassistant"] = ha
    sys.modules["homeassistant.components"] = ha_comp
    sys.modules["homeassistant.components.http"] = ha_http
    sys.modules["homeassistant.core"] = ha_core

# Load `openix` package without executing HA-only __init__.py
if "openix" not in sys.modules:
    pkg = types.ModuleType("openix")
    pkg.__path__ = [str(OPENIX_DIR)]
    pkg.__package__ = "openix"
    sys.modules["openix"] = pkg
