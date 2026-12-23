"""Nothing the integration imports from Home Assistant may be on its way out."""

from __future__ import annotations

import ast
import importlib
from pathlib import Path

from homeassistant.const import UnitOfDensity, UnitOfRatio

from custom_components.openix import sensor

COMPONENT = Path(sensor.__file__).parent


def _homeassistant_imports() -> list[tuple[str, str, str]]:
    """Every `from homeassistant... import name` in the integration: (file, module, name)."""
    found = []
    for path in sorted(COMPONENT.glob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.ImportFrom) and (node.module or "").startswith("homeassistant"):
                found += [(path.name, node.module, alias.name) for alias in node.names]
    return found


def test_the_integration_imports_nothing_home_assistant_has_marked_deprecated() -> None:
    # Home Assistant keeps a constant it is about to remove as `_DEPRECATED_<NAME>` in the same
    # module and warns in the log every time an integration loads it; some releases later the
    # import fails and the integration no longer starts.
    imports = _homeassistant_imports()
    assert len(imports) > 20  # the scan found the integration's imports
    deprecated = [
        f"{file}: {module}.{name}"
        for file, module, name in imports
        if hasattr(importlib.import_module(module), f"_DEPRECATED_{name}")
    ]
    assert deprecated == []


def test_the_air_sensors_keep_the_units_their_history_was_recorded_in() -> None:
    # A changed unit would split the long-term statistics of every installed purifier
    units = {d.key: d.native_unit_of_measurement for d in sensor.SENSOR_DESCRIPTIONS}
    for key in ("pm1", "pm25", "pm10"):
        assert units[key] == UnitOfDensity.MICROGRAMS_PER_CUBIC_METER == "\u03bcg/m\u00b3", key
    assert units["co2"] == UnitOfRatio.PARTS_PER_MILLION == "ppm"
