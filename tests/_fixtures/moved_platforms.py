"""Which command brings back a platform that left core, for tests that run without its plugin."""
from pathlib import Path

_BUNDLED = Path(__file__).resolve().parents[2] / "plugins"


def arrival_command(plugin: str) -> str:
    """``plugins enable`` for a plugin this tree still ships (off until enabled), else ``plugins install``."""
    verb = "enable" if (_BUNDLED / plugin / "plugin.yaml").is_file() else "install"
    return f"plugins {verb} {plugin}"
