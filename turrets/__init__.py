"""BASTIVANE(바스티베인) 포탑 모음. 등록 목록은 registry.json, 규약은 base.py."""
import importlib
import json
from pathlib import Path

REGISTRY = Path(__file__).resolve().parent / "registry.json"


def read_registry(path=REGISTRY):
    """[{name, title, module, actions}, ...]. 형식이 잘못되면 ValueError."""
    entries = json.loads(Path(path).read_text(encoding="utf-8"))["turrets"]
    names = set()
    for e in entries:
        if not all(isinstance(e.get(k), str) and e[k] for k in ("name", "title", "module")):
            raise ValueError("포탑 등록 항목에 name, title, module이 필요함")
        if not e["module"].isidentifier() or e["name"] in names:
            raise ValueError(f"포탑 이름이 잘못되었거나 중복됨: {e['name']}")
        if not isinstance(e.get("actions"), list) or not e["actions"]:
            raise ValueError(f"포탑이 감시할 actions가 필요함: {e['name']}")
        names.add(e["name"])
    return entries


def create(module, state=None):
    return importlib.import_module(f"turrets.{module}").TURRET(state)
