from __future__ import annotations

import json
from functools import lru_cache
from importlib import resources
from typing import Any

CONTRACT_NAMES: tuple[str, ...] = (
    "KanonResolverRegistry",
    "KanonVdrInfo",
    "KanonOrgRegistry",
    "KanonDidRegistry",
    "KanonSchemaRegistry",
    "KanonCredDefRegistry",
    "KanonRevocationRegistry",
)


@lru_cache(maxsize=None)
def load_abi(name: str) -> list[dict[str, Any]]:
    if name not in CONTRACT_NAMES:
        raise KeyError(f"unknown Kanon v2 contract: {name}")
    text = resources.files("did_kanon.v2_0.contracts").joinpath("abi", f"{name}.json").read_text()
    abi: list[dict[str, Any]] = json.loads(text)
    return abi
