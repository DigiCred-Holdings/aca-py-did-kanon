"""Copy the v2 contract ABIs from a compiled contracts checkout.

Usage: python scripts/copy_abis.py <contracts dir>
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

CONTRACTS: dict[str, str] = {
    "KanonResolverRegistry": "resolver",
    "KanonVdrInfo": "resolver",
    "KanonOrgRegistry": "registries",
    "KanonDidRegistry": "registries",
    "KanonSchemaRegistry": "registries",
    "KanonCredDefRegistry": "registries",
    "KanonRevocationRegistry": "registries",
}

OUT = Path(__file__).resolve().parent.parent / "did_kanon" / "v2_0" / "contracts" / "abi"


def main(contracts_dir: str) -> None:
    artifacts = Path(contracts_dir) / "artifacts" / "contracts" / "v2"
    OUT.mkdir(parents=True, exist_ok=True)
    for name, folder in CONTRACTS.items():
        artifact = artifacts / folder / f"{name}.sol" / f"{name}.json"
        abi = json.loads(artifact.read_text())["abi"]
        (OUT / f"{name}.json").write_text(json.dumps(abi, indent=1) + "\n")
        print(f"{name}: {len(abi)} entries")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: copy_abis.py <contracts dir>")
    main(sys.argv[1])
