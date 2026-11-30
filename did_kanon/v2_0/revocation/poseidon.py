"""circomlib Poseidon over BN254, ported from circomlibjs 0.1.7 poseidon_reference.js (via v1 zk/poseidon.py).

pypi Poseidon packages use other round constants and do not match the circuit.
"""

from __future__ import annotations

import json
from functools import lru_cache
from importlib import resources
from typing import Iterable

P = 21888242871839275222246405745257275088548364400416034343698204186575808495617

_N_ROUNDS_F = 8
_N_ROUNDS_P = (56, 57, 56, 60, 60, 63, 64, 63, 60, 66, 60, 65, 70, 60, 64, 68)


def _felt(value: str | int) -> int:
    if isinstance(value, int):
        return value % P
    return (int(value, 16) if value.lower().startswith("0x") else int(value)) % P


@lru_cache(maxsize=1)
def _constants() -> tuple[list[list[int]], list[list[list[int]]]]:
    text = resources.files("did_kanon.v2_0.revocation").joinpath("poseidon_constants.json").read_text()
    raw = json.loads(text)
    c = [[_felt(v) for v in row] for row in raw["C"]]
    m = [[[_felt(v) for v in r] for r in matrix] for matrix in raw["M"]]
    return c, m


def _pow5(x: int) -> int:
    x2 = x * x % P
    return x2 * x2 % P * x % P


def poseidon(inputs: Iterable[int]) -> int:
    values = [int(v) for v in inputs]
    n = len(values)
    if not 1 <= n <= len(_N_ROUNDS_P):
        raise ValueError(f"poseidon takes 1 to {len(_N_ROUNDS_P)} inputs, got {n}")
    if any(v < 0 or v >= P for v in values):
        raise ValueError("poseidon inputs must be field elements")
    t = n + 1
    n_rp = _N_ROUNDS_P[t - 2]
    all_c, all_m = _constants()
    c, m = all_c[t - 2], all_m[t - 2]
    state = [0, *values]
    half = _N_ROUNDS_F // 2
    for r in range(_N_ROUNDS_F + n_rp):
        base = r * t
        state = [(s + c[base + i]) % P for i, s in enumerate(state)]
        if r < half or r >= half + n_rp:
            state = [_pow5(s) for s in state]
        else:
            state[0] = _pow5(state[0])
        state = [sum(row[j] * state[j] for j in range(t)) % P for row in m]
    return state[0]
