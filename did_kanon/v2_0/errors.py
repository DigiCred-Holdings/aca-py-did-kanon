from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from typing import Any, Optional

from eth_abi.abi import decode as abi_decode
from eth_utils.crypto import keccak

from did_kanon.v2_0.contracts.abis import CONTRACT_NAMES, load_abi

_ERROR_STRING_SELECTOR = bytes.fromhex("08c379a0")
_PANIC_SELECTOR = bytes.fromhex("4e487b71")


class KanonError(Exception):
    code: str = "internalError"

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


class KanonInvalidId(KanonError):
    def __init__(self, message: str, code: str = "invalidDid") -> None:
        super().__init__(message)
        self.code = code


class KanonNotFound(KanonError):
    code = "notFound"


class KanonInternalError(KanonError):
    code = "internalError"


class KanonTxUnconfirmed(KanonInternalError):
    """A transaction was sent but its receipt could not be confirmed, so it may be on chain."""

    def __init__(self, message: str, tx_hash: str) -> None:
        super().__init__(message)
        self.tx_hash = tx_hash


class KanonWriteRejected(KanonError):
    """A write the client refused to send, before touching the chain."""

    code = "writeRejected"


class KanonPqUnavailable(KanonError):
    code = "pqUnavailable"


@dataclass(frozen=True)
class ContractRevert:
    name: str
    args: tuple[Any, ...]

    def describe(self) -> str:
        rendered = ", ".join("0x" + a.hex() if isinstance(a, bytes) else str(a) for a in self.args)
        return f"{self.name}({rendered})"


class KanonContractError(KanonError):
    code = "contractRevert"

    def __init__(
        self, revert: Optional[ContractRevert], message: Optional[str] = None, data: Optional[str] = None
    ) -> None:
        super().__init__(message or (revert.describe() if revert else "transaction reverted"))
        self.revert = revert
        self.data = data

    @property
    def error_name(self) -> Optional[str]:
        return self.revert.name if self.revert else None


def _canonical_type(param: dict[str, Any]) -> str:
    t: str = param["type"]
    if t.startswith("tuple"):
        inner = ",".join(_canonical_type(c) for c in param.get("components", []))
        return f"({inner}){t[len('tuple'):]}"
    return t


@lru_cache(maxsize=1)
def _error_selectors() -> dict[bytes, tuple[str, list[str]]]:
    out: dict[bytes, tuple[str, list[str]]] = {}
    for contract in CONTRACT_NAMES:
        for entry in load_abi(contract):
            if entry.get("type") != "error":
                continue
            types = [_canonical_type(p) for p in entry.get("inputs", [])]
            signature = f"{entry['name']}({','.join(types)})"
            out[keccak(text=signature)[:4]] = (entry["name"], types)
    return out


def decode_revert(data: bytes | str | None) -> Optional[ContractRevert]:
    if data is None:
        return None
    raw = bytes.fromhex(data[2:] if data.startswith("0x") else data) if isinstance(data, str) else data
    if len(raw) < 4:
        return None
    selector, body = raw[:4], raw[4:]
    if selector == _ERROR_STRING_SELECTOR:
        return ContractRevert("Error", tuple(abi_decode(["string"], body)))
    if selector == _PANIC_SELECTOR:
        return ContractRevert("Panic", tuple(abi_decode(["uint256"], body)))
    known = _error_selectors().get(selector)
    if known is None:
        return ContractRevert("UnknownError", (raw,))
    name, types = known
    try:
        return ContractRevert(name, tuple(abi_decode(types, body)))
    except Exception:
        return ContractRevert(name, ())


_STATUS_FOR_REVERT: dict[str, int] = {
    "NotOrgMember": 403,
    "NotOrgAdmin": 403,
    "NotAuthorized": 403,
    "AccessControlUnauthorizedAccount": 403,
    "OrgNotApproved": 409,
    "MissingCapability": 403,
    "SchemaNotApproved": 409,
    "GrantNotApproved": 403,
    "CredDefNotApproved": 409,
    "DidNotApproved": 409,
    "NotRevocable": 409,
    "DuplicateLeaf": 409,
    "IndexOutOfRange": 400,
    "RegistryFull": 409,
    "DidNotActive": 409,
    "OrgClosed": 409,
    "IssuerRevoked": 409,
    "EnforcedPause": 503,
    "OrgNotFound": 404,
    "DidNotFound": 404,
    "SchemaNotFound": 404,
    "CredDefNotFound": 404,
    "InviteNotFound": 404,
    "MemberNotFound": 404,
    "VdrNotFound": 404,
    "DidExists": 409,
    "OrgExists": 409,
    "SchemaExists": 409,
    "CredDefExists": 409,
    "MemberExists": 409,
    "AccountInAnotherOrg": 409,
    "NotPendingAdmin": 403,
    "NoPendingAdmin": 404,
    "PreRotationActive": 409,
    "NextAdminAlreadyCommitted": 409,
    "GovernanceOrgNoPreRotation": 403,
}


def http_status_for(err: KanonError) -> int:
    if isinstance(err, KanonContractError):
        return _STATUS_FOR_REVERT.get(err.error_name or "", 400)
    if isinstance(err, KanonInvalidId):
        return 400
    if isinstance(err, KanonNotFound):
        return 404
    if isinstance(err, KanonWriteRejected):
        return 400
    if isinstance(err, KanonPqUnavailable):
        return 501
    return 502
