from __future__ import annotations

import logging
import os
import re
from dataclasses import dataclass, field
from typing import Any, Literal, Mapping, Optional
from urllib.parse import urlsplit, urlunsplit

from web3 import Web3

from did_kanon.v2_0.identifiers import build_org_did, is_uuid_v4, is_valid_vdr_name

LOGGER = logging.getLogger(__name__)

KeyBackend = Literal["env", "aws", "azure"]
Ver001Mode = Literal["reject", "warn"]

MAX_CACHE_TTL_SECONDS = 60

_LOOPBACK_HOSTS = ("localhost", "127.0.0.1", "::1")

_ADDRESS_RE = re.compile("0x[0-9a-fA-F]{40}")
_PRIVATE_KEY_RE = re.compile("(0x)?[0-9a-fA-F]{64}")
# The charset the genesis Ansible role asserts for rpc_write_token.
_WRITE_TOKEN_RE = re.compile("[A-Za-z0-9_-]{32,}")

_FORBIDDEN_SETTINGS = (
    "address_book",
    "addresses",
    "deployment",
    "registries",
    "org_registry",
    "did_registry",
    "schema_registry",
    "cred_def_registry",
    "revocation_registry",
    "vdr_info",
)
# A v1 deployment still sets these. v2 has no use for them.
_V1_ENV = ("KANON_ADDRESS_BOOK", "KANON_DEPLOYMENT_FILE", "KANON_REGISTRIES")
# Only the env key backend reads these. With a key store each tenant has its own key, and its org comes from the chain.
_SINGLE_TENANT_ENV = ("KANON_OPERATOR_KEY", "KANON_ORG_ID")


class KanonConfigError(ValueError):
    pass


@dataclass(frozen=True)
class KanonV2Config:
    chain_id: int
    rpc_urls: tuple[str, ...]
    resolver_registry: str
    vdr: str
    rpc_write_urls: tuple[str, ...] = ()
    rpc_write_token: Optional[str] = field(default=None, repr=False)
    org_id: Optional[str] = None
    operator_key: Optional[str] = field(default=None, repr=False)
    key_backend: KeyBackend = "env"
    key_prefix: Optional[str] = None
    aws_region: Optional[str] = None
    aws_endpoint: Optional[str] = None
    aws_access_key_id: Optional[str] = None
    aws_secret_access_key: Optional[str] = field(default=None, repr=False)
    vault_url: Optional[str] = None
    ver001: Ver001Mode = "reject"
    cache_ttl_seconds: int = MAX_CACHE_TTL_SECONDS
    tx_timeout_seconds: int = 120
    rpc_timeout_seconds: int = 10
    batch_interval_s: int = 5
    allow_insecure_rpc: bool = False
    pq_key: bool = False
    explorer_url: Optional[str] = None

    def __post_init__(self) -> None:
        if not isinstance(self.chain_id, int) or isinstance(self.chain_id, bool) or self.chain_id <= 0:
            raise KanonConfigError("chain_id must be a positive integer")
        if not self.rpc_urls:
            raise KanonConfigError("rpc_urls must list at least one RPC URL")
        explorer = (self.explorer_url,) if self.explorer_url else ()
        for name, urls in (
            ("rpc_urls", self.rpc_urls),
            ("rpc_write_urls", self.rpc_write_urls),
            ("explorer_url", explorer),
        ):
            for url in urls:
                parts = urlsplit(url)
                if parts.scheme not in ("http", "https") or not parts.hostname:
                    raise KanonConfigError(f"{name} entry is not an http(s) URL: {redact_url(url)}")
                if parts.scheme == "http" and not _is_loopback(parts.hostname) and not self.allow_insecure_rpc:
                    raise KanonConfigError(
                        f"{name} entry {redact_url(url)} is plain http to a non loopback host, use https "
                        "or set allow_insecure_rpc for a private network"
                    )
        if self.rpc_write_token is not None:
            if _WRITE_TOKEN_RE.fullmatch(self.rpc_write_token) is None:
                raise KanonConfigError("rpc_write_token must be at least 32 characters of A-Z, a-z, 0-9, _ and -")
            for url in self.write_urls:
                parts = urlsplit(url)
                if parts.scheme != "https" and not _is_loopback(parts.hostname):
                    raise KanonConfigError(f"rpc_write_token is never sent over plain http, {redact_url(url)} is not https")
        if _ADDRESS_RE.fullmatch(self.resolver_registry) is None:
            raise KanonConfigError("resolver_registry must be a 0x prefixed 20 byte address")
        digits = self.resolver_registry[2:]
        if digits not in (digits.lower(), digits.upper()) and not Web3.is_checksum_address(self.resolver_registry):
            raise KanonConfigError("resolver_registry has a wrong EIP-55 checksum, check it for a typo")
        if not is_valid_vdr_name(self.vdr):
            raise KanonConfigError(f"vdr is not a valid VDR name: {self.vdr!r}")
        if self.org_id is not None and not is_uuid_v4(self.org_id):
            raise KanonConfigError("org_id must be a lowercase RFC 9562 version 4 uuid")
        if self.operator_key is not None and _PRIVATE_KEY_RE.fullmatch(self.operator_key) is None:
            raise KanonConfigError("operator_key must be a 32 byte hex private key")
        if self.key_backend not in ("env", "aws", "azure"):
            raise KanonConfigError(f"unsupported key_backend: {self.key_backend!r}")
        if self.key_backend == "azure" and not self.vault_url:
            raise KanonConfigError("vault_url is required for the azure key backend")
        if self.key_backend != "env" and self.operator_key is not None:
            raise KanonConfigError("operator_key is only used by the env key backend")
        if self.ver001 not in ("reject", "warn"):
            raise KanonConfigError("ver001 must be 'reject' or 'warn'")
        if not 0 <= self.cache_ttl_seconds <= MAX_CACHE_TTL_SECONDS:
            raise KanonConfigError(f"cache_ttl_seconds must be between 0 and {MAX_CACHE_TTL_SECONDS}")
        if self.tx_timeout_seconds <= 0:
            raise KanonConfigError("tx_timeout_seconds must be positive")
        if self.rpc_timeout_seconds <= 0:
            raise KanonConfigError("rpc_timeout_seconds must be positive")
        if self.batch_interval_s <= 0:
            raise KanonConfigError("batch_interval_s must be positive")

    @property
    def read_only(self) -> bool:
        return self.key_backend == "env" and self.operator_key is None

    @property
    def write_urls(self) -> tuple[str, ...]:
        return self.rpc_write_urls or self.rpc_urls

    @property
    def org_did(self) -> Optional[str]:
        return build_org_did(self.vdr, self.org_id) if self.org_id else None

    def redacted(self) -> dict[str, Any]:
        return {
            "chain_id": self.chain_id,
            "rpc_urls": [redact_url(u) for u in self.rpc_urls],
            "rpc_write_urls": [redact_url(u) for u in self.rpc_write_urls],
            "rpc_write_token_set": self.rpc_write_token is not None,
            "resolver_registry": self.resolver_registry,
            "vdr": self.vdr,
            "org_id": self.org_id,
            "key_backend": self.key_backend,
            "read_only": self.read_only,
            "ver001": self.ver001,
            "allow_insecure_rpc": self.allow_insecure_rpc,
            "pq_key": self.pq_key,
            "explorer_url": redact_url(self.explorer_url) if self.explorer_url else None,
        }

    @property
    def insecure_rpc_urls(self) -> list[str]:
        urls = dict.fromkeys(self.rpc_urls + self.rpc_write_urls)
        return [redact_url(u) for u in urls if urlsplit(u).scheme == "http" and not _is_loopback(urlsplit(u).hostname)]

    @classmethod
    def from_settings(cls, settings: Mapping[str, Any]) -> "KanonV2Config":
        forbidden = [k for k in _FORBIDDEN_SETTINGS if k in settings]
        if forbidden:
            raise KanonConfigError(
                f"registry addresses are read from the resolver registry, remove: {', '.join(forbidden)}"
            )
        return cls(
            chain_id=_int(settings.get("chain_id"), "chain_id"),
            rpc_urls=_url_list(settings.get("rpc_urls")),
            rpc_write_urls=_url_list(settings.get("rpc_write_urls"), "rpc_write_urls", required=False),
            rpc_write_token=_optional_str(settings.get("rpc_write_token")),
            resolver_registry=_required_str(settings.get("resolver_registry"), "resolver_registry"),
            vdr=_required_str(settings.get("vdr"), "vdr"),
            org_id=_optional_str(settings.get("org_id")),
            operator_key=_optional_str(settings.get("operator_key")),
            key_backend=(_optional_str(settings.get("key_backend")) or "env").lower(),  # type: ignore[arg-type]
            key_prefix=_optional_str(settings.get("key_prefix")),
            aws_region=_optional_str(settings.get("aws_region")),
            aws_endpoint=_optional_str(settings.get("aws_endpoint")),
            aws_access_key_id=_optional_str(settings.get("aws_access_key_id")),
            aws_secret_access_key=_optional_str(settings.get("aws_secret_access_key")),
            vault_url=_optional_str(settings.get("vault_url")),
            ver001=(_optional_str(settings.get("ver001")) or "reject").lower(),  # type: ignore[arg-type]
            cache_ttl_seconds=_int(settings.get("cache_ttl_seconds", MAX_CACHE_TTL_SECONDS), "cache_ttl_seconds"),
            tx_timeout_seconds=_int(settings.get("tx_timeout_seconds", 120), "tx_timeout_seconds"),
            rpc_timeout_seconds=_int(settings.get("rpc_timeout_seconds", 10), "rpc_timeout_seconds"),
            batch_interval_s=_int(settings.get("batch_interval_s", 5), "batch_interval_s"),
            allow_insecure_rpc=_bool(settings.get("allow_insecure_rpc"), "allow_insecure_rpc"),
            pq_key=_bool(settings.get("pq_key"), "pq_key"),
            explorer_url=_optional_str(settings.get("explorer_url")),
        )

    @classmethod
    def from_environment(cls, env: Optional[Mapping[str, str]] = None) -> "KanonV2Config":
        e = os.environ if env is None else env
        key_store = (e.get("KANON_KEY_BACKEND") or "").strip().lower() in ("aws", "azure")
        unused = _V1_ENV + (_SINGLE_TENANT_ENV if key_store else ())
        ignored = [k for k in unused if e.get(k)]
        if ignored:
            LOGGER.warning("did:kanon v2: ignoring %s, v2 does not use them here", ", ".join(ignored))
            e = {k: v for k, v in e.items() if k not in ignored}
        return cls.from_settings(
            {
                "chain_id": e.get("KANON_CHAIN_ID"),
                "rpc_urls": e.get("KANON_RPC_URLS"),
                "rpc_write_urls": e.get("KANON_RPC_WRITE_URLS"),
                "rpc_write_token": e.get("KANON_RPC_WRITE_TOKEN"),
                "resolver_registry": e.get("KANON_RESOLVER_REGISTRY"),
                "vdr": e.get("KANON_VDR"),
                "org_id": e.get("KANON_ORG_ID"),
                "operator_key": e.get("KANON_OPERATOR_KEY"),
                "key_backend": e.get("KANON_KEY_BACKEND"),
                "key_prefix": e.get("KANON_KEY_PREFIX"),
                "aws_region": e.get("KANON_KEY_AWS_REGION") or e.get("AWS_REGION"),
                "aws_endpoint": e.get("KANON_KEY_AWS_ENDPOINT"),
                "aws_access_key_id": e.get("KANON_KEY_AWS_ACCESS_KEY_ID"),
                "aws_secret_access_key": e.get("KANON_KEY_AWS_SECRET_ACCESS_KEY"),
                "vault_url": e.get("KANON_KEY_VAULT_URL"),
                "ver001": e.get("KANON_VER001"),
                "cache_ttl_seconds": e.get("KANON_CACHE_TTL_SECONDS") or MAX_CACHE_TTL_SECONDS,
                "tx_timeout_seconds": e.get("KANON_TX_TIMEOUT_SECONDS") or 120,
                "rpc_timeout_seconds": e.get("KANON_RPC_TIMEOUT_SECONDS") or 10,
                "batch_interval_s": e.get("KANON_BATCH_INTERVAL_S") or 5,
                "allow_insecure_rpc": e.get("KANON_ALLOW_INSECURE_RPC"),
                "pq_key": e.get("KANON_PQ_KEY"),
                "explorer_url": e.get("KANON_EXPLORER_URL"),
            }
        )


def redact_url(url: str) -> str:
    try:
        parts = urlsplit(url)
    except ValueError:
        return ""
    netloc = parts.hostname or ""
    if parts.port:
        netloc = f"{netloc}:{parts.port}"
    return urlunsplit((parts.scheme, netloc, "", "", ""))


def _optional_str(value: Any) -> Optional[str]:
    if value is None:
        return None
    if not isinstance(value, str):
        raise KanonConfigError(f"expected a string, got {type(value).__name__}")
    stripped = value.strip()
    return stripped or None


def _required_str(value: Any, name: str) -> str:
    s = _optional_str(value)
    if s is None:
        raise KanonConfigError(f"{name} is required")
    return s


def _int(value: Any, name: str) -> int:
    if value is None or value == "":
        raise KanonConfigError(f"{name} is required")
    if isinstance(value, bool):
        raise KanonConfigError(f"{name} must be an integer")
    if isinstance(value, int):
        return value
    if isinstance(value, str) and re.fullmatch("[0-9]+", value.strip()):
        return int(value.strip())
    raise KanonConfigError(f"{name} must be an integer")


def _is_loopback(host: Optional[str]) -> bool:
    return host in _LOOPBACK_HOSTS


def _bool(value: Any, name: str) -> bool:
    if value is None or value == "":
        return False
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.strip().lower() in ("true", "1", "yes"):
        return True
    if isinstance(value, str) and value.strip().lower() in ("false", "0", "no"):
        return False
    raise KanonConfigError(f"{name} must be true or false")


def _url_list(value: Any, name: str = "rpc_urls", required: bool = True) -> tuple[str, ...]:
    if value is None:
        if not required:
            return ()
        raise KanonConfigError(f"{name} is required")
    if isinstance(value, str):
        items = [v.strip() for v in value.split(",")]
    elif isinstance(value, (list, tuple)):
        items = [_required_str(v, f"{name} entry") for v in value]
    else:
        raise KanonConfigError(f"{name} must be a list of URLs or a comma separated string")
    urls = tuple(v for v in items if v)
    if not urls and required:
        raise KanonConfigError(f"{name} must list at least one RPC URL")
    return urls
