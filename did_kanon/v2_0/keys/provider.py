from __future__ import annotations

import asyncio
import logging
import re
import secrets
from typing import Any, Optional, Protocol, runtime_checkable

from eth_account import Account

from did_kanon.v2_0.config import KanonV2Config

LOGGER = logging.getLogger(__name__)

# Tag holding the public address, so address lookups never read the secret value.
_ADDRESS_TAG = "kanon_address"
_AWS_SECRET_NAME_RE = re.compile(r"[A-Za-z0-9/_+=.@-]+")
_AZURE_SECRET_NAME_RE = re.compile(r"[A-Za-z0-9-]+")


class KanonKeyError(Exception):
    pass


class KanonKeyExistsError(KanonKeyError):
    pass


@runtime_checkable
class KanonKeyProvider(Protocol):
    shared: bool

    async def get_private_key(self, tenant_ref: Optional[str]) -> str: ...

    async def get_address(self, tenant_ref: Optional[str]) -> Optional[str]: ...

    async def has_key(self, tenant_ref: Optional[str]) -> bool: ...

    async def create_key(self, tenant_ref: str) -> str: ...

    async def set_key(self, tenant_ref: str, private_key: str, replace: bool = False) -> str: ...


def address_of(private_key: str) -> str:
    return str(Account.from_key(private_key).address)


def normalize_private_key(private_key: str) -> str:
    if not isinstance(private_key, str) or not private_key.strip():
        raise KanonKeyError("a private key is required")
    key = private_key.strip()
    if not key.startswith("0x"):
        key = "0x" + key
    try:
        Account.from_key(key)
    except Exception:
        # from None: the chained error would carry the key bytes into logs.
        raise KanonKeyError("invalid private key") from None
    return key


def _new_private_key() -> str:
    return "0x" + secrets.token_bytes(32).hex()


def _secret_name(prefix: str, tenant_ref: Optional[str], pattern: re.Pattern[str], backend: str) -> str:
    if not tenant_ref:
        raise KanonKeyError("tenant id required to resolve a key")
    name = f"{prefix}{tenant_ref}"
    # Validate instead of rewriting characters, so two tenants can never map to one secret.
    if pattern.fullmatch(name) is None:
        raise KanonKeyError(f"tenant id {tenant_ref!r} is not a valid {backend} secret name")
    return name


def _error_code(err: Exception) -> Optional[str]:
    resp = getattr(err, "response", None)
    if isinstance(resp, dict):
        code = resp.get("Error", {}).get("Code")
        if isinstance(code, str):
            return code
    return type(err).__name__


def _key_exists(tenant_ref: str) -> KanonKeyExistsError:
    return KanonKeyExistsError(f"tenant {tenant_ref} already has a key, set replace to true to overwrite it")


def _same_key(stored: Any, address: str) -> bool:
    if not stored:
        return False
    try:
        return address_of(str(stored)) == address
    except Exception:
        return False


def _azure_not_found(err: Exception) -> bool:
    # azure.core ResourceNotFoundError, matched without importing the optional azure packages.
    return type(err).__name__ == "ResourceNotFoundError" or getattr(err, "status_code", None) == 404


class EnvKeyProvider:
    shared = True

    def __init__(self, config: KanonV2Config) -> None:
        self._key = config.operator_key

    async def get_private_key(self, tenant_ref: Optional[str]) -> str:
        if not self._key:
            raise KanonKeyError("no operator key configured, the plugin is read only")
        return self._key if self._key.startswith("0x") else "0x" + self._key

    async def get_address(self, tenant_ref: Optional[str]) -> Optional[str]:
        return address_of(await self.get_private_key(tenant_ref)) if self._key else None

    async def has_key(self, tenant_ref: Optional[str]) -> bool:
        return bool(self._key)

    async def create_key(self, tenant_ref: str) -> str:
        raise KanonKeyError("the env key backend is shared and cannot provision per tenant keys")

    async def set_key(self, tenant_ref: str, private_key: str, replace: bool = False) -> str:
        raise KanonKeyError("the env key backend is shared and cannot import per tenant keys")


class AwsSecretsManagerKeyProvider:
    shared = False

    def __init__(
        self,
        prefix: str,
        region: Optional[str] = None,
        endpoint_url: Optional[str] = None,
        client: Any = None,
        access_key_id: Optional[str] = None,
        secret_access_key: Optional[str] = None,
    ) -> None:
        self._prefix = prefix
        self._region = region
        self._endpoint = endpoint_url
        self._access_key_id = access_key_id
        self._secret_access_key = secret_access_key
        self._client = client

    def _c(self) -> Any:
        if self._client is None:
            import boto3

            kwargs: dict[str, str] = {}
            if self._region:
                kwargs["region_name"] = self._region
            if self._endpoint:
                kwargs["endpoint_url"] = self._endpoint
            if self._access_key_id:
                kwargs["aws_access_key_id"] = self._access_key_id
            if self._secret_access_key:
                kwargs["aws_secret_access_key"] = self._secret_access_key
            self._client = boto3.client("secretsmanager", **kwargs)
        return self._client

    def _name(self, tenant_ref: Optional[str]) -> str:
        return _secret_name(self._prefix, tenant_ref, _AWS_SECRET_NAME_RE, "AWS Secrets Manager")

    def _tag_address(self, name: str, address: str) -> None:
        try:
            self._c().tag_resource(SecretId=name, Tags=[{"Key": _ADDRESS_TAG, "Value": address}])
        except Exception:
            LOGGER.warning("did:kanon: address tag write failed for %s", name)

    def _replace(self, name: str, key: str, address: str, tenant_ref: str) -> None:
        """get_address trusts the tag, so it is moved before the key and a failed tag write leaves the old key."""
        c = self._c()
        try:
            previous: Optional[str] = address_of(str(c.get_secret_value(SecretId=name)["SecretString"]))
        except Exception:
            previous = None
        try:
            c.tag_resource(SecretId=name, Tags=[{"Key": _ADDRESS_TAG, "Value": address}])
        except Exception as err:
            raise KanonKeyError(
                f"the key of tenant {tenant_ref} was not replaced: its address tag could not be written ({_error_code(err)})"
            ) from None
        try:
            c.put_secret_value(SecretId=name, SecretString=key)
        except Exception:
            if previous:
                self._tag_address(name, previous)
            raise

    async def get_private_key(self, tenant_ref: Optional[str]) -> str:
        name = self._name(tenant_ref)

        def _get() -> str:
            return str(self._c().get_secret_value(SecretId=name)["SecretString"])

        try:
            return await asyncio.to_thread(_get)
        except Exception as err:
            raise KanonKeyError(f"no key for tenant {tenant_ref}") from err

    async def get_address(self, tenant_ref: Optional[str]) -> Optional[str]:
        if not tenant_ref:
            return None
        name = self._name(tenant_ref)

        def _read_tag() -> Optional[str]:
            try:
                meta = self._c().describe_secret(SecretId=name)
            except Exception:
                return None
            for tag in meta.get("Tags") or []:
                if tag.get("Key") == _ADDRESS_TAG:
                    return str(tag.get("Value"))
            return None

        address = await asyncio.to_thread(_read_tag)
        if address:
            return address
        try:
            derived = address_of(await self.get_private_key(tenant_ref))
        except KanonKeyError:
            return None
        await asyncio.to_thread(self._tag_address, name, derived)
        return derived

    async def has_key(self, tenant_ref: Optional[str]) -> bool:
        if not tenant_ref:
            return False
        name = self._name(tenant_ref)

        def _exists() -> bool:
            try:
                self._c().describe_secret(SecretId=name)
                return True
            except Exception as err:
                if _error_code(err) == "ResourceNotFoundException":
                    return False
                raise KanonKeyError(f"cannot tell whether tenant {tenant_ref} has a key: {_error_code(err)}") from None

        return await asyncio.to_thread(_exists)

    async def create_key(self, tenant_ref: str) -> str:
        key = _new_private_key()
        address = address_of(key)
        name = self._name(tenant_ref)

        def _put() -> None:
            self._c().create_secret(Name=name, SecretString=key)
            self._tag_address(name, address)

        await asyncio.to_thread(_put)
        return address

    async def set_key(self, tenant_ref: str, private_key: str, replace: bool = False) -> str:
        key = normalize_private_key(private_key)
        address = address_of(key)
        name = self._name(tenant_ref)

        def _store() -> None:
            c = self._c()
            try:
                c.create_secret(Name=name, SecretString=key)
            except Exception as err:
                if _error_code(err) != "ResourceExistsException":
                    raise
                if not replace:
                    try:
                        stored = c.get_secret_value(SecretId=name)["SecretString"]
                    except Exception:
                        stored = None
                    if _same_key(stored, address):
                        return
                    raise _key_exists(tenant_ref) from None
                self._replace(name, key, address, tenant_ref)
                return
            self._tag_address(name, address)

        await asyncio.to_thread(_store)
        return address


class AzureKeyVaultKeyProvider:
    shared = False

    def __init__(self, vault_url: str, prefix: str = "kanon-operator-", client: Any = None) -> None:
        self._vault_url = vault_url
        self._prefix = prefix
        self._client = client
        self._create_locks: dict[str, asyncio.Lock] = {}

    def _c(self) -> Any:
        if self._client is None:
            from azure.identity import DefaultAzureCredential
            from azure.keyvault.secrets import SecretClient

            self._client = SecretClient(vault_url=self._vault_url, credential=DefaultAzureCredential())
        return self._client

    def _name(self, tenant_ref: Optional[str]) -> str:
        return _secret_name(self._prefix, tenant_ref, _AZURE_SECRET_NAME_RE, "Azure Key Vault")

    async def get_private_key(self, tenant_ref: Optional[str]) -> str:
        name = self._name(tenant_ref)

        def _get() -> Optional[str]:
            value = self._c().get_secret(name).value
            return str(value) if value else None

        try:
            value = await asyncio.to_thread(_get)
        except Exception as err:
            raise KanonKeyError(f"no key for tenant {tenant_ref}") from err
        if not value:
            raise KanonKeyError(f"empty key for tenant {tenant_ref}")
        return value

    async def get_address(self, tenant_ref: Optional[str]) -> Optional[str]:
        if not tenant_ref:
            return None
        name = self._name(tenant_ref)

        def _read_tag() -> Optional[str]:
            try:
                versions = [p for p in self._c().list_properties_of_secret_versions(name) if getattr(p, "enabled", True)]
            except Exception as err:
                if not _azure_not_found(err):
                    LOGGER.warning("did:kanon: listing versions of %s failed (%s), check the List permission", name, type(err).__name__)
                return None
            if not versions:
                return None
            latest = max(versions, key=lambda p: getattr(p, "created_on", None) or 0)
            tag = (getattr(latest, "tags", None) or {}).get(_ADDRESS_TAG)
            return str(tag) if tag else None

        address = await asyncio.to_thread(_read_tag)
        if address:
            return address
        try:
            return address_of(await self.get_private_key(tenant_ref))
        except KanonKeyError:
            return None

    async def has_key(self, tenant_ref: Optional[str]) -> bool:
        if not tenant_ref:
            return False
        name = self._name(tenant_ref)

        return await asyncio.to_thread(self._exists, name, tenant_ref)

    def _exists(self, name: str, tenant_ref: str) -> bool:
        return self._stored(name, tenant_ref) is not None

    def _stored(self, name: str, tenant_ref: str) -> Optional[str]:
        # Only not-found means no key. A 403 or 429 read as missing would write over the signing key.
        try:
            return str(self._c().get_secret(name).value or "")
        except Exception as err:
            if _azure_not_found(err):
                return None
            raise KanonKeyError(f"cannot tell whether tenant {tenant_ref} has a key: {type(err).__name__}") from None

    async def create_key(self, tenant_ref: str) -> str:
        # Key Vault has no create-if-absent, so the address is read back after the write.
        name = self._name(tenant_ref)
        async with self._create_locks.setdefault(name, asyncio.Lock()):
            if await asyncio.to_thread(self._exists, name, tenant_ref):
                raise KanonKeyError(f"tenant {tenant_ref} already has a key, import one explicitly to replace it")
            await self._store(tenant_ref, _new_private_key())
            return address_of(await self.get_private_key(tenant_ref))

    async def set_key(self, tenant_ref: str, private_key: str, replace: bool = False) -> str:
        key = normalize_private_key(private_key)
        name = self._name(tenant_ref)
        async with self._create_locks.setdefault(name, asyncio.Lock()):
            if not replace:
                stored = await asyncio.to_thread(self._stored, name, tenant_ref)
                if stored is not None:
                    address = address_of(key)
                    if _same_key(stored, address):
                        return address
                    raise _key_exists(tenant_ref)
            return await self._store(tenant_ref, key)

    async def _store(self, tenant_ref: str, key: str) -> str:
        address = address_of(key)
        name = self._name(tenant_ref)
        await asyncio.to_thread(lambda: self._c().set_secret(name, key, tags={_ADDRESS_TAG: address}))
        return address


def build_key_provider(config: KanonV2Config) -> KanonKeyProvider:
    if config.key_backend == "env":
        return EnvKeyProvider(config)
    if config.key_backend == "aws":
        return AwsSecretsManagerKeyProvider(
            prefix=config.key_prefix or "kanon/operator/",
            region=config.aws_region,
            endpoint_url=config.aws_endpoint,
            access_key_id=config.aws_access_key_id,
            secret_access_key=config.aws_secret_access_key,
        )
    if not config.vault_url:
        raise KanonKeyError("vault_url is required for the azure key backend")
    return AzureKeyVaultKeyProvider(vault_url=config.vault_url, prefix=config.key_prefix or "kanon-operator-")
