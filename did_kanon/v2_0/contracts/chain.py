from __future__ import annotations

import asyncio
import json
import logging
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Optional

from aiohttp import ClientError, ClientTimeout
from eth_account.signers.local import LocalAccount
from web3 import AsyncHTTPProvider, AsyncWeb3, Web3
from web3.exceptions import (
    BadResponseFormat,
    BlockNotFound,
    ContractCustomError,
    ContractLogicError,
    TransactionNotFound,
    Web3Exception,
    Web3RPCError,
)
from web3.logs import DISCARD
from web3.middleware import ExtraDataToPOAMiddleware

from did_kanon.v2_0.config import KanonV2Config, redact_url
from did_kanon.v2_0.contracts.abis import load_abi
from did_kanon.v2_0.errors import (
    KanonContractError,
    KanonError,
    KanonInternalError,
    KanonNotFound,
    KanonTxUnconfirmed,
    decode_revert,
)

LOGGER = logging.getLogger(__name__)

# A proxy answering 200 with an HTML page gives JSONDecodeError, a JSON body with no result BadResponseFormat.
_TRANSPORT_ERRORS = (
    ClientError,
    asyncio.TimeoutError,
    OSError,
    ConnectionError,
    json.JSONDecodeError,
    UnicodeDecodeError,
    BadResponseFormat,
)
_SEND_LOCKS: dict[str, asyncio.Lock] = {}
_INTERNAL_RPC_ERROR = -32603
_READ_RETRY_DELAY = 0.5
_RECEIPT_POLL_SECONDS = 0.2
_CONNECT_TIMEOUT_SECONDS = 3.0
MAX_HEAD_LAG_SECONDS = 30
RPC_COOLDOWN_SECONDS = 30
VERIFY_GAS = 1_000_000


def _send_lock(address: str) -> asyncio.Lock:
    return _SEND_LOCKS.setdefault(address.lower(), asyncio.Lock())


@dataclass(frozen=True)
class VdrContracts:
    name: str
    info: str
    org_registry: str
    did_registry: str
    schema_registry: str
    cred_def_registry: str
    revocation_registry: str


@dataclass(frozen=True)
class TxResult:
    tx_hash: str
    block_number: int
    block_timestamp: int
    logs: tuple[Any, ...] = field(default=(), repr=False, compare=False)


@dataclass(frozen=True)
class Head:
    number: int
    timestamp: int
    # The rpc_urls index that served this head. Reads `at` a head go to that endpoint only.
    endpoint: Optional[int] = field(default=None, compare=False)


def decode_events(contract: str, event: str, logs: tuple[Any, ...]) -> list[Any]:
    c = Web3().eth.contract(abi=load_abi(contract))
    return list(c.events[event]().process_receipt({"logs": list(logs)}, errors=DISCARD))


class _Cooling(Exception):
    """The endpoint failed for another caller while this one waited to check it."""


class _Endpoint:
    def __init__(self, url: str, timeout_seconds: float, bearer_token: Optional[str] = None) -> None:
        self.url = url
        timeout = ClientTimeout(total=timeout_seconds, sock_connect=min(_CONNECT_TIMEOUT_SECONDS, timeout_seconds))
        request_kwargs: dict[str, Any] = {"timeout": timeout}
        if bearer_token:
            request_kwargs["headers"] = {
                **AsyncHTTPProvider.get_request_headers(),
                "Authorization": f"Bearer {bearer_token}",
            }
        # web3's own retries (5 tries per call) would multiply a hung endpoint's timeout before failover runs.
        provider = AsyncHTTPProvider(url, request_kwargs=request_kwargs, exception_retry_configuration=None)
        self.w3 = AsyncWeb3(provider)
        # Besu QBFT headers carry a 97+ byte extraData, which web3 rejects in every get_block without this.
        self.w3.middleware_onion.inject(ExtraDataToPOAMiddleware, layer=0)
        self.checked = False
        self.cooldown_until = 0.0
        self.check_lock = asyncio.Lock()


class KanonChain:
    """RPC transport for one Kanon chain: failover across rpc_urls, chain id check, cached VDR lookups.

    Transactions and every read that serves one (estimate, nonce, fees, receipt, revert replay) go to
    rpc_write_urls when set, never to rpc_urls, since the read gateway refuses eth_sendRawTransaction.
    """

    def __init__(self, config: KanonV2Config) -> None:
        self._config = config
        timeout = config.rpc_timeout_seconds
        if config.rpc_write_urls:
            self._endpoints = [_Endpoint(u, timeout) for u in config.rpc_urls]
            self._write_endpoints = [_Endpoint(u, timeout, config.rpc_write_token) for u in config.rpc_write_urls]
        else:
            self._endpoints = [_Endpoint(u, timeout, config.rpc_write_token) for u in config.rpc_urls]
            self._write_endpoints = self._endpoints
        self._vdr_cache: dict[str, tuple[float, VdrContracts]] = {}

    @property
    def config(self) -> KanonV2Config:
        return self._config

    async def _checked(self, ep: _Endpoint) -> _Endpoint:
        if ep.checked:
            return ep
        cooled = ep.cooldown_until
        async with ep.check_lock:
            if not ep.checked:
                if ep.cooldown_until != cooled and ep.cooldown_until > time.monotonic():
                    raise _Cooling()
                try:
                    chain_id = await ep.w3.eth.chain_id
                except _TRANSPORT_ERRORS:
                    self._cool(ep)
                    raise
                if chain_id != self._config.chain_id:
                    raise KanonInternalError(
                        f"chain id mismatch on {redact_url(ep.url)}: expected {self._config.chain_id}, got {chain_id}"
                    )
                ep.checked = True
        return ep

    @staticmethod
    def _order(endpoints: list[_Endpoint]) -> list[_Endpoint]:
        """Configured order, with endpoints in cooldown moved to the back, so a recovered primary is used again."""
        now = time.monotonic()
        ready = [ep for ep in endpoints if ep.cooldown_until <= now]
        cooling = sorted((ep for ep in endpoints if ep.cooldown_until > now), key=lambda ep: ep.cooldown_until)
        return ready + cooling

    @staticmethod
    def _cool(ep: _Endpoint) -> None:
        ep.cooldown_until = time.monotonic() + RPC_COOLDOWN_SECONDS

    async def _with_failover(self, op: Any, write: bool = False) -> Any:
        last: Optional[BaseException] = None
        for ep in self._order(self._write_endpoints if write else self._endpoints):
            try:
                return await op((await self._checked(ep)).w3)
            except _Cooling as err:
                last = err
            except _TRANSPORT_ERRORS as err:
                LOGGER.warning("did:kanon: RPC %s failed: %s", redact_url(ep.url), type(err).__name__)
                self._cool(ep)
                last = err
        raise KanonInternalError(f"all RPC endpoints failed: {type(last).__name__}") from last

    async def _pinned(self, index: int, op: Any, retry: bool = True) -> Any:
        ep = self._endpoints[index]
        try:
            return await op((await self._checked(ep)).w3)
        except _Cooling as err:
            raise KanonInternalError(f"RPC {redact_url(ep.url)} failed") from err
        except _TRANSPORT_ERRORS as err:
            if retry:
                # No other endpoint can serve this read, and failing it would reject a valid proof for good.
                LOGGER.warning("did:kanon: RPC %s failed, trying once more: %s", redact_url(ep.url), type(err).__name__)
                await asyncio.sleep(_READ_RETRY_DELAY)
                ep.cooldown_until = 0.0
                return await self._pinned(index, op, retry=False)
            self._cool(ep)
            LOGGER.warning("did:kanon: RPC %s failed: %s", redact_url(ep.url), type(err).__name__)
            raise KanonInternalError(f"RPC {redact_url(ep.url)} failed: {type(err).__name__}") from err

    async def _retrying(self, run: Any, op: Any) -> Any:
        try:
            return await run(op)
        except Web3RPCError as err:
            # While it imports a block, Besu QBFT on Bonsai can fail an eth_call at "latest" with -32603 and answer
            # null for the latest block.
            if not isinstance(err, BlockNotFound) and _rpc_code(err) != _INTERNAL_RPC_ERROR:
                raise
            await asyncio.sleep(_READ_RETRY_DELAY)
            return await run(op)

    async def close(self) -> None:
        for ep in {id(ep): ep for ep in self._endpoints + self._write_endpoints}.values():
            await ep.w3.provider.disconnect()

    async def read(
        self,
        contract: str,
        address: str,
        fn: str,
        *args: Any,
        block: Optional[int] = None,
        at: Optional[Head] = None,
        gas: Optional[int] = None,
    ) -> Any:
        """`at` pins the read to that head's block and the endpoint that served it, with no failover."""
        if at is not None:
            block = at.number

        async def op(w3: AsyncWeb3[Any]) -> Any:
            c = w3.eth.contract(address=AsyncWeb3.to_checksum_address(address), abi=load_abi(contract), decode_tuples=True)
            call = getattr(c.functions, fn)(*args)
            return await call.call({"gas": gas} if gas else None, block_identifier="latest" if block is None else block)

        run: Callable[[Any], Awaitable[Any]] = self._with_failover
        if at is not None and at.endpoint is not None:
            index = at.endpoint

            async def pinned(o: Any) -> Any:
                return await self._pinned(index, o)

            run = pinned

        try:
            return await self._retrying(run, op)
        except KanonError:
            raise
        except (ContractCustomError, ContractLogicError) as err:
            data = _revert_data(err)
            raise KanonContractError(decode_revert(data), data=data) from err
        except Web3Exception as err:
            raise KanonInternalError(f"{contract}.{fn} failed: {err}") from err
        except Exception as err:
            raise KanonInternalError(f"{contract}.{fn} failed: {type(err).__name__}") from err

    async def block_timestamp(self, block_number: int | str, write: bool = False) -> int:
        async def run(op: Any) -> Any:
            return await self._with_failover(op, write)

        try:
            block = await self._retrying(run, lambda w3: w3.eth.get_block(block_number))
        except KanonError:
            raise
        except Exception as err:
            raise KanonInternalError(f"get_block({block_number}) failed: {err}") from err
        return int(block["timestamp"])

    async def head(self) -> Head:
        """The latest block of the first endpoint whose head is at most MAX_HEAD_LAG_SECONDS old.

        A lagging endpoint goes to the back. When every endpoint lags, the freshest head is returned and the
        caller's lag check fails closed.
        """
        freshest: Optional[Head] = None
        last: Optional[BaseException] = None
        only_one = len(self._endpoints) == 1
        for index in [self._endpoints.index(ep) for ep in self._order(self._endpoints)]:
            try:
                block = await self._retrying(
                    lambda o: self._pinned(index, o, retry=only_one), lambda w3: w3.eth.get_block("latest")
                )
            except KanonError as err:
                last = err
                continue
            except Exception as err:
                LOGGER.warning("did:kanon: RPC %s head read failed: %s", redact_url(self._endpoints[index].url), err)
                self._cool(self._endpoints[index])
                last = err
                continue
            head = Head(number=int(block["number"]), timestamp=int(block["timestamp"]), endpoint=index)
            if time.time() - head.timestamp <= MAX_HEAD_LAG_SECONDS:
                return head
            self._cool(self._endpoints[index])
            if freshest is None or head.timestamp > freshest.timestamp:
                freshest = head
        if freshest is not None:
            return freshest
        raise KanonInternalError(f"all RPC endpoints failed: {type(last).__name__}") from last

    async def vdr_exists(self, name: str) -> bool:
        return bool(await self.read("KanonResolverRegistry", self._config.resolver_registry, "exists", name))

    async def vdr_active(self, name: str, at: Optional[Head] = None) -> bool:
        return bool(await self.read("KanonResolverRegistry", self._config.resolver_registry, "isActive", name, at=at))

    async def vdr(self, name: str) -> VdrContracts:
        now = time.monotonic()
        cached = self._vdr_cache.get(name)
        if cached and cached[0] > now:
            return cached[1]
        if not await self.vdr_exists(name):
            raise KanonNotFound(f"VDR not found: {name}")
        info = await self.read("KanonResolverRegistry", self._config.resolver_registry, "infoOf", name)
        regs = await self.read("KanonVdrInfo", info, "registries")
        contracts = VdrContracts(
            name=name,
            info=info,
            org_registry=regs.orgRegistry,
            did_registry=regs.didRegistry,
            schema_registry=regs.schemaRegistry,
            cred_def_registry=regs.credDefRegistry,
            revocation_registry=regs.revocationRegistry,
        )
        if self._config.cache_ttl_seconds > 0:
            self._vdr_cache[name] = (now + self._config.cache_ttl_seconds, contracts)
        return contracts

    async def write(self, account: LocalAccount, contract: str, address: str, fn: str, *args: Any) -> TxResult:
        """Raises only KanonError. A KanonContractError means the tx is not on chain. KanonTxUnconfirmed means it
        was sent and may be on chain. Any other error was raised before the send."""
        try:
            async with _send_lock(account.address):
                raw, tx_hash = await self._with_failover(
                    lambda w3: self._build_and_sign(w3, account, contract, address, fn, args), write=True
                )
                try:
                    await self._with_failover(lambda w3: _send_raw(w3, raw), write=True)
                    receipt = await self._wait_receipt(tx_hash)
                except Exception as err:
                    raise _unconfirmed(f"{contract}.{fn}", tx_hash, err) from err
            if receipt["status"] != 1:
                await self._raise_replayed_revert(account, contract, address, fn, args, receipt["blockNumber"])
            try:
                return await self._tx_result(receipt)
            except Exception as err:
                raise _unconfirmed(f"{contract}.{fn}", tx_hash, err) from err
        except KanonError:
            raise
        except Exception as err:
            raise KanonInternalError(f"{contract}.{fn} failed: {type(err).__name__}: {err}") from err

    async def _tx_result(self, receipt: Any) -> TxResult:
        block_number = int(receipt["blockNumber"])
        return TxResult(
            tx_hash="0x" + bytes(receipt["transactionHash"]).hex(),
            block_number=block_number,
            block_timestamp=await self.block_timestamp(block_number, write=True),
            logs=tuple(receipt["logs"]),
        )

    async def confirmed(self, tx_hash: str) -> Optional[TxResult]:
        """The result of a mined, successful tx. None when it is not mined, reverted, or cannot be read now."""
        try:
            receipt = await self._with_failover(lambda w3: w3.eth.get_transaction_receipt(tx_hash), write=True)
            if receipt["status"] != 1:
                return None
            return await self._tx_result(receipt)
        except Exception as err:
            LOGGER.warning("did:kanon: receipt of %s not confirmed: %s", tx_hash, type(err).__name__)
            return None

    async def _build_and_sign(
        self, w3: AsyncWeb3[Any], account: LocalAccount, contract: str, address: str, fn: str, args: tuple[Any, ...]
    ) -> tuple[bytes, bytes]:
        c = w3.eth.contract(address=AsyncWeb3.to_checksum_address(address), abi=load_abi(contract))
        call = getattr(c.functions, fn)(*args)
        try:
            gas = await call.estimate_gas({"from": account.address})
        except (ContractCustomError, ContractLogicError) as err:
            raise KanonContractError(decode_revert(_revert_data(err))) from err
        latest = await w3.eth.get_block("latest")
        tx: dict[str, Any] = {
            "from": account.address,
            "chainId": self._config.chain_id,
            "nonce": await w3.eth.get_transaction_count(account.address, "pending"),
            "gas": min(int(latest["gasLimit"]), gas * 2 + 300_000),
        }
        tx.update(_fee_fields(latest, await _priority_fee(w3)))
        built = await call.build_transaction(tx)
        signed = account.sign_transaction(built)
        return bytes(signed.raw_transaction), bytes(signed.hash)

    async def _wait_receipt(self, tx_hash: bytes) -> Any:
        """Polls each receipt read through failover, so a hung endpoint costs one request timeout, not the deadline."""
        deadline = time.monotonic() + self._config.tx_timeout_seconds
        last: Optional[BaseException] = None
        while True:
            try:
                return await self._with_failover(lambda w3: w3.eth.get_transaction_receipt(tx_hash), write=True)
            except TransactionNotFound as err:
                last = err
            except Web3RPCError as err:
                if _rpc_code(err) != _INTERNAL_RPC_ERROR:
                    raise KanonInternalError(f"receipt of 0x{tx_hash.hex()} could not be read: {err}") from err
                last = err
            except KanonInternalError as err:
                last = err
            if time.monotonic() >= deadline:
                if isinstance(last, TransactionNotFound):
                    raise KanonInternalError(f"transaction 0x{tx_hash.hex()} not mined in time") from last
                raise KanonInternalError(f"receipt of 0x{tx_hash.hex()} could not be read: {last}") from last
            await asyncio.sleep(_RECEIPT_POLL_SECONDS)

    async def _raise_replayed_revert(
        self, account: LocalAccount, contract: str, address: str, fn: str, args: tuple[Any, ...], block: int
    ) -> None:
        async def replay(w3: AsyncWeb3[Any]) -> None:
            c = w3.eth.contract(address=AsyncWeb3.to_checksum_address(address), abi=load_abi(contract))
            # At the receipt block, so a tx earlier in the same block that caused the revert is part of the state.
            await getattr(c.functions, fn)(*args).call({"from": account.address}, block_identifier=block)

        try:
            await self._with_failover(replay, write=True)
        except (ContractCustomError, ContractLogicError) as err:
            raise KanonContractError(decode_revert(_revert_data(err))) from err
        raise KanonContractError(None, f"{contract}.{fn} reverted on chain")


def _unconfirmed(what: str, tx_hash: bytes, err: Exception) -> KanonTxUnconfirmed:
    reason = err.message if isinstance(err, KanonError) else f"{type(err).__name__}: {err}"
    return KanonTxUnconfirmed(f"{what} sent as 0x{tx_hash.hex()} but not confirmed: {reason}", "0x" + tx_hash.hex())


async def _send_raw(w3: AsyncWeb3[Any], raw: bytes) -> None:
    try:
        await w3.eth.send_raw_transaction(raw)
    except Web3Exception as err:
        text = str(err).lower()
        if "already known" in text or "known transaction" in text:
            return
        raise KanonInternalError(f"send_raw_transaction failed: {err}") from err


async def _priority_fee(w3: AsyncWeb3[Any]) -> tuple[int, int]:
    try:
        gas_price = int(await w3.eth.gas_price)
    except Web3Exception:
        gas_price = 0
    try:
        priority = int(await w3.eth.max_priority_fee)
    except Web3Exception:
        priority = 0
    return gas_price, priority


def _fee_fields(latest: Any, fees: tuple[int, int]) -> dict[str, int]:
    gas_price, priority = fees
    base_fee = latest.get("baseFeePerGas")
    if not base_fee:
        return {"gasPrice": gas_price}
    return {"maxFeePerGas": int(base_fee) * 2 + priority, "maxPriorityFeePerGas": priority}


def _rpc_code(err: Web3RPCError) -> Optional[int]:
    error = (err.rpc_response or {}).get("error")
    code = error.get("code") if isinstance(error, dict) else None
    return code if isinstance(code, int) else None


def _revert_data(err: Exception) -> Optional[str]:
    data = getattr(err, "data", None)
    if isinstance(data, str) and data.startswith("0x"):
        return data
    if isinstance(data, dict):
        inner = data.get("data")
        if isinstance(inner, str):
            return inner
    return None
