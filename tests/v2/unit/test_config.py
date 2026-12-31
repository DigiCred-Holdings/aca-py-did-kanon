from __future__ import annotations

from typing import Any

import pytest

from did_kanon.v2_0.config import KanonConfigError, KanonV2Config, redact_url

KEY = "0x" + "11" * 32
BASE: dict[str, Any] = {
    "chain_id": 1947,
    "rpc_urls": ["https://rpc-a.example/key123", "https://rpc-b.example"],
    "resolver_registry": "0x8A791620dd6260079BF849Dc5567aDC3F2FdC318",
    "vdr": "ncedu",
}


def make(**over: Any) -> KanonV2Config:
    return KanonV2Config.from_settings({**BASE, **over})


def test_minimal_is_read_only() -> None:
    c = make()
    assert c.read_only
    assert c.rpc_urls == ("https://rpc-a.example/key123", "https://rpc-b.example")
    assert c.org_did is None
    assert c.ver001 == "reject"
    assert c.cache_ttl_seconds == 60


def test_org_and_key() -> None:
    c = make(org_id="17c4485e-033f-42db-8a1d-2c8934f1b07d", operator_key=KEY)
    assert not c.read_only
    assert c.org_did == "did:kanon:ncedu:org:17c4485e-033f-42db-8a1d-2c8934f1b07d"
    assert KEY not in repr(c)
    assert "key123" not in str(c.redacted())


def test_comma_separated_urls_and_string_chain_id() -> None:
    c = make(rpc_urls="https://a.example, https://b.example", chain_id="31337")
    assert c.rpc_urls == ("https://a.example", "https://b.example")
    assert c.chain_id == 31337


@pytest.mark.parametrize(
    "over",
    [
        {"chain_id": None},
        {"chain_id": 0},
        {"chain_id": "abc"},
        {"chain_id": True},
        {"rpc_urls": []},
        {"rpc_urls": "ftp://x.example"},
        {"rpc_urls": None},
        {"resolver_registry": "0x1234"},
        {"resolver_registry": "0x8A791620dd6260079BF849Dc5567aDC3F2FdC319"},
        {"vdr": "kanon"},
        {"vdr": "NC"},
        {"org_id": "17C4485E-033F-42DB-8A1D-2C8934F1B07D"},
        {"org_id": 7},
        {"operator_key": "0x1234"},
        {"key_backend": "vault"},
        {"key_backend": "azure"},
        {"key_backend": "aws", "operator_key": KEY},
        {"ver001": "off"},
        {"cache_ttl_seconds": 61},
        {"address_book": "0x8A791620dd6260079BF849Dc5567aDC3F2FdC318"},
        {"deployment": {"addresses": {}}},
        {"did_registry": "0x8A791620dd6260079BF849Dc5567aDC3F2FdC318"},
    ],
)
def test_rejects(over: dict[str, Any]) -> None:
    with pytest.raises(KanonConfigError):
        make(**over)


@pytest.mark.parametrize("digits", [BASE["resolver_registry"][2:].lower(), BASE["resolver_registry"][2:].upper()])
def test_a_resolver_registry_without_a_checksum_is_accepted(digits: str) -> None:
    assert make(resolver_registry=f"0x{digits}").resolver_registry == f"0x{digits}"


def test_from_environment() -> None:
    env = {
        "KANON_CHAIN_ID": "1947",
        "KANON_RPC_URLS": "https://a.example,https://b.example",
        "KANON_RESOLVER_REGISTRY": BASE["resolver_registry"],
        "KANON_VDR": "ncedu",
        "KANON_KEY_BACKEND": "aws",
        "AWS_REGION": "us-east-1",
        "KANON_VER001": "WARN",
    }
    c = KanonV2Config.from_environment(env)
    assert c.key_backend == "aws" and c.aws_region == "us-east-1" and c.ver001 == "warn"


V2_ENV = {
    "KANON_CHAIN_ID": "1947",
    "KANON_RPC_URLS": "https://a.example",
    "KANON_RESOLVER_REGISTRY": BASE["resolver_registry"],
    "KANON_VDR": "ncedu",
}
V1_ORG_ID = "0x" + "ab" * 32


@pytest.mark.parametrize("backend", ["aws", " AWS "])
def test_environment_ignores_v1_settings_with_a_warning(backend: str, caplog: pytest.LogCaptureFixture) -> None:
    v1 = {
        "KANON_ADDRESS_BOOK": "0xbook",
        "KANON_DEPLOYMENT_FILE": "/tmp/deploy.json",
        "KANON_REGISTRIES": "{}",
        "KANON_OPERATOR_KEY": KEY,
        "KANON_ORG_ID": V1_ORG_ID,
    }
    c = KanonV2Config.from_environment({**V2_ENV, "KANON_KEY_BACKEND": backend, **v1})
    assert c.key_backend == "aws" and c.operator_key is None and c.org_id is None
    assert all(name in caplog.text for name in v1)
    assert not any(value in caplog.text for value in (KEY, V1_ORG_ID, "0xbook"))


def test_environment_without_v1_settings_logs_nothing(caplog: pytest.LogCaptureFixture) -> None:
    KanonV2Config.from_environment({**V2_ENV, "KANON_ADDRESS_BOOK": ""})
    assert caplog.text == ""


def test_the_env_key_backend_still_checks_its_org_and_key() -> None:
    with pytest.raises(KanonConfigError, match="org_id"):
        KanonV2Config.from_environment({**V2_ENV, "KANON_ORG_ID": V1_ORG_ID})
    assert KanonV2Config.from_environment({**V2_ENV, "KANON_OPERATOR_KEY": KEY}).operator_key == KEY


def test_redact_url() -> None:
    assert redact_url("https://user:pw@rpc.example:8545/v3/key?apikey=1") == "https://rpc.example:8545"


@pytest.mark.parametrize(
    "url",
    ["http://rpc.example.com", "http://besu:8545", "http://10.0.0.5:8545", "http://127.0.0.2:8545", "http://besu.localhost:8545"],
)
def test_f5_plain_http_to_a_non_loopback_host_is_refused(url: str) -> None:
    with pytest.raises(KanonConfigError, match="allow_insecure_rpc"):
        make(rpc_urls=[url])


@pytest.mark.parametrize("url", ["http://127.0.0.1:8545", "http://localhost:8545", "http://[::1]:8545", "https://rpc.example.com"])
def test_f5_loopback_http_and_https_are_accepted(url: str) -> None:
    assert make(rpc_urls=[url]).insecure_rpc_urls == []


def test_f5_allow_insecure_rpc_lets_a_private_network_use_http() -> None:
    c = make(rpc_urls=["http://besu:8545"], allow_insecure_rpc=True)
    assert c.insecure_rpc_urls == ["http://besu:8545"]
    env = {"KANON_CHAIN_ID": "1947", "KANON_RPC_URLS": "http://besu:8545", "KANON_RESOLVER_REGISTRY": BASE["resolver_registry"], "KANON_VDR": "ncedu"}
    with pytest.raises(KanonConfigError):
        KanonV2Config.from_environment(env)
    assert KanonV2Config.from_environment({**env, "KANON_ALLOW_INSECURE_RPC": "true"}).allow_insecure_rpc
    with pytest.raises(KanonConfigError):
        make(rpc_urls=["http://besu:8545"], allow_insecure_rpc="maybe")


TOKEN = "t0k3n_" + "a" * 40


def test_write_rpc_settings_default_to_rpc_urls_and_keep_the_token_secret() -> None:
    c = make()
    assert c.rpc_write_urls == () and c.write_urls == c.rpc_urls and c.rpc_write_token is None
    c = KanonV2Config.from_environment(
        {
            "KANON_CHAIN_ID": "1947",
            "KANON_RPC_URLS": "https://read.example",
            "KANON_RPC_WRITE_URLS": "https://write.example/a,https://write2.example",
            "KANON_RPC_WRITE_TOKEN": TOKEN,
            "KANON_RESOLVER_REGISTRY": BASE["resolver_registry"],
            "KANON_VDR": "ncedu",
        }
    )
    assert c.write_urls == ("https://write.example/a", "https://write2.example")
    assert c.redacted()["rpc_write_urls"] == ["https://write.example", "https://write2.example"]
    assert c.redacted()["rpc_write_token_set"] is True
    assert TOKEN not in repr(c) and TOKEN not in str(c.redacted())


@pytest.mark.parametrize("token", ["short", "a" * 31, "a" * 32 + "/", "a" * 16 + " " + "a" * 16])
def test_a_malformed_write_token_is_refused(token: str) -> None:
    with pytest.raises(KanonConfigError) as caught:
        make(rpc_write_token=token)
    assert token.strip() not in str(caught.value) or len(token.strip()) < 6


@pytest.mark.parametrize(
    "over",
    [
        {"rpc_urls": ["http://besu:8545"], "allow_insecure_rpc": True},
        {"rpc_write_urls": ["http://write.internal:8545"], "allow_insecure_rpc": True},
    ],
)
def test_the_write_token_never_goes_over_plain_http(over: dict[str, Any]) -> None:
    with pytest.raises(KanonConfigError, match="plain http"):
        make(rpc_write_token=TOKEN, **over)
    make(rpc_write_token=TOKEN, rpc_urls=["http://127.0.0.1:8545"])


def test_write_urls_follow_the_rpc_url_rules() -> None:
    with pytest.raises(KanonConfigError, match="rpc_write_urls"):
        make(rpc_write_urls=["http://write.example"])
    assert make(rpc_write_urls=["http://write.example"], allow_insecure_rpc=True).insecure_rpc_urls == ["http://write.example"]


def test_pq_key_is_off_unless_turned_on() -> None:
    assert make().pq_key is False and make().redacted()["pq_key"] is False
    assert make(pq_key=True).pq_key is True and make(pq_key="true").pq_key is True
    env = {"KANON_CHAIN_ID": "1947", "KANON_RPC_URLS": "https://a.example", "KANON_RESOLVER_REGISTRY": BASE["resolver_registry"], "KANON_VDR": "ncedu"}
    assert KanonV2Config.from_environment(env).pq_key is False
    assert KanonV2Config.from_environment({**env, "KANON_PQ_KEY": ""}).pq_key is False
    assert KanonV2Config.from_environment({**env, "KANON_PQ_KEY": "true"}).pq_key is True
    with pytest.raises(KanonConfigError, match="pq_key"):
        make(pq_key="maybe")


def test_explorer_url_is_off_unless_set() -> None:
    assert make().explorer_url is None and make().redacted()["explorer_url"] is None
    env = {"KANON_CHAIN_ID": "1947", "KANON_RPC_URLS": "https://a.example", "KANON_RESOLVER_REGISTRY": BASE["resolver_registry"], "KANON_VDR": "ncedu"}
    assert KanonV2Config.from_environment({**env, "KANON_EXPLORER_URL": ""}).explorer_url is None
    c = KanonV2Config.from_environment({**env, "KANON_EXPLORER_URL": "https://explorer.example"})
    assert c.explorer_url == c.redacted()["explorer_url"] == "https://explorer.example"


@pytest.mark.parametrize("url", ["explorer.example", "ftp://explorer.example", "http://explorer.example"])
def test_explorer_url_follows_the_rpc_url_rules(url: str) -> None:
    with pytest.raises(KanonConfigError, match="explorer_url"):
        make(explorer_url=url)
