from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from acapy_agent.config.injection_context import InjectionContext


async def setup(context: "InjectionContext") -> None:
    from did_kanon.v2_0 import setup as setup_v2

    await setup_v2(context)
