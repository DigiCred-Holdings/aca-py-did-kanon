from __future__ import annotations

import sys
import types

# ACA-Py calls nest_asyncio.apply() at import. On Python 3.14 that patched loop loses the current
# task, so every aiohttp timeout (web3's AsyncHTTPProvider) fails. ACA-Py 1.6 targets 3.13, the
# stub only keeps the 3.14 test venv usable.
if sys.version_info >= (3, 14) and "nest_asyncio" not in sys.modules:
    _stub = types.ModuleType("nest_asyncio")
    _stub.apply = lambda *args, **kwargs: None  # type: ignore[attr-defined]
    sys.modules["nest_asyncio"] = _stub
