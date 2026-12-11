"""Signature-agnostic caller: fills params by name from a context dict."""
from __future__ import annotations
import inspect
import logging
from typing import Any, Dict, Optional

log = logging.getLogger("net_scan.adapter")


def _match(name: str, ctx: Dict[str, Any]) -> Optional[Any]:
    if name in ctx:
        return ctx[name]
    low = name.lower()
    for key, val in ctx.items():
        kl = key.lower()
        if kl == low or kl in low or low in kl:
            return val
    return None


def smart_call(fn, context: Dict[str, Any], default: Any = None,
               label: str = "") -> Any:
    if fn is None:
        return default
    name = label or getattr(fn, "__name__", "?")

    try:
        sig = inspect.signature(fn)
    except (ValueError, TypeError):
        try:
            return fn()
        except Exception:  # noqa: BLE001
            return default

    args: list = []
    kwargs: dict = {}
    for pname, param in sig.parameters.items():
        if param.kind in (inspect.Parameter.VAR_POSITIONAL,
                          inspect.Parameter.VAR_KEYWORD):
            continue
        val = _match(pname, context)
        if val is None and param.default is inspect.Parameter.empty:
            log.debug("%s: missing required param %r", name, pname)
            return default
        if val is None:
            continue
        if param.kind == inspect.Parameter.POSITIONAL_ONLY:
            args.append(val)
        else:
            kwargs[pname] = val

    try:
        return fn(*args, **kwargs)
    except TypeError as e:
        log.debug("%s: TypeError %s", name, e)
        return default
    except Exception as e:  # noqa: BLE001
        log.warning("%s failed: %s", name, e)
        return default


def smart_call_per_device(fn, devices, context: Dict[str, Any],
                          label: str = "") -> None:
    if fn is None:
        return
    try:
        params = set(inspect.signature(fn).parameters)
    except (ValueError, TypeError):
        return
    if "ip" in params or "host" in params:
        for d in devices:
            ctx = dict(context)
            ctx.update({"ip": d.get("ip"), "host": d.get("ip"),
                        "device": d, "dev": d,
                        "hostname": d.get("hostname")})
            smart_call(fn, ctx, label=label)
    else:
        ctx = dict(context)
        ctx.update({"devices": devices, "hosts": devices,
                    "targets": devices})
        smart_call(fn, ctx, label=label)