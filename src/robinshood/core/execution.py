"""Construct and dispose of the resources owned by a single module run."""

from __future__ import annotations

import os
from collections.abc import Iterator
from contextlib import contextmanager
from functools import partial
from pathlib import Path

from robinshood.core.cache import CacheStats
from robinshood.core.egress import EgressLog, logged_exec
from robinshood.core.http import build_client
from robinshood.core.redaction import proxy_secrets
from robinshood.core.shell import proxy_env, run_command
from robinshood.core.types import ModuleSpec, RunContext


@contextmanager
def module_context(
    spec: ModuleSpec,
    *,
    proxy: str | None = None,
    user_agent: str | None = None,
    timeout: float = 15.0,
    cache_dir: Path | None = None,
    cache_ttl: float = 0,
    tor_rotated: bool = False,
    options: dict | None = None,
) -> Iterator[RunContext]:
    if proxy or tor_rotated or spec.requires_key or spec.consumes in {"email", "phone", "username"}:
        cache_ttl = 0
    stats = CacheStats() if cache_ttl > 0 else None
    log = EgressLog()
    log.secrets = proxy_secrets(proxy)
    log.current_tor_rotated = tor_rotated
    execute = partial(run_command, env=proxy_env(proxy)) if proxy else run_command
    timeout = spec.http_timeout or timeout
    with build_client(
        timeout=timeout,
        proxy=proxy,
        user_agent=user_agent,
        cache_dir=cache_dir,
        cache_ttl=cache_ttl,
        cache_stats=stats,
        egress_log=log,
    ) as client:
        yield RunContext(
            http=client,
            env=dict(os.environ),
            options=options if options is not None else {},
            timeout=timeout,
            exec=logged_exec(execute, log, proxy),
            cache_stats=stats,
            egress_log=log,
        )
