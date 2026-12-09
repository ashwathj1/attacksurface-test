"""Asyncio orchestrator launching all enabled exposed network service simulators."""

from __future__ import annotations

import asyncio
import os

from services.simulators import SERVICE_REGISTRY
from shared.scenario_config import ScenarioConfig


async def run_services(host: str = "0.0.0.0") -> None:
    cfg = ScenarioConfig()
    servers: list[asyncio.base_events.Server] = []

    for scenario_id, env_var, default_port, handler in SERVICE_REGISTRY:
        if not cfg.is_enabled(scenario_id):
            print(f"[network-services] {scenario_id} disabled in config, skipping")
            continue
        port = int(os.environ.get(env_var, str(default_port)))
        srv = await asyncio.start_server(handler, host, port)
        servers.append(srv)
        print(f"[network-services] {scenario_id} listening on {host}:{port}")

    if not servers:
        print("[network-services] no simulated network services enabled; idling")
        while True:
            await asyncio.sleep(60)

    await asyncio.gather(*(srv.serve_forever() for srv in servers))


def main() -> None:
    host = os.environ.get("SERVICES_HOST", "0.0.0.0")
    asyncio.run(run_services(host=host))


if __name__ == "__main__":
    main()
