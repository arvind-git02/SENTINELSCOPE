"""SENTINELSCOPE Local LAN Agent CLI — connects outbound to your cloud-hosted dashboard."""

from __future__ import annotations

import argparse
import os

from sentinelscope.agent.worker import LanAgentWorker


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run SENTINELSCOPE Local LAN Scanning Agent")
    parser.add_argument(
        "--server",
        default=os.environ.get("SENTINELSCOPE_CLOUD_URL", ""),
        help="Cloud dashboard URL (e.g., https://sentinelscope.onrender.com)",
    )
    parser.add_argument(
        "--agent-id",
        default=os.environ.get("SENTINELSCOPE_AGENT_ID", ""),
        help="Enrolled Agent ID (e.g., agt-1a2b3c4d)",
    )
    parser.add_argument(
        "--token",
        default=os.environ.get("SENTINELSCOPE_AGENT_TOKEN", ""),
        help="Secret enrollment Bearer token",
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=2.0,
        help="Polling interval in seconds (default: 2.0)",
    )
    return parser.parse_args()


def main() -> None:
    args = _parse_args()
    server = args.server.strip()
    agent_id = args.agent_id.strip()
    token = args.token.strip()

    if not server:
        server = input("Cloud Server URL (e.g. https://your-app.onrender.com): ").strip()
    if not agent_id:
        agent_id = input("Agent ID (e.g. agt-xxxxxxxx): ").strip()
    if not token:
        token = input("Agent Secret Token: ").strip()

    if not server or not agent_id or not token:
        raise SystemExit("Server URL, Agent ID, and Agent Token are all required.")

    worker = LanAgentWorker(
        server_url=server,
        agent_id=agent_id,
        token=token,
        poll_interval=args.interval,
    )
    try:
        worker.run_forever()
    except KeyboardInterrupt:
        print("\n[AGENT] Stopped by operator.")


if __name__ == "__main__":
    main()
