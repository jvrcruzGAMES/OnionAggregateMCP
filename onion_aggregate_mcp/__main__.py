"""CLI entrypoint for OnionAggregateMCP HTTP MCP server."""

from __future__ import annotations

import argparse
import sys

from onion_aggregate_mcp.server import create_mcp_server


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="onion-aggregate-mcp",
        description="HTTP MCP server for Tor search engines & Playwright browser over Tor.",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Host interface to bind (default: 127.0.0.1)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8765,
        help="HTTP port to listen on (default: 8765)",
    )
    parser.add_argument(
        "--path",
        default="/mcp",
        help="Streamable HTTP endpoint path (default: /mcp)",
    )
    parser.add_argument(
        "--headed",
        action="store_true",
        help="Run Chromium with a visible window instead of headless mode.",
    )
    parser.add_argument(
        "--onion-only",
        action="store_true",
        help="Block all non-.onion HTTP/HTTPS requests in browser and tor_fetch.",
    )
    parser.add_argument(
        "--lazy-tor",
        action="store_true",
        help="Do not start Tor on server boot; start it lazily on the first tool call.",
    )
    parser.add_argument(
        "--stateless",
        action="store_true",
        help="Run Streamable HTTP in stateless mode.",
    )
    args = parser.parse_args(argv)

    mcp = create_mcp_server(
        headless=not args.headed,
        onion_only=args.onion_only,
        start_tor_on_boot=not args.lazy_tor,
    )
    mcp.run(
        transport="streamable-http",
        host=args.host,
        port=args.port,
        streamable_http_path=args.path,
        stateless_http=args.stateless,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
