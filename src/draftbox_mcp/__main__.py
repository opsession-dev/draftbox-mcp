"""Entry point: ``python -m draftbox_mcp`` or ``draftbox-mcp``."""

from __future__ import annotations

import argparse
import logging
import sys

from . import __version__
from .config import ConfigError, load_settings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="draftbox-mcp",
        description="Draft-only IMAP gateway for AI agents (MCP over Streamable HTTP). "
        "Configuration is read from DRAFTBOX_* environment variables; see README.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--check-config", action="store_true", help="validate the configuration and exit")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    try:
        settings = load_settings()
    except ConfigError as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return 2

    if args.check_config:
        print(f"configuration OK: {settings!r}")
        return 0

    import uvicorn

    from .server import UVICORN_OPTIONS, create_app

    app = create_app(settings)
    logging.getLogger(__name__).info(
        "draftbox-mcp %s listening on http://%s:%d/mcp (new drafts: %s)",
        __version__,
        settings.listen_host,
        settings.listen_port,
        settings.new_draft_allowlist.describe() if settings.new_draft_allowlist.enabled else "disabled",
    )
    uvicorn.run(
        app,
        host=settings.listen_host,
        port=settings.listen_port,
        log_level="info",
        **UVICORN_OPTIONS,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
