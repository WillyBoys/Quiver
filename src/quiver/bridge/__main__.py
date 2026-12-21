"""Bridge entry point: serves the session API on the agents network (Blueprint §7.1)."""

import logging

import uvicorn

from quiver.bridge.app import create_app
from quiver.bridge.config import BridgeSettings


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    settings = BridgeSettings()
    app = create_app(settings)
    uvicorn.run(app, host=settings.host, port=settings.port, log_level="warning", access_log=False)


if __name__ == "__main__":
    main()
