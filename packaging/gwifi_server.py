"""PyInstaller entry point for the headless gwifi backend sidecar."""

from gwifi.server import main

if __name__ == "__main__":
    raise SystemExit(main())
