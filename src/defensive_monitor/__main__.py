"""Entrypoint para execução via ``python -m defensive_monitor``."""

from .fim_entropy import main

if __name__ == "__main__":
    raise SystemExit(main())
