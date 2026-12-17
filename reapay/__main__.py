"""Allow running `python3 -m reapay ...` directly."""

from .cli import cli_entrypoint

if __name__ == "__main__":
    raise SystemExit(cli_entrypoint())
