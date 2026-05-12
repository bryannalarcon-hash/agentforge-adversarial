"""Allow `python -m agentforge ...` as a synonym for the `agentforge` script."""

from agentforge.cli import app

if __name__ == "__main__":  # pragma: no cover — covered by EvalSubAgent via CLI tests
    app()
