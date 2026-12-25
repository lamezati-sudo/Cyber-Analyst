"""Run the public endpoint exercise without credentials."""

import argparse
import sys
from pathlib import Path

from backend.identity.handoff import TIMES
from backend.identity.sources import canonical

from .handoff import render
from .replay import investigate


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--through", choices=TIMES, default=TIMES[1])
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    try:
        result = investigate(Path(__file__).resolve().parents[2], args.through)
        output = canonical(result) + b"\n" if args.json else render(result).encode()
    except (KeyError, TypeError, ValueError, OverflowError, OSError, RecursionError):
        parser.exit(2, "Check the pinned local evidence and cutoff.\n")
    sys.stdout.buffer.write(output)


if __name__ == "__main__":
    main()
