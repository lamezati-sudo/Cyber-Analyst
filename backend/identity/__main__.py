"""Public fictional example, without a database or provider account."""

import argparse
import sys
from pathlib import Path

from .handoff import TIMES, history, inputs, render
from .sources import canonical


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--through", choices=TIMES, default=TIMES[-1])
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    try:
        catalog, events = inputs(Path(__file__).resolve().parents[2], args.through)
        reports = history(events, catalog["scope"], args.through)
    except (KeyError, ValueError, TypeError, OverflowError, OSError, RecursionError):
        parser.exit(2, "Identity replay failed. Check the pinned synthetic inputs.\n")
    sys.stdout.buffer.write(canonical(reports) + b"\n" if args.json else render(reports).encode())


if __name__ == "__main__":
    main()
