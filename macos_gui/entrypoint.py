"""Shared executable, separate entry points: only the desktop process loads Tk."""

import sys
from pathlib import Path


if not getattr(sys, "frozen", False):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--tunnel-worker":
        from pyvpn.macos_worker import main

        raise SystemExit(main(sys.argv[2]))

    from pyvpn.macos_gui import main

    raise SystemExit(main())
