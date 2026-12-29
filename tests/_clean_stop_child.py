"""Real-process, real-signal child for `tests/test_agent_clean_stop.py`.

Executed by `sys.executable` as its own process — the point of the whole file is that
nothing here is faked at the process level: a real `main()` entry, a real pidfile, a real
`time.sleep` between ticks, and a real SIGTERM/SIGINT sent by the parent. The only seam is
the device itself: the site block aims at 127.0.0.1:1 (connect-refused is instant and
offline), which the loop absorbs as a failed tick exactly as a dead site terminal is
absorbed — a refused tick must not be able to stop the loop, and proving THAT needs no
device.

argv: the usual `gateclerk` argv tail (`agent run --site ... --config ... ...`).
"""

from __future__ import annotations

from gateclerk.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
