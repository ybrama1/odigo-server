"""Example: run a receive-only Odigo server and print every request.

Usage: python3 examples/run_server.py [port ...]
(same as ``python -m odigo_server --port N``; default ports 2562 and 80)
"""

import sys

from odigo_server.cli import main

if __name__ == "__main__":
    ports = [a for p in sys.argv[1:] for a in ("--port", p)]
    sys.exit(main(ports))
