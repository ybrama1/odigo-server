"""Odigo message classes, one module per family.

base      - the CNwMessage / request-chain / response-chain classes
session   - login, registration, reconnect, sync, keepalive, away, position
friends   - buddy and friend-list management
queries   - presence, user lookup, search, offline, notes, ads, plugins
instant   - the opcode-41 instant message family (kind-byte dispatch)
"""

from . import base, friends, instant, queries, session  # noqa: F401
