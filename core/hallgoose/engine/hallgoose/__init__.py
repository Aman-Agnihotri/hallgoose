"""Hallgoose guard engine.

One engine makes every hook decision for every harness. Wrappers send it a
normalised JSON request and translate its verdict into the harness's format.
Standard library only; Python 3.11 or newer (tomllib).
"""

__version__ = "0.2.10"
