"""Exceptions raised on purpose by the core (pure Python, no Binary Ninja imports)."""

from __future__ import annotations

__all__ = ["ApiTyperError", "LimitError", "NewerVersionError", "ParseError"]


class ApiTyperError(Exception):
    """Base class of every exception the core raises deliberately."""


class ParseError(ApiTyperError, ValueError):
    """Untrusted input (memory contents, metadata, result files, settings) is malformed."""


class LimitError(ParseError):
    """Input exceeds one of the hard safety limits (sizes, counts, nesting depth)."""


class NewerVersionError(ParseError):
    """A stored document was written by a newer version of API Typer (a format version this build does not read)."""
