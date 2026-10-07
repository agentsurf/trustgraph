"""Thin audit SDK: builds classed events from the registry's classes."""

from . import classes
from ._contract import OUTCOMES, PRINCIPAL_KINDS, REGISTRY_DIGEST
from ._fields import ContractError
from .canonical import CanonicalError, canonicalize, hash_hex, parse_json
from .core import Draft, PayloadRef, Principal
from .correlation import Correlation, correlation
from .emitter import Emitter, NotRecorded

__all__ = [
    "classes",
    "OUTCOMES",
    "PRINCIPAL_KINDS",
    "REGISTRY_DIGEST",
    "CanonicalError",
    "ContractError",
    "Correlation",
    "Draft",
    "Emitter",
    "NotRecorded",
    "PayloadRef",
    "Principal",
    "canonicalize",
    "correlation",
    "hash_hex",
    "parse_json",
]
