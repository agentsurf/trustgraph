"""Thin audit SDK: builds classed events from the registry's classes."""

from . import classes
from ._contract import OUTCOMES, PRINCIPAL_KINDS, REGISTRY_DIGEST
from ._fields import ContractError
from .canonical import CanonicalError, canonicalize, hash_hex, parse_json
from .core import Draft, PayloadRef, Principal

__all__ = [
    "classes",
    "OUTCOMES",
    "PRINCIPAL_KINDS",
    "REGISTRY_DIGEST",
    "CanonicalError",
    "ContractError",
    "Draft",
    "PayloadRef",
    "Principal",
    "canonicalize",
    "hash_hex",
    "parse_json",
]
