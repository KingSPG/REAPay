"""REAPay Binary Reverse Engineering package."""

from .analyzer import BinaryEngine, compute_entropy, extract_ascii_strings
from .dotnet import DotNetInspector
from .hex_inspector import inspect_file_hex, inspect_hex_and_entropy

__all__ = [
    "BinaryEngine",
    "DotNetInspector",
    "compute_entropy",
    "extract_ascii_strings",
    "inspect_file_hex",
    "inspect_hex_and_entropy",
]
