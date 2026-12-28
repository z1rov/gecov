from .amsi_bypass import AmsiBypass
from .etw_bypass import EtwBypass
from .helpers import EvasonHelpers

EVASIONS = {
    "amsi-bypass": AmsiBypass,
    "etw-bypass": EtwBypass,
}

__all__ = ["AmsiBypass", "EtwBypass", "EvasonHelpers", "EVASIONS"]
