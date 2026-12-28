from .amsi_bypass import AmsiBypass
from .etw_bypass import EtwBypass
from .unhook_ntdll import UnhookNtdll
from .helpers import EvasonHelpers

EVASIONS = {
    "amsi-bypass": AmsiBypass,
    "etw-bypass": EtwBypass,
    "unhook-ntdll": UnhookNtdll,
}

__all__ = ["AmsiBypass", "EtwBypass", "UnhookNtdll", "EvasonHelpers", "EVASIONS"]
