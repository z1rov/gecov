#!/usr/bin/env python3
import argparse
import sys

VERSION = "1.0.0"

BANNER = r"""
                                 
_______ ____________________   __
__  __ `/  _ \  ___/  __ \_ | / /
_  /_/ //  __/ /__ / /_/ /_ |/ / 
_\__, / \___/\___/ \____/_____/  
/____/
"""

def banner():
    lines = BANNER.strip("\n").splitlines()
    width = max(len(l) for l in lines)
    print("\n".join(lines))
    print(f"{' ' * (width - len(f'v{VERSION}'))}v{VERSION}")
    print()

TECHNIQUES_MAP = {
    "amsi-bypass": {"sw4": "--amsi-bypass", "desc": "AMSI Bypass (patch AmsiScanBuffer)"},
    "etw-bypass": {"sw4": "--etw-bypass", "desc": "ETW Patch (patch EtwEventWrite)"},
    "unhook-ntdll": {"sw4": "--unhook-ntdll", "desc": "ntdll Unhooking (remap .text from KnownDlls)"},
    "anti-debug": {"sw4": "--anti-debug", "desc": "Anti-Debug (6 checks)"},
    "resolve-ssn": {"sw4": "--resolve recycled", "desc": "SSN Resolution RecycledGate"},
    "indirect-syscalls": {"sw4": "--method randomized", "desc": "Randomized indirect syscall invocation"},
    "encrypt-ssn": {"sw4": "--encrypt-ssn", "desc": "XOR encrypted SSN at rest"},
    "obfuscate": {"sw4": "--obfuscate", "desc": "Stub reorder + junk instructions"},
}

def techniques():
    return sorted(TECHNIQUES_MAP.keys())

def choices_for(opt):
    return {
        "--technique": techniques(),
        "--encrypt": ["aes", "xor", "rc4"],
    }.get(opt)

def option_help(opt):
    return {
        "--technique": "Evasion technique, comma-separated",
        "--encrypt": "Encryption method",
        "--shellcode": "Path to raw shellcode .bin file",
        "--output": "Output base name without extension",
        "--delay": "Sleep seconds before execution",
        "--amsi": "Enable AMSI bypass",
        "--etw": "Enable ETW bypass",
        "--sandbox-check": "Abort if sandbox detected",
        "--compile": "Compile generated .cs to .exe",
    }.get(opt)

def show_option_help(opt):
    vals = choices_for(opt)
    desc = option_help(opt)
    print(f"[INFO] {opt}: {desc}")
    if vals:
        print("[INFO] values:")
        for v in vals:
            if opt == "--technique" and v in TECHNIQUES_MAP:
                print(f"       {v:20} ({TECHNIQUES_MAP[v]['desc']})")
            else:
                print(f"       {v}")
    print()

def build_parser():
    p = argparse.ArgumentParser(
        prog="gecov",
        add_help=False,
        usage=argparse.SUPPRESS,
        description="Evasion artifact generator for operators",
    )
    p.add_argument("-h", "--help", action="help", help="Show help")
    p.add_argument("-V", "--version", action="version",
                   version=f"gecov {VERSION}", help="Show version")
    p.add_argument("--technique", dest="technique", required=True,
                   help="Evasion technique, comma-separated")
    p.add_argument("--shellcode", dest="shellcode", required=True,
                   help="Path to raw shellcode .bin file")
    p.add_argument("--encrypt", dest="encrypt", default="aes",
                   choices=choices_for("--encrypt"), help="Encryption method")
    p.add_argument("--output", dest="output", required=True,
                   help="Output base name without extension")
    p.add_argument("--delay", dest="delay", type=int, default=0,
                   help="Sleep seconds before execution")
    p.add_argument("--amsi", dest="amsi", action="store_true",
                   help="Enable AMSI bypass")
    p.add_argument("--etw", dest="etw", action="store_true",
                   help="Enable ETW bypass")
    p.add_argument("--sandbox-check", dest="sandbox_check", action="store_true",
                   help="Abort if sandbox detected")
    p.add_argument("--compile", dest="compile", action="store_true",
                   help="Compile generated .cs to .exe")
    return p

def show_examples():
    print("examples:")
    print("  gecov --technique amsi-bypass --shellcode payload.bin --output loader")
    print("  gecov --technique amsi-bypass,etw-bypass,unhook-ntdll --shellcode payload.bin --output loader --delay 5")
    print("  gecov --technique indirect-syscalls,encrypt-ssn,obfuscate --shellcode payload.bin --output loader --amsi --etw --compile")
    print()

def main():
    banner()

    for i, a in enumerate(sys.argv):
        if a in ("-h", "--help") and i > 0 and sys.argv[i - 1].startswith("-"):
            opt = sys.argv[i - 1]
            if opt not in ("-h", "--help", "-V", "--version"):
                show_option_help(opt)
                sys.exit(0)

    parser = build_parser()
    if "-h" in sys.argv or "--help" in sys.argv:
        parser.print_help()
        show_examples()
        sys.exit(0)

    args = parser.parse_args()
    print("[INFO] not implemented yet")

if __name__ == "__main__":
    main()
