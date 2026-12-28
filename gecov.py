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

def techniques():
    try:
        from evasions import EVASIONS
        return sorted(EVASIONS.keys())
    except Exception:
        return ["reflection", "hash_api", "peb_spoof", "ekko_sleep"]

def choices_for(opt):
    return {
        "-t": techniques(),
        "-c": ["aes", "xor", "rc4"],
    }.get(opt)

def option_help(opt):
    return {
        "-t": "Technique to apply, comma-separated",
        "-c": "Encryption method",
        "-s": "Path to the raw shellcode .bin file",
        "-o": "Output base name without extension",
        "-d": "Sleep seconds before execution",
        "-a": "Patch AMSI before executing",
        "-e": "Patch ETW before executing",
        "-k": "Abort if a sandbox is detected",
        "-x": "Compile the generated .cs to .exe",
    }.get(opt)

def show_option_help(opt):
    vals = choices_for(opt)
    desc = option_help(opt)
    print(f"[INFO] {opt}: {desc}")
    if vals:
        print("[INFO] values:")
        for v in vals:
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
    p.add_argument("-t", dest="technique", required=True,
                   help="Technique to apply")
    p.add_argument("-s", dest="shellcode", required=True, help="Shellcode .bin path")
    p.add_argument("-c", dest="encrypt", default="aes",
                   choices=choices_for("-c"), help="Encryption method")
    p.add_argument("-o", dest="output", required=True, help="Output base name")
    p.add_argument("-d", dest="delay", type=int, default=0, help="Sleep seconds")
    p.add_argument("-a", dest="amsi", action="store_true", help="Patch AMSI")
    p.add_argument("-e", dest="etw", action="store_true", help="Patch ETW")
    p.add_argument("-k", dest="sandbox_check", action="store_true", help="Sandbox check")
    p.add_argument("-x", dest="compile", action="store_true", help="Compile to .exe")
    return p

def show_examples():
    print("examples:")
    print("  gecov -t reflection -s payload.bin -c aes -o dropper")
    print("  gecov -t reflection,hash_api,ekko_sleep -s payload.bin -o dropper -d 5")
    print("  gecov -t peb_spoof -s payload.bin -c xor -o dropper -a -e -k -x")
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
