

from __future__ import annotations
from .interactive import module_compare
from .deps import sys, time
from .constants import __website__
from .interactive import module_about, module_authkeys, module_banner, module_baseline, module_client, module_export_last, module_full, module_hostkeys, module_listen, module_settings, module_sshd
from .ui import C, _NO_COLOR, banner, clear, color, err, pause, terminal_width, warn

# ═══════════════════════════════════════════════════════════════
# MENU
# ═══════════════════════════════════════════════════════════════

_MENU_ITEMS = [
    ("1",  C.GREEN,   "Full Local Audit",    "all local modules + score"),
    ("2",  C.CYAN,    "sshd_config Audit",   "hardening checks + drop-in fix"),
    ("3",  C.CYAN,    "Host Key Inventory",  "types, bits, fingerprints, perms"),
    ("4",  C.CYAN,    "Authorized Keys",     "users' keys, options, duplicates"),
    ("5",  C.CYAN,    "Client Config",       "ssh_config, ~/.ssh/config, identities"),
    ("6",  C.MAGENTA, "Banner Probe",        "read SSH version string (no auth)"),
    ("7",  C.MAGENTA, "Listening Sockets",   "ss / netstat / /proc/net"),
    ("8",  C.MAGENTA, "Baseline / Diff",     "snapshot & detect drift"),
    ("9",  C.BLUE,    "Export Last Report",  "TXT / Markdown / JSON / CSV"),
    ("C",  C.CYAN,    "Compare Reports",     "what is new, what was resolved"),
    ("S",  C.YELLOW,  "Settings",            "paths, timeout, RSA minimum ..."),
    ("A",  C.YELLOW,  "About",               "version & scoring model"),
    ("X",  C.RED,     "Exit",                ""),
]

_DISPATCH = {
    "1": module_full, "2": module_sshd, "3": module_hostkeys, "4": module_authkeys,
    "5": module_client, "6": module_banner, "7": module_listen, "8": module_baseline,
    "9": module_export_last, "C": module_compare, "S": module_settings, "A": module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if _NO_COLOR else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            choice = "X"
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            except Exception as e:
                err(f"Unexpected error: {e.__class__.__name__}: {e}")
            try:
                pause()
            except EOFError:
                sys.exit(0)
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
