

from __future__ import annotations
from .interrupt import single_interrupt
from .deps import os, sys, traceback
from .cli import cli_main
from .menu import main_menu
from .ui import C, color

# ═══════════════════════════════════════════════════════════════
# ENTRY POINT
# ═══════════════════════════════════════════════════════════════

def main() -> None:
    single_interrupt()
    if len(sys.argv) > 1:
        try:
            rc = cli_main()
            sys.stdout.flush()
            sys.exit(rc)
        except KeyboardInterrupt:
            print("\n[!] Interrupted.", file=sys.stderr)
            sys.exit(130)
        except BrokenPipeError:
            try:
                os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
            except OSError:
                pass
            sys.exit(0)
        except Exception as e:
            print(f"[ERROR] {e.__class__.__name__}: {e}", file=sys.stderr)
            sys.exit(1)
    else:
        try:
            main_menu()
        except (KeyboardInterrupt, EOFError):
            print(color("\n\n  [!] Interrupted. Goodbye!\n", C.YELLOW))
            sys.exit(0)
        except Exception as e:
            print(color(f"\n  [✘] Fatal error: {e}", C.RED))
            traceback.print_exc()
            sys.exit(1)
