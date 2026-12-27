"""Entry point: python -m idpack <command>. Each command lives in its own module with a main(argv)."""

import importlib
import sys

COMMANDS = {
    "report": "who has access to what, from Keycloak or Entra (read-only)",
    "inventory": "the inventory and declaration workbook: make, check, print",
    "keycloak": "set up a Keycloak realm from a settings file (shows the plan first)",
    "demo": "a made-up clinic with single sign-on and MFA, live on this computer",
}


def usage() -> str:
    lines = ["Usage: python -m idpack <command> [options]", ""]
    lines += [f"  {name:<10} {text}" for name, text in COMMANDS.items()]
    lines += ["", "Help for one command: python -m idpack <command> --help"]
    return "\n".join(lines)


def main(argv: list[str]) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(usage())
        return 0
    if argv[0] not in COMMANDS:
        print(f"Unknown command: {argv[0]}\n\n{usage()}", file=sys.stderr)
        return 2
    module = importlib.import_module(f"idpack.{argv[0]}")
    return module.main(argv[1:]) or 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except KeyboardInterrupt:
        sys.exit(130)
