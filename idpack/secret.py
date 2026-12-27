"""Passwords come from the environment or from a prompt. They are never written, printed or passed as options."""

import getpass
import os
import sys


def _can_type() -> bool:
    if not sys.stdin or not sys.stdin.isatty():
        return False
    if sys.platform == "win32":  # NUL also calls itself a terminal, and a prompt would wait there forever
        import ctypes
        import msvcrt

        handle = ctypes.c_void_p(msvcrt.get_osfhandle(sys.stdin.fileno()))
        return bool(ctypes.windll.kernel32.GetConsoleMode(handle, ctypes.byref(ctypes.c_ulong())))
    return True


class MissingSecret(RuntimeError):
    pass


def ask(env_name: str, prompt: str) -> str:
    value = os.environ.get(env_name, "")
    if value:
        return value
    if not _can_type():
        raise MissingSecret(f"Set {env_name}, or run this in a terminal to type it.")
    value = getpass.getpass(f"{prompt}: ")
    if not value:
        raise MissingSecret("Nothing was typed.")
    return value
