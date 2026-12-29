"""[NEW DRAFT] Read-only Windows Group Policy check. Firefox merges registry policies (HKLM / HKCU \\SOFTWARE\\Policies\\Mozilla\\Firefox) over
distribution\\policies.json, so a machine policy can add or change what FoxEdge's own policy file says. This module only looks whether either key
exists (it never reads values and never writes). The registry access is injected so tests need no Windows."""
from __future__ import annotations

import sys

KEY = r"SOFTWARE\Policies\Mozilla\Firefox"
HIVES = ("HKLM", "HKCU")
MESSAGE = ("Windows Group Policy key {hive}\\" + KEY + " exists. Group Policy overrides distribution\\policies.json, so Firefox may behave differently "
           "from what FoxEdge's policy file says (extensions, proxy, telemetry or update settings can be changed by that key). Review it with "
           "gpedit.msc / regedit, or about:policies in this Firefox.")


def winreg_exists(hive: str, path: str) -> bool:
    """True when the key exists. Any other error (access denied is still 'exists' as far as we can tell) is not guessed at: only a missing key is False."""
    import winreg
    root = {"HKLM": winreg.HKEY_LOCAL_MACHINE, "HKCU": winreg.HKEY_CURRENT_USER}[hive]
    try:
        winreg.CloseKey(winreg.OpenKey(root, path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY))
        return True
    except FileNotFoundError:
        return False
    except PermissionError:
        return True


def findings(exists=None, platform: str | None = None) -> list[str]:
    """One warning per hive whose Firefox policy key exists. Empty off Windows and for a clean machine."""
    if (sys.platform if platform is None else platform) != "win32":
        return []
    exists = exists or winreg_exists
    return [MESSAGE.format(hive=hive) for hive in HIVES if exists(hive, KEY)]
