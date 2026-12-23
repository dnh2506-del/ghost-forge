"""1-Click Windows shortcut (.lnk) manager for ghost-forge background bridge.

100% Python stdlib. Creates shortcuts pointing directly to `pythonw.exe`
(no .bat/.cmd wrappers, no Windows Registry modifications, no hardcoded user paths).
Resolves real Desktop and Start Menu Programs directories (including OneDrive-redirected
folders on Windows 11) via COM `WScript.Shell` `SpecialFolders`.
"""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
from typing import Any, Callable

SHORTCUT_NAME = "Ghost Forge Bridge.lnk"
DEFAULT_BRIDGE_PORT = 8765
DEFAULT_IDLE_TIMEOUT = 1800
DEFAULT_LOG_FILE = "bridge.log"

PsRunner = Callable[[str, dict[str, str]], subprocess.CompletedProcess[str]]


class UnsupportedPlatformError(RuntimeError):
    """Raised when Windows shortcut management is called on a non-Windows platform."""


def _check_windows(platform: str | None = None) -> None:
    plat = platform if platform is not None else sys.platform
    if plat != "win32":
        raise UnsupportedPlatformError(
            f'Tinh nang shortcut ".lnk" chi ho tro Windows (nen tang hien tai: "{plat}").'
        )


def resolve_pythonw(executable: str | Path | None = None) -> Path:
    """Resolve pythonw.exe next to sys.executable, falling back to sys.executable."""
    exe = Path(executable if executable is not None else sys.executable)
    if exe.name.lower() == "pythonw.exe":
        return exe
    candidate = exe.with_name("pythonw.exe")
    if candidate.is_file():
        return candidate
    return exe


def _quote_win_arg(value: str) -> str:
    if not value:
        return '""'
    if any(ch in value for ch in (" ", "\t", '"')):
        escaped = value.replace('"', '\\"')
        return f'"{escaped}"'
    return value


def build_bridge_arguments(
    *,
    port: int = DEFAULT_BRIDGE_PORT,
    idle_timeout: int = DEFAULT_IDLE_TIMEOUT,
    log_file: str = DEFAULT_LOG_FILE,
) -> str:
    """Build argument string for `pythonw.exe cli.py serve --ws-only ...`."""
    port_i = int(port)
    idle_i = int(idle_timeout)
    if not (1 <= port_i <= 65535):
        raise ValueError(f"Port khong hop le: {port_i} (phai trong khoang 1-65535).")
    if idle_i < 0:
        raise ValueError(f"idle-timeout khong hop le: {idle_i} (phai >= 0).")
    return (
        f"cli.py serve --ws-only --port {port_i} "
        f"--idle-timeout {idle_i} --log-file {_quote_win_arg(str(log_file))}"
    )


def _default_ps_runner(
    script: str,
    env_vars: dict[str, str],
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env.update(env_vars)
    cmd = [
        "powershell.exe",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        script,
    ]
    return subprocess.run(
        cmd,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


_SPECIAL_FOLDERS_SCRIPT = (
    "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); "
    "$ws = New-Object -ComObject WScript.Shell; "
    'Write-Output ("DESKTOP=" + $ws.SpecialFolders("Desktop")); '
    'Write-Output ("PROGRAMS=" + $ws.SpecialFolders("Programs"))'
)

_CREATE_LNK_SCRIPT = (
    "$ErrorActionPreference = 'Stop'; "
    "$ws = New-Object -ComObject WScript.Shell; "
    "$lnk = $ws.CreateShortcut($env:GF_LNK_PATH); "
    "$lnk.TargetPath = $env:GF_TARGET_PATH; "
    "$lnk.Arguments = $env:GF_ARGUMENTS; "
    "$lnk.WorkingDirectory = $env:GF_WORKDIR; "
    "$lnk.Description = $env:GF_DESCRIPTION; "
    "$lnk.WindowStyle = 7; "
    "$lnk.Save()"
)


def get_special_folders(
    *,
    ps_runner: PsRunner | None = None,
    platform: str | None = None,
) -> dict[str, Path]:
    """Query real Desktop and Start Menu Programs folders via WScript.Shell."""
    _check_windows(platform)
    runner = ps_runner or _default_ps_runner
    proc = runner(_SPECIAL_FOLDERS_SCRIPT, {})
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        raise RuntimeError(
            f"Khong the doc SpecialFolders qua PowerShell (exit {proc.returncode}): {detail}"
        )

    found: dict[str, Path] = {}
    for line in (proc.stdout or "").splitlines():
        line = line.strip()
        if line.startswith("DESKTOP="):
            val = line[len("DESKTOP="):].strip()
            if val:
                found["desktop"] = Path(val)
        elif line.startswith("PROGRAMS="):
            val = line[len("PROGRAMS="):].strip()
            if val:
                found["startmenu"] = Path(val)

    if "desktop" not in found or "startmenu" not in found:
        raise RuntimeError(
            "PowerShell khong tra ve du duong dan Desktop va Start Menu Programs."
        )
    return found


def create_lnk_file(
    lnk_path: str | Path,
    *,
    target_path: str | Path,
    arguments: str,
    working_dir: str | Path,
    description: str = "Ghost Forge background WebSocket bridge",
    ps_runner: PsRunner | None = None,
    platform: str | None = None,
) -> Path:
    """Create a .lnk shortcut passing all dynamic values strictly via environment variables."""
    _check_windows(platform)
    dest = Path(lnk_path)
    runner = ps_runner or _default_ps_runner
    env_vars = {
        "GF_LNK_PATH": str(dest),
        "GF_TARGET_PATH": str(target_path),
        "GF_ARGUMENTS": str(arguments),
        "GF_WORKDIR": str(working_dir),
        "GF_DESCRIPTION": str(description),
    }
    proc = runner(_CREATE_LNK_SCRIPT, env_vars)
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        raise RuntimeError(
            f'Khong the tao shortcut "{dest}" (exit {proc.returncode}): {detail}'
        )
    return dest


def _default_project_root() -> Path:
    return Path(__file__).resolve().parent


def install_shortcuts(
    *,
    project_root: str | Path | None = None,
    desktop_only: bool = False,
    startmenu_only: bool = False,
    port: int = DEFAULT_BRIDGE_PORT,
    idle_timeout: int = DEFAULT_IDLE_TIMEOUT,
    log_file: str = DEFAULT_LOG_FILE,
    executable: str | Path | None = None,
    ps_runner: PsRunner | None = None,
    platform: str | None = None,
) -> dict[str, Any]:
    """Install Desktop and/or Start Menu .lnk shortcuts for Ghost Forge Bridge."""
    _check_windows(platform)
    if desktop_only and startmenu_only:
        raise ValueError("Khong the dung dong thoi --desktop-only va --startmenu-only.")

    root = Path(project_root if project_root is not None else _default_project_root()).resolve()
    target = resolve_pythonw(executable)
    arguments = build_bridge_arguments(
        port=port,
        idle_timeout=idle_timeout,
        log_file=log_file,
    )
    folders = get_special_folders(ps_runner=ps_runner, platform=platform)

    targets: list[tuple[str, Path]] = []
    if not startmenu_only:
        targets.append(("desktop", folders["desktop"] / SHORTCUT_NAME))
    if not desktop_only:
        targets.append(("startmenu", folders["startmenu"] / SHORTCUT_NAME))

    created: dict[str, str] = {}
    for label, lnk_path in targets:
        create_lnk_file(
            lnk_path,
            target_path=target,
            arguments=arguments,
            working_dir=root,
            ps_runner=ps_runner,
            platform=platform,
        )
        created[label] = str(lnk_path)

    return {
        "installed": True,
        "shortcut_name": SHORTCUT_NAME,
        "python_target": str(target),
        "working_dir": str(root),
        "arguments": arguments,
        "port": int(port),
        "idle_timeout": int(idle_timeout),
        "shortcuts": created,
    }


def uninstall_shortcuts(
    *,
    ps_runner: PsRunner | None = None,
    platform: str | None = None,
) -> dict[str, Any]:
    """Remove Ghost Forge Bridge .lnk shortcuts from Desktop and Start Menu Programs."""
    _check_windows(platform)
    folders = get_special_folders(ps_runner=ps_runner, platform=platform)
    removed: dict[str, str] = {}
    missing: dict[str, str] = {}
    for label in ("desktop", "startmenu"):
        lnk_path = folders[label] / SHORTCUT_NAME
        if lnk_path.is_file():
            lnk_path.unlink()
            removed[label] = str(lnk_path)
        else:
            missing[label] = str(lnk_path)
    return {
        "uninstalled": True,
        "removed": removed,
        "not_found": missing,
    }


def shortcut_status(
    *,
    executable: str | Path | None = None,
    ps_runner: PsRunner | None = None,
    platform: str | None = None,
) -> dict[str, Any]:
    """Inspect presence of Desktop and Start Menu .lnk shortcuts."""
    _check_windows(platform)
    folders = get_special_folders(ps_runner=ps_runner, platform=platform)
    python_target = resolve_pythonw(executable)
    status: dict[str, dict[str, Any]] = {}
    for label in ("desktop", "startmenu"):
        lnk_path = folders[label] / SHORTCUT_NAME
        status[label] = {
            "path": str(lnk_path),
            "exists": lnk_path.is_file(),
        }
    return {
        "shortcut_name": SHORTCUT_NAME,
        "python_target": str(python_target),
        "shortcuts": status,
    }
