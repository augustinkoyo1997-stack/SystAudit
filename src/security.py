import ctypes
import json
import logging
import platform
import subprocess

logger = logging.getLogger(__name__)

# Aucune commande système ne doit pouvoir bloquer l'audit indéfiniment.
DEFAULT_COMMAND_TIMEOUT = 60


def _run(*args, **kwargs):
    """subprocess.run avec un délai maximal par défaut.

    subprocess.TimeoutExpired hérite de SubprocessError : les fonctions
    d'audit existantes la traitent déjà comme une vérification indisponible.
    """
    kwargs.setdefault("timeout", DEFAULT_COMMAND_TIMEOUT)
    kwargs.setdefault("stdin", subprocess.DEVNULL)
    kwargs.setdefault("creationflags", getattr(subprocess, "CREATE_NO_WINDOW", 0))
    return subprocess.run(*args, **kwargs)

def is_administrator():
    """Check whether the current process has administrator/root privileges."""
    if platform.system() == "Windows":
        return bool(ctypes.windll.shell32.IsUserAnAdmin())

    try:
        import os
        return os.geteuid() == 0
    except AttributeError:
        return False


def get_security_info():
    """Return basic security information about the current system."""
    return {
        "operating_system": platform.system(),
        "hostname": platform.node(),
        "administrator": is_administrator(),
    }



def get_local_administrators():
    """Return local members of the Windows Administrators group."""
    if platform.system() != "Windows":
        return []

    try:
        result = _run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "Get-LocalGroupMember -SID 'S-1-5-32-544' | "
                "Select-Object -ExpandProperty Name",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )

        if result.returncode != 0:
            return []

        return [
            line.strip()
            for line in result.stdout.splitlines()
            if line.strip()
        ]

    except (OSError, subprocess.SubprocessError):
        return []


def get_local_users():
    """Return local Windows user accounts."""
    if platform.system() != "Windows":
        return []

    try:
        result = _run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "Get-LocalUser | Select-Object -ExpandProperty Name",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )

        if result.returncode != 0:
            return []

        return [
            line.strip()
            for line in result.stdout.splitlines()
            if line.strip()
        ]

    except (OSError, subprocess.SubprocessError):
        return []



def get_disabled_users():
    """Return disabled local Windows user accounts."""
    if platform.system() != "Windows":
        return []

    try:
        result = _run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "Get-LocalUser | "
                "Where-Object {$_.Enabled -eq $false} | "
                "Select-Object -ExpandProperty Name",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )

        if result.returncode != 0:
            return []

        return [
            line.strip()
            for line in result.stdout.splitlines()
            if line.strip()
        ]

    except (OSError, subprocess.SubprocessError):
        return []


def get_firewall_status():
    """Return the Windows Firewall status for all network profiles."""
    if platform.system() != "Windows":
        return None

    try:
        result = _run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "Get-NetFirewallProfile | "
                "Select-Object Name, Enabled | "
                "ConvertTo-Json -Compress",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )

        if result.returncode != 0 or not result.stdout.strip():
            return None

        data = json.loads(result.stdout)

        if isinstance(data, dict):
            data = [data]

        return {
            profile["Name"]: bool(profile["Enabled"])
            for profile in data
            if "Name" in profile and "Enabled" in profile
        }

    except (OSError, subprocess.SubprocessError, ValueError, json.JSONDecodeError):
        return None


def _decode_antivirus_state(product_state):
    """Décode le champ productState de Windows Security Center.

    Le bit 0x1000 indique que la protection temps réel est active et le
    bit 0x10 que les signatures sont périmées (convention documentée par la
    communauté ; Microsoft ne publie pas de spécification officielle).
    """
    try:
        value = int(product_state)
    except (TypeError, ValueError):
        return {"enabled": None, "up_to_date": None}

    return {
        "enabled": bool(value & 0x1000),
        "up_to_date": not bool(value & 0x10),
    }


def get_antivirus_status():
    """Return the status of installed antivirus products."""
    if platform.system() != "Windows":
        return None

    try:
        result = _run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "Get-CimInstance -ErrorAction Stop -Namespace root/SecurityCenter2 "
                "-ClassName AntivirusProduct | "
                "Select-Object displayName, productState | "
                "ConvertTo-Json -Compress",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )

        if result.returncode != 0:
            return None
        if not result.stdout.strip():
            return []

        data = json.loads(result.stdout)

        if isinstance(data, dict):
            data = [data]

        return [
            {
                "name": antivirus.get("displayName", ""),
                "state": antivirus.get("productState"),
                **_decode_antivirus_state(antivirus.get("productState")),
            }
            for antivirus in data
            if antivirus.get("displayName")
        ]

    except (OSError, subprocess.SubprocessError, ValueError, json.JSONDecodeError):
        return None


def get_windows_updates():
    """Return recently installed Windows updates."""
    if platform.system() != "Windows":
        return []

    try:
        result = _run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "Get-HotFix | "
                "Sort-Object InstalledOn -Descending | "
                "Select-Object -First 20 HotFixID, Description, InstalledOn | "
                "ConvertTo-Json -Compress",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )

        if not result.stdout.strip():
            return []

        data = json.loads(result.stdout)

        if isinstance(data, dict):
            data = [data]

        return [
            {
                "id": update.get("HotFixID", ""),
                "description": update.get("Description", ""),
                "installed_on": update.get("InstalledOn"),
            }
            for update in data
            if update.get("HotFixID")
        ]

    except (OSError, subprocess.SubprocessError, ValueError, json.JSONDecodeError):
        return []


def get_password_policy():
    """Return the local Windows password and account lockout policy."""
    if platform.system() != "Windows":
        return {}

    try:
        result = _run(
            ["net", "accounts"],
            capture_output=True,
            text=True,
            encoding="cp850",
            errors="replace",
            check=False,
        )

        policy = {}

        for line in result.stdout.splitlines():
            line = line.strip()

            if ":" in line:
                key, value = line.split(":", 1)
                key = key.strip()
                value = value.strip()

                policy[key] = value

        return policy

    except (OSError, subprocess.SubprocessError):
        return {}


def get_logged_in_users():
    """Return users currently logged into the Windows system."""
    if platform.system() != "Windows":
        return []

    try:
        result = _run(
            ["quser"],
            capture_output=True,
            text=True,
            encoding="cp850",
            errors="replace",
            check=False,
        )

        if result.returncode != 0:
            return []

        users = []

        for line in result.stdout.splitlines():
            line = line.strip()

            if not line:
                continue

            if line.lower().startswith("nom_utilisateur"):
                continue

            line = line.lstrip(">")

            parts = line.split()

            if parts:
                username = parts[0]

                if username not in users:
                    users.append(username)

        return users

    except (OSError, subprocess.SubprocessError):
        return []


def get_bitlocker_status():
    """Return BitLocker encryption and key protection status."""
    if platform.system() != "Windows":
        return None

    try:
        result = _run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "Get-BitLockerVolume | "
                "Select-Object MountPoint, VolumeStatus, "
                "ProtectionStatus, EncryptionPercentage, "
                "EncryptionMethod, KeyProtector | "
                "ConvertTo-Json -Compress -Depth 5",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )

        if result.returncode != 0 or not result.stdout.strip():
            return None

        data = json.loads(result.stdout)

        if isinstance(data, dict):
            data = [data]

        volumes = []

        for volume in data:
            mount_point = volume.get("MountPoint")

            if not mount_point:
                continue

            key_protectors = volume.get("KeyProtector") or []

            if isinstance(key_protectors, dict):
                key_protectors = [key_protectors]

            volumes.append(
                {
                    "mount_point": mount_point,
                    "volume_status": volume.get("VolumeStatus"),
                    "protection_status": volume.get("ProtectionStatus"),
                    "encryption_percentage": volume.get(
                        "EncryptionPercentage"
                    ),
                    "encryption_method": volume.get(
                        "EncryptionMethod"
                    ),
                    "key_protectors": key_protectors,
                    "key_protector_count": len(key_protectors),
                }
            )

        return volumes

    except (
        OSError,
        subprocess.SubprocessError,
        ValueError,
        json.JSONDecodeError,
    ):
        return None


def get_password_never_expires_users():
    """Return local users whose passwords are configured to never expire."""
    if platform.system() != "Windows":
        return None

    try:
        result = _run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "Get-LocalUser | "
                "Where-Object {$_.PasswordNeverExpires -eq $true} | "
                "Select-Object -ExpandProperty Name",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )

        if result.returncode != 0:
            return None

        return [
            line.strip()
            for line in result.stdout.splitlines()
            if line.strip()
        ]

    except (OSError, subprocess.SubprocessError):
        return None


def get_uac_status():
    """Return whether Windows User Account Control (UAC) is enabled."""
    if platform.system() != "Windows":
        return None

    try:
        result = _run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "(Get-ItemProperty "
                "-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' "
                "-Name EnableLUA).EnableLUA",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )

        if result.returncode != 0:
            return None

        value = result.stdout.strip()

        if value not in {"0", "1"}:
            return None
        return value == "1"

    except (OSError, subprocess.SubprocessError):
        return None


def get_firewall_rules():
    """Return enabled Windows Firewall rules."""
    if platform.system() != "Windows":
        return []

    try:
        result = _run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "Get-NetFirewallRule | "
                "Where-Object {$_.Enabled -eq 'True'} | "
                "Select-Object DisplayName, Direction, Action, Enabled, Profile | "
                "ConvertTo-Json -Compress",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )

        if result.returncode != 0 or not result.stdout.strip():
            return []

        data = json.loads(result.stdout)

        if isinstance(data, dict):
            data = [data]

        direction_map = {
            1: "Inbound",
            2: "Outbound",
        }

        action_map = {
            1: "NotConfigured",
            2: "Allow",
            3: "Block",
        }

        rules = []

        for rule in data:
            if not rule.get("DisplayName"):
                continue

            direction = rule.get("Direction")
            action = rule.get("Action")

            rules.append(
                {
                    "name": rule.get("DisplayName", ""),
                    "direction": direction_map.get(
                        direction, str(direction)
                    ),
                    "action": action_map.get(
                        action, str(action)
                    ),
                    "enabled": bool(rule.get("Enabled")),
                    "profile": str(rule.get("Profile", "")),
                }
            )

        return rules

    except (
        OSError,
        subprocess.SubprocessError,
        ValueError,
        json.JSONDecodeError,
    ):
        return []


def get_suspicious_services():
    """Return Windows services with potentially suspicious characteristics."""
    if platform.system() != "Windows":
        return None

    try:
        result = _run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "Get-CimInstance Win32_Service | "
                "Select-Object Name, DisplayName, State, StartMode, PathName | "
                "ConvertTo-Json -Compress",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )

        if result.returncode != 0 or not result.stdout.strip():
            return None

        data = json.loads(result.stdout)

        if isinstance(data, dict):
            data = [data]

        suspicious = []

        for service in data:
            name = service.get("Name", "")
            display_name = service.get("DisplayName", "")
            state = service.get("State", "")
            start_mode = service.get("StartMode", "")
            path = service.get("PathName") or ""

            reasons = []

            path_lower = path.lower()
            stripped_path = path.strip()

            # ---------------------------------------------------------
            # 2. Missing executable path
            # ---------------------------------------------------------
            if not stripped_path:
                reasons.append("Missing executable path")

            # ---------------------------------------------------------
            # 3. Executable launched from temporary directories
            # ---------------------------------------------------------
            if (
                "\\temp\\" in path_lower
                or "\\tmp\\" in path_lower
                or path_lower.startswith("temp\\")
            ):
                reasons.append(
                    "Executable located in temporary directory"
                )

            # ---------------------------------------------------------
            # 4. Unquoted executable path containing spaces
            #
            # Correct examples:
            # "C:\Program Files\App\app.exe"
            # "C:\Program Files\App\app.exe" /service
            #
            # Suspicious example:
            # C:\Program Files\App\app.exe /service
            # ---------------------------------------------------------
            if stripped_path and " " in stripped_path:
                if not stripped_path.startswith('"'):

                    executable_part = stripped_path

                    # Isolate the executable path
                    exe_index = executable_part.lower().find(".exe")

                    if exe_index != -1:
                        executable_part = executable_part[:exe_index + 4]

                    # A real unquoted service-path risk exists when:
                    # - the executable path contains spaces
                    # - the path points to an executable
                    # - the executable is located outside standard protected
                    #   application/system directories
                    protected_locations = (
                        "c:\\windows\\",
                        "c:\\program files\\",
                        "c:\\program files (x86)\\",
                    )

                    executable_lower = executable_part.lower()

                    if (
                        ".exe" in executable_lower
                        and not executable_lower.startswith(protected_locations)
                    ):
                        reasons.append(
                            "Executable path containing spaces is not quoted"
                        )

            # ---------------------------------------------------------
            # 5. Suspicious executable locations
            # ---------------------------------------------------------
            suspicious_locations = (
                "\\users\\public\\",
                "\\appdata\\local\\temp\\",
                "\\appdata\\roaming\\",
                "\\downloads\\",
                "\\desktop\\",
            )

            if any(
                location in path_lower
                for location in suspicious_locations
            ):
                reasons.append(
                    "Executable located in a user-writable directory"
                )

            # ---------------------------------------------------------
            # Add service only when at least one suspicious reason exists
            # ---------------------------------------------------------
            if reasons:
                suspicious.append(
                    {
                        "name": name,
                        "display_name": display_name,
                        "status": state,
                        "start_type": start_mode,
                        "path": path,
                        "reason": "; ".join(reasons),
                    }
                )

        return suspicious

    except (
        OSError,
        subprocess.SubprocessError,
        ValueError,
        json.JSONDecodeError,
    ):
        return None

def get_suspicious_scheduled_tasks():
    """Return Windows scheduled tasks with potentially suspicious characteristics."""
    if platform.system() != "Windows":
        return None

    try:
        result = _run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "Get-ScheduledTask | "
                "Select-Object TaskName, TaskPath, State, Actions, Principal | "
                "ConvertTo-Json -Compress -Depth 5",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )

        if result.returncode != 0 or not result.stdout.strip():
            return None

        data = json.loads(result.stdout)

        if isinstance(data, dict):
            data = [data]

        suspicious = []

        for task in data:
            task_name = task.get("TaskName", "")
            task_path = task.get("TaskPath", "")
            state = task.get("State", "")

            reasons = []
            action_path = ""

            actions = task.get("Actions")

            if isinstance(actions, dict):
                action_path = actions.get("Execute", "") or ""
            elif isinstance(actions, list):
                for action in actions:
                    if isinstance(action, dict) and action.get("Execute"):
                        action_path = action["Execute"]
                        break

            path_lower = action_path.lower()

            if "\\temp\\" in path_lower or "\\tmp\\" in path_lower:
                reasons.append("Executable located in temporary directory")

            if "\\appdata\\" in path_lower:
                reasons.append("Executable located in AppData")

            if action_path and " " in action_path and not action_path.startswith('"'):
                reasons.append("Executable path containing spaces is not quoted")

            principal = task.get("Principal")

            if isinstance(principal, dict):
                run_level = principal.get("RunLevel", "")

                if str(run_level).lower() == "highest":
                    reasons.append("Task configured with highest privileges")

            if reasons:
                suspicious.append(
                    {
                        "name": task_name,
                        "path": task_path,
                        "state": str(state),
                        "action": str(action_path),
                        "reason": "; ".join(reasons),
                    }
                )

        return suspicious

    except (
        OSError,
        subprocess.SubprocessError,
        ValueError,
        json.JSONDecodeError,
    ):
        return None




def get_suspicious_processes():
    """Return Windows processes with potentially suspicious characteristics."""
    if platform.system() != "Windows":
        return None

    try:
        result = _run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "Get-CimInstance Win32_Process | "
                "Select-Object ProcessId, Name, ExecutablePath, CommandLine | "
                "ConvertTo-Json -Compress",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )

        if result.returncode != 0 or not result.stdout.strip():
            return None

        data = json.loads(result.stdout)

        if isinstance(data, dict):
            data = [data]

        suspicious = []

        for process in data:
            name = process.get("Name", "") or ""
            executable_path = process.get("ExecutablePath") or ""
            command_line = process.get("CommandLine") or ""

            if not executable_path:
                continue

            reasons = []

            path_lower = executable_path.lower()
            command_lower = command_line.lower()

            # Temporary directory
            if "\\temp\\" in path_lower or "\\tmp\\" in path_lower:
                reasons.append(
                    "Executable located in temporary directory"
                )

            # AppData
            if "\\appdata\\" in path_lower:
                known_appdata_paths = (
                    "\\appdata\\local\\programs\\",
                    "\\appdata\\local\\microsoft\\windowsapps\\",
                )

                if not any(
                    location in path_lower
                    for location in known_appdata_paths
                ):
                    reasons.append(
                        "Executable located in unusual AppData directory"
                    )

            # PowerShell detection
            if "powershell" in command_lower or "pwsh" in command_lower:
                suspicious_powershell_patterns = (
                    "-enc ",
                    "-encodedcommand ",
                    "invoke-expression",
                    "iex ",
                    "downloadstring",
                    "invoke-webrequest",
                    "start-bitstransfer",
                )

                for pattern in suspicious_powershell_patterns:
                    if pattern in command_lower:
                        reasons.append(
                            f"Suspicious PowerShell pattern detected: "
                            f"{pattern.strip()}"
                        )

                if "\\temp\\" in command_lower or "\\tmp\\" in command_lower:
                    reasons.append(
                        "PowerShell command references a temporary directory"
                    )

            # Ignore known legitimate VS Code updater processes.
            is_vscode_updater = (
                name.lower().startswith("codesetup-stable-")
                and (
                    "\\temp\\vscode-stable-user-x64\\" in path_lower
                    or "\\temp\\is-" in path_lower
                )
            )

            if is_vscode_updater:
                continue

            if not reasons:
                continue

            # Risk calculation
            if len(reasons) >= 3:
                risk = "high"
            elif len(reasons) == 2:
                risk = "medium"
            else:
                risk = "low"

            suspicious.append(
                {
                    "pid": process.get("ProcessId"),
                    "name": name,
                    "path": executable_path,
                    "command_line": command_line,
                    "risk": risk,
                    "reason": "; ".join(reasons),
                }
            )

        return suspicious

    except (
        OSError,
        subprocess.SubprocessError,
        ValueError,
        json.JSONDecodeError,
    ):
        return None

def get_suspicious_events():
    """
    Detect potentially suspicious Windows Security events.
    """
    suspicious = []

    if platform.system() != "Windows":
        return None

    try:
        command = """
        Get-WinEvent -LogName Security -MaxEvents 100 |
        Where-Object {
            $_.Id -in @(4625, 4672, 4688)
        } |
        Select-Object Id, TimeCreated, ProviderName, Message |
        ConvertTo-Json -Compress
        """

        result = _run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                command
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace"
        )

        if result.returncode != 0 or not result.stdout.strip():
            return None if result.returncode != 0 else suspicious

        data = json.loads(result.stdout)

        if isinstance(data, dict):
            data = [data]

        for event in data:
            suspicious.append({
                "event_id": event.get("Id"),
                "time": event.get("TimeCreated"),
                "provider": event.get("ProviderName"),
                "message": event.get("Message")
            })

    except json.JSONDecodeError:
        return None

    except Exception:
        return None

    return suspicious



