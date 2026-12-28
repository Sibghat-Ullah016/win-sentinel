from __future__ import annotations

from dataclasses import dataclass

_EDGE_PUNCTUATION: str = "()[]{}.,;:'\"`*"


@dataclass(frozen=True)
class SettingsNavTarget:
    """Allowlisted Windows Settings navigation destination."""

    uri: str
    label: str
    menu_path: str
    run_command: str


@dataclass(frozen=True)
class SystemToolTarget:
    """Allowlisted Windows MMC / Control Panel / Run console tool (never linkified)."""

    command: str
    name: str
    language: str = "Win + R"


SETTINGS_NAV_REGISTRY: dict[str, SettingsNavTarget] = {
    "ms-settings:storagesense": SettingsNavTarget(
        uri="ms-settings:storagesense",
        label="Open Storage Settings",
        menu_path="Settings -> System -> Storage",
        run_command="ms-settings:storagesense",
    ),
    "ms-settings:startupapps": SettingsNavTarget(
        uri="ms-settings:startupapps",
        label="Open Startup Settings",
        menu_path="Settings -> Apps -> Startup",
        run_command="ms-settings:startupapps",
    ),
    "ms-settings:windowsupdate": SettingsNavTarget(
        uri="ms-settings:windowsupdate",
        label="Open Windows Update",
        menu_path="Settings -> Windows Update",
        run_command="ms-settings:windowsupdate",
    ),
    "ms-settings:windowsupdate-history": SettingsNavTarget(
        uri="ms-settings:windowsupdate-history",
        label="Open Windows Update History",
        menu_path="Settings -> Windows Update -> Update history",
        run_command="ms-settings:windowsupdate-history",
    ),
    "ms-settings:windowsdefender": SettingsNavTarget(
        uri="ms-settings:windowsdefender",
        label="Open Windows Security",
        menu_path="Settings -> Privacy & security -> Windows Security",
        run_command="ms-settings:windowsdefender",
    ),
    "ms-settings:deviceencryption": SettingsNavTarget(
        uri="ms-settings:deviceencryption",
        label="Open Device Encryption Settings",
        menu_path="Settings -> Privacy & security -> Device encryption",
        run_command="ms-settings:deviceencryption",
    ),
    "ms-settings:sound": SettingsNavTarget(
        uri="ms-settings:sound",
        label="Open Sound Settings",
        menu_path="Settings -> System -> Sound",
        run_command="ms-settings:sound",
    ),
    "ms-settings:network-wifi": SettingsNavTarget(
        uri="ms-settings:network-wifi",
        label="Open Wi-Fi Settings",
        menu_path="Settings -> Network & internet -> Wi-Fi",
        run_command="ms-settings:network-wifi",
    ),
    "ms-settings:home": SettingsNavTarget(
        uri="ms-settings:home",
        label="Open Windows Settings",
        menu_path="Settings (Win + I)",
        run_command="ms-settings:home",
    ),
}

ALLOWLISTED_SETTINGS_URIS: frozenset[str] = frozenset(SETTINGS_NAV_REGISTRY.keys())

SYSTEM_TOOL_REGISTRY: dict[str, SystemToolTarget] = {
    "eventvwr.msc": SystemToolTarget(command="eventvwr.msc", name="Event Viewer"),
    "taskschd.msc": SystemToolTarget(command="taskschd.msc", name="Task Scheduler"),
    "devmgmt.msc": SystemToolTarget(command="devmgmt.msc", name="Device Manager"),
    "diskmgmt.msc": SystemToolTarget(command="diskmgmt.msc", name="Disk Management"),
    "services.msc": SystemToolTarget(command="services.msc", name="Services"),
    "appwiz.cpl": SystemToolTarget(command="appwiz.cpl", name="Programs and Features"),
    "powercfg.cpl": SystemToolTarget(command="powercfg.cpl", name="Power Options"),
    "cleanmgr": SystemToolTarget(command="cleanmgr", name="Disk Cleanup"),
}


def get_settings_nav(uri: str) -> SettingsNavTarget | None:
    """Return the SettingsNavTarget iff uri is an exact allowlisted ms-settings: URI."""
    cleaned = str(uri or "").strip().lower()
    if not cleaned:
        return None
    return SETTINGS_NAV_REGISTRY.get(cleaned)


def get_system_tool(command: str) -> SystemToolTarget | None:
    """Return the SystemToolTarget iff command is an exact allowlisted Win+R system tool."""
    cleaned = str(command or "").strip().lower()
    if not cleaned:
        return None
    return SYSTEM_TOOL_REGISTRY.get(cleaned)


def format_settings_guidance(uri: str, *, sub_path: str = "") -> str:
    """Format plain-English Windows 11 Settings path plus explicit Win + R command."""
    target = get_settings_nav(uri)
    if target is None:
        raise KeyError(f"Settings URI is not in ALLOWLISTED_SETTINGS_URIS: {uri!r}")
    sub = sub_path.strip()
    path_display = f"{target.menu_path} -> {sub}" if sub else target.menu_path
    return f"{path_display} (or press Win + R, paste `{target.run_command}`)"


def format_tool_guidance(command: str, *, sub_path: str = "") -> str:
    """Format plain-English Windows system tool guidance with explicit Win + R instruction."""
    tool = get_system_tool(command)
    if tool is None:
        raise KeyError(f"System tool is not in SYSTEM_TOOL_REGISTRY: {command!r}")
    sub = sub_path.strip()
    base = f"{tool.name} (press Win + R and run `{tool.command}`)"
    return f"{base} -> {sub}" if sub else base


def extract_allowlisted_settings_targets(text: str) -> list[SettingsNavTarget]:
    """Safely extract unique allowlisted ms-settings: targets from text using strict token matching.

    Rejects embedded/prefixed schemes such as javascript:ms-settings:... or
    http://host/ms-settings:... and rejects any non-allowlisted ms-settings: page.
    """
    if not text:
        return []
    found: list[SettingsNavTarget] = []
    seen: set[str] = set()
    for raw_token in text.split():
        cleaned = raw_token.strip(_EDGE_PUNCTUATION).lower()
        if not cleaned or cleaned in seen:
            continue
        target = SETTINGS_NAV_REGISTRY.get(cleaned)
        if target is not None:
            seen.add(cleaned)
            found.append(target)
    return found


def extract_system_tools(text: str) -> list[SystemToolTarget]:
    """Safely extract unique allowlisted MMC/Control Panel/Run tools from text for copyable blocks."""
    if not text:
        return []
    found: list[SystemToolTarget] = []
    seen: set[str] = set()
    for raw_token in text.split():
        cleaned = raw_token.strip(_EDGE_PUNCTUATION).lower()
        if not cleaned or cleaned in seen:
            continue
        tool = SYSTEM_TOOL_REGISTRY.get(cleaned)
        if tool is not None:
            seen.add(cleaned)
            found.append(tool)
    return found
