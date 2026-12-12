# /// script
# requires-python = ">=3.9"
# dependencies = [
#     "besapi[plugins]>=4.4.1",
#     "cryptography",
#     "spake2>=0.9",
# ]
#
# [tool.uv]
# # supply chain: skip releases under a week old, except besapi itself:
# exclude-newer = "7 days"
# exclude-newer-package = { besapi = false }
# ///
"""
Assess and walk through an in-place upgrade of a Windows BigFix root server.

Covers the BigFix server, a local Microsoft SQL Server and Windows Server, in
an order where every step along the way is a supported combination, based on
the HCL and Microsoft support matrices in
`bigfix_root_server_upgrade_win_compat.yaml` next to this script.

Two levels of detail are collected:
- from anywhere, over the REST API with besapi: serverinfo, the masthead,
  the root server's own reported properties and session relevance counts
- on the root server itself, run as administrator: also the registry, SQL
  Server instances and databases, services, ports, disks and pending reboots

Report mode (the default) is read-only and prints a JSON document of all of
it, including the upgrade assessment, with secrets removed.

Walkthrough mode (`--walkthrough`, on the root server only) guides the
upgrade one step at a time: clearing out old data, backups, stopping
services, snapshots, rebuilding fragmented indexes, each upgrade, and
validation against the starting baseline. Progress is saved to a
state file so it resumes after reboots. The upgrades themselves and VM
snapshots are done by the operator when prompted.

requires `besapi[plugins]`, install with command:
`pip install besapi[plugins]`

or run it with its PEP 723 dependencies installed automatically:
`uv run bigfix_root_server_upgrade_win.py`

Example Usage, report using the besapi config file or local root server creds:
python bigfix_root_server_upgrade_win.py --report-file root_server_report.json

Example Usage, report with an explicit connection:
python bigfix_root_server_upgrade_win.py -r https://bigfix:52311/api -u API_USER

Example Usage, the upgrade walkthrough on the root server as administrator:
python bigfix_root_server_upgrade_win.py --walkthrough --backup-dir D:\\bigfix_backup

Share session mode (`--share-session`) checks the backup share from every
node at once, over encrypted connections (see the node channel section). Everything is
discovered where possible, and every question has a default for Enter:
- the role: the Hyper-V host joins a running coordinator (like one on a Mac)
  as the share owner, or coordinates if none answers. Windows servers are
  peers, other computers are consoles that watch and send commands
- the masthead serial, from REST or the local BigFix client
- the backup share: an existing one on the coordinator, or a new one on the
  drive with the most free space, reached at its address facing the root
- the root server's address, from REST or the masthead, for the firewall
- the coordinator, found by broadcast on the local subnet
- trust: a 6 digit pairing code the coordinator shows, the other nodes ask
  for it once (not needed when BIGFIX_UPGRADE_PSK is set on every node). It
  only authenticates a SPAKE2 key exchange, so every connection gets its own
  fresh key, and the coordinator stops after 5 wrong codes
The Hyper-V host can create the folder, share, a temporary share account and
firewall rules (each confirmed first). Remove them afterwards with
`--share-cleanup` there.

In a session, nodes rejoin after a reboot without the code, using a resume
token kept in `<state file>.session.json` (owner-only on macOS and Linux)
until the session ends or 24 hours pass. The coordinator and consoles keep a
log file per node in --log-dir, and a console that was away catches up. From
any terminal: status, state <node>, diag <node> [check], log <node> [lines],
halt [reason], continue, answer <choice>, revoke <node>, end. With
`--walkthrough` too, the root server's walkthrough runs through the session:
its questions can be answered anywhere, a halt pauses it between actions, and
snapshot steps ask the Hyper-V host for a checkpoint.

Example Usage, share session, the same on every node (coordinator as admin):
python bigfix_root_server_upgrade_win.py --share-session

Example Usage, with explicit choices instead of discovery:
python bigfix_root_server_upgrade_win.py --share-session --node coordinator
  --share-unc \\\\hyperv\\_tmp_backup --allow 192.168.5.40 --pairing-code new
python bigfix_root_server_upgrade_win.py --share-session --coordinator hyperv:52390

Example Usage, the walkthrough on the root server, in a session:
python bigfix_root_server_upgrade_win.py --share-session --walkthrough --backup-dir \\\\hyperv\\_tmp_backup

Example Usage, one command as JSON, for a script or AI, then leave:
python bigfix_root_server_upgrade_win.py --share-session --command "state root" --json

NOTE: On Windows Server 2012 R2 use Python 3.11, later versions don't support it.

References:
- https://support.hcl-software.com/csm?id=kb_article&sysparm_article=KB0104120
- https://help.hcl-software.com/bigfix/11.0/platform/Platform/Installation/c_before_upgrading.html
- https://learn.microsoft.com/en-us/troubleshoot/sql/general/use-sql-server-in-windows
- https://learn.microsoft.com/en-us/windows-server/get-started/install-upgrade-migrate
"""

import asyncio
import collections
import contextlib
import dataclasses
import datetime
import functools
import getpass
import hashlib
import hmac
import importlib.util
import io
import ipaddress
import json
import logging
import ntpath
import os
import platform
import re
import secrets
import shutil
import socket
import ssl
import string
import struct
import subprocess
import sys
import threading
import time
import types
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, List, Mapping, Optional, TextIO, Tuple, cast

import besapi
import besapi.plugin_utilities

__version__ = "0.2.44"

COMPAT_FILE_NAME = "bigfix_root_server_upgrade_win_compat.yaml"

# ---------------------------------------------------------------- REST queries

# masthead serial number and the FQDN from the masthead gather url:
MASTHEAD_RELEVANCE = (
    '(site number of it, preceding text of first ":" of following text of '
    'first "://" of gather url of it) of bes license'
)

ROOT_COMPUTER_RELEVANCE = (
    "(id of it, name of it, operating system of it, last report time of it"
    " as string) of bes computers whose (root server flag of it)"
)

# properties the root server's own client reports:
ROOT_PROPERTY_NAMES = [
    "OS",
    "CPU",
    "RAM",
    "Computer Type",
    "BES Client Version",
    "Free Space on System Drive",
    "Total Size of System Drive",
    "DNS Name",
    "IP Address",
    "Relay",
]
ROOT_PROPERTIES_RELEVANCE = (
    "(name of property of it, values of it) of property results whose"
    " (name of property of it is contained by set of ("
    + ";".join(f'"{name}"' for name in ROOT_PROPERTY_NAMES)
    + ")) of bes computers whose (root server flag of it)"
)

# each is run on its own, one failing does not stop the others:
REST_QUERIES = [
    {"name": "computers", "relevance": "number of bes computers"},
    {
        "name": "computers_reporting_45_days",
        "relevance": (
            "number of bes computers whose (last report time of it >= now - 45 * day)"
        ),
    },
    {
        "name": "relays",
        "relevance": "number of bes computers whose (relay server flag of it)",
    },
    {"name": "operators", "relevance": "number of bes users"},
    {
        "name": "open_actions",
        "relevance": 'number of bes actions whose (state of it = "Open")',
    },
    {
        "name": "sites",
        "relevance": '(name of it, (version of it as string | "none")) of bes sites',
    },
]

# ---------------------------------------------------------------- local probes

BIGFIX_SERVER_KEY = r"SOFTWARE\Wow6432Node\BigFix\Enterprise Server"
WINDOWS_CURRENT_VERSION_KEY = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
WINDOWS_VERSION_VALUES = [
    "ProductName",
    "EditionID",
    "DisplayVersion",
    "ReleaseId",
    "CurrentBuild",
    "UBR",
    "InstallationType",
]
SQL_INSTANCE_NAMES_KEY = r"SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL"
SQL_SETUP_VALUES = ["Version", "Edition", "PatchLevel", "SQLDataRoot", "SqlProgramDir"]
# the TLS certificate SQL Server uses, empty for its self-generated one:
SQL_NETLIB_VALUES = ["Certificate", "ForceEncryption"]
# the BigFix 11.0.7 installer connects with ODBC Driver 18, which encrypts and
# checks the certificate, so a self-generated one fails with "The certificate
# chain was issued by an authority that is not trusted":
ODBC18_INSTALLER_VERSION = "11.0.7"
MSI_PRODUCTS_KEY = r"SOFTWARE\Classes\Installer\Products"
# every BigFix MSI: Server, Console, WebUI (once "IBM BigFix WebUI Service")
# and Client, as each upgrade removes its old version with its cached transforms:
BIGFIX_MSI_PRODUCT_PATTERN = re.compile(r"\bBigFix\b|^BES ", re.IGNORECASE)
ODBC_INI_KEY = r"SOFTWARE\ODBC\ODBC.INI"
ODBC_INI_WOW_KEY = r"SOFTWARE\Wow6432Node\ODBC\ODBC.INI"
SESSION_MANAGER_KEY = r"SYSTEM\CurrentControlSet\Control\Session Manager"
CBS_REBOOT_PENDING_KEY = (
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing"
    r"\RebootPending"
)
WU_REBOOT_REQUIRED_KEY = (
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update"
    r"\RebootRequired"
)

# PowerShell 4 (Windows Server 2012 R2) has Get-CimInstance and ConvertTo-Json:
PS_COMPUTER_SYSTEM = (
    "Get-CimInstance Win32_ComputerSystem | Select-Object Manufacturer, Model,"
    " Domain, PartOfDomain, TotalPhysicalMemory, NumberOfLogicalProcessors,"
    " HypervisorPresent | ConvertTo-Json -Compress"
)
PS_OPERATING_SYSTEM = (
    "Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version,"
    " OSLanguage, @{n='LastBootUpTime';e={$_.LastBootUpTime.ToString('o')}}"
    " | ConvertTo-Json -Compress"
)
PS_DISKS = (
    "@(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | Select-Object"
    " DeviceID, Size, FreeSpace, FileSystem) | ConvertTo-Json -Compress"
)
PS_SERVICES = (
    "@(Get-CimInstance Win32_Service | Where-Object { $_.DisplayName -like 'BES *'"
    " -or $_.DisplayName -like '*BigFix*' -or $_.Name -like 'MSSQL*'"
    # SQL Server Agent is SQLSERVERAGENT for the default instance:
    " -or $_.Name -like 'SQL*' }"
    " | Select-Object Name, DisplayName, State, StartMode, StartName, PathName)"
    " | ConvertTo-Json -Compress"
)
PS_FEATURES = (
    "@(Get-WindowsFeature | Where-Object { $_.Installed } | ForEach-Object"
    " { $_.Name }) | ConvertTo-Json -Compress"
)

SQL_SERVER_PROPERTIES = (
    "SET NOCOUNT ON; SELECT CAST(SERVERPROPERTY('ProductVersion') AS nvarchar(128)),"
    " CAST(SERVERPROPERTY('ProductLevel') AS nvarchar(128)),"
    " CAST(SERVERPROPERTY('Edition') AS nvarchar(128)),"
    " CAST(SERVERPROPERTY('Collation') AS nvarchar(128)),"
    " IS_SRVROLEMEMBER('sysadmin')"
)
SQL_PRODUCT_VERSION = (
    "SET NOCOUNT ON; SELECT CAST(SERVERPROPERTY('ProductVersion') AS nvarchar(128)),"
    " CAST(SERVERPROPERTY('ProductLevel') AS nvarchar(128))"
)
# the highest database compatibility level each SQL Server version takes:
MAX_COMPAT_LEVEL = {
    "2008": 100,
    "2008 R2": 100,
    "2012": 110,
    "2014": 120,
    "2016": 130,
    "2017": 140,
    "2019": 150,
    "2022": 160,
    "2025": 170,
}
SQL_PRODUCT_LEVEL = (
    "SET NOCOUNT ON; SELECT CAST(SERVERPROPERTY('ProductLevel') AS nvarchar(128))"
)
SQL_COMPAT_LEVELS = (
    "SET NOCOUNT ON; SELECT name, compatibility_level FROM sys.databases"
    " WHERE name IN ('BFEnterprise', 'BESReporting')"
)
# the levels SQL Server has had, anything else never reaches ALTER DATABASE:
VALID_COMPAT_LEVELS = {100, 110, 120, 130, 140, 150, 160, 170}
SQL_DATABASES = (
    "SET NOCOUNT ON; SELECT d.name, d.state_desc, d.recovery_model_desc,"
    " d.compatibility_level,"
    " (SELECT SUM(CAST(f.size AS bigint)) * 8 / 1024 FROM sys.master_files f"
    " WHERE f.database_id = d.database_id),"
    " (SELECT CONVERT(varchar(19), MAX(b.backup_finish_date), 120)"
    " FROM msdb.dbo.backupset b WHERE b.database_name = d.name AND b.type = 'D')"
    " FROM sys.databases d ORDER BY d.name"
)

BIGFIX_DATABASES = ["BFEnterprise", "BESReporting"]
KEY_FILES = ["masthead.afxm", "license.crt", "license.pvk"]
# HCL's backup keeps a copy of the server's actionsite.afxm as masthead.afxm:
MASTHEAD_SOURCE = "actionsite.afxm"
SEARCHED_KEY_FILES = KEY_FILES + [MASTHEAD_SOURCE]
DEFAULT_SERVER_FOLDER = r"C:\Program Files (x86)\BigFix Enterprise\BES Server"
DEFAULT_CLIENT_FOLDER = r"C:\Program Files (x86)\BigFix Enterprise\BES Client"
CLIENT_GLOBAL_OPTIONS_KEY = (
    r"SOFTWARE\Wow6432Node\BigFix\EnterpriseClient\GlobalOptions"
)
# HCL's server backup: files and folders under the BES Server folder
# https://help.hcl-software.com/bigfix/11.0/platform/Platform/Installation/c_backup_procedure_windows.html
SERVER_BACKUP_ITEMS = [
    ("BESReportsData",),
    ("BESReportsServer", "wwwroot", "ReportFiles"),
    ("Encryption Keys",),
    ("Mirror Server", "Inbox"),
    ("Mirror Server", "Config", "DownloadWhitelist.txt"),
    ("UploadManagerData",),
    ("wwwrootbes",),
]
# left out of the server files unless --backup-download-cache is given, the
# cache of downloads BigFix can fetch again, often most of wwwrootbes:
BACKUP_DOWNLOAD_CACHE = {"wwwrootbes": ["bfmirror/downloads"]}
# asked about before copying, UploadManagerData can hold years of uploads:
LARGE_BACKUP_BYTES = 5 * 1024**3
DB_INFO_TABLES = ["DBINFO", "REPLICATION_SERVERS"]
# searched below the `BigFix Enterprise` folder, skipping folders of site and
# client data that can hold many thousands of files:
KEY_FILE_SEARCH_DEPTH = 4
KEY_FILE_SKIP_FOLDERS = {
    "archivedata",
    "bfmirror",
    "bfsites",
    "bufferdir",
    "fastbufferdir",
    "sitedata",
    "uploadmanagerdata",
}
# defaults for the BigFix server, Web Reports, http and https, the real BigFix
# server and Web Reports ports are added from the registry:
PORTS = [52311, 8083, 80, 443]
LOW_DISK_BYTES = 20 * 1024**3
# allowance on top of the database sizes, for a backup with no compression:
BACKUP_SPACE_FACTOR = 1.1
LONG_UPTIME_DAYS = 30

# ---------------------------------------------------------------- versions

SQL_MAJOR_VERSIONS = {
    11: "2012",
    12: "2014",
    13: "2016",
    14: "2017",
    15: "2019",
    16: "2022",
    17: "2025",
}
SERVICING_LEVELS = ["RTM", "SP1", "SP2", "SP3", "SP4"]


def version_tuple(version: str) -> tuple:
    """Get a version string as a tuple of ints, so 10.0.10 sorts after 10.0.7."""
    return tuple(int(part) for part in re.findall(r"\d+", str(version)))


def bigfix_line(version: str) -> str:
    """Get the BigFix version line, like `10.0`, from a full version."""
    return ".".join(str(part) for part in version_tuple(version)[:2])


def sql_major_from_version(version: Optional[str]) -> Optional[str]:
    """Get the SQL Server product version, like `2008 R2`, from a build number."""
    parts = version_tuple(version) if version else ()
    if len(parts) < 2:
        return None
    if parts[0] == 10:
        # NOTE: the registry can say 10.51.x for 2008 R2, SERVERPROPERTY 10.50.x
        return "2008 R2" if parts[1] >= 50 else "2008"
    return SQL_MAJOR_VERSIONS.get(parts[0])


def windows_server_version(os_name: Optional[str]) -> Optional[str]:
    """Get the Windows Server version, like `2012 R2`.

    Works with the BigFix OS property (`Win2012R2 6.3.9600`) and the registry
    product name (`Windows Server 2012 R2 Standard`).
    """
    match = re.search(r"(?:Win|Windows Server )(20\d\d)\s?(R2)?", os_name or "")
    if not match:
        return None
    return match.group(1) + (" R2" if match.group(2) else "")


def servicing_level_at_least(level: Optional[str], minimum: str) -> Optional[bool]:
    """Compare SQL servicing levels, RTM < SP1 < ... < SP4. None if unknown."""
    level = (level or "").upper()
    if level not in SERVICING_LEVELS:
        return None
    return SERVICING_LEVELS.index(level) >= SERVICING_LEVELS.index(minimum.upper())


def product_sort_key(version: str) -> tuple:
    """Sort key for product versions like `2012 R2`, newest last."""
    match = re.match(r"(\d{4})( R2)?$", version)
    if match:
        return (1, int(match.group(1)), 1 if match.group(2) else 0, version)
    return (0, 0, 0, version)


# ---------------------------------------------------------------- compat


def load_compat(path: Optional[str] = None) -> dict:
    """Load the compatibility data, by default from next to this script."""
    # NOTE: imported here, only report and walkthrough runs need it:
    from ruamel.yaml import YAML  # pylint: disable=import-outside-toplevel

    path = path or os.path.join(
        os.path.dirname(os.path.abspath(__file__)), COMPAT_FILE_NAME
    )
    with open(path, encoding="utf-8") as compat_file:
        return YAML(typ="safe").load(compat_file)


def _mssql_on_windows(compat: dict) -> dict:
    return compat["mssql_on_windows"]["versions"]


def _bigfix_entry(compat: dict, version: str) -> Optional[dict]:
    return compat["bigfix_server"].get(bigfix_line(version))


def check_state(compat: dict, state: dict) -> dict:
    """Check a combination of BigFix, Windows Server and SQL Server versions.

    Arguments:
        compat: from load_compat()
        state: `bigfix`, `windows` and `mssql` versions, optionally the
            `mssql_level` servicing level and lowest `db_compat_level` of the
            BigFix databases.
    Returns:
        `supported`, the `problems` that make it unsupported, and
        `prerequisites` that could not be checked, like an unknown SQL
        servicing level.
    """
    problems = []
    prerequisites = []
    bigfix, windows, mssql = state["bigfix"], state["windows"], state["mssql"]

    min_level = _mssql_on_windows(compat).get(mssql, {}).get(windows)
    if min_level is None:
        problems.append(
            f"SQL Server {mssql} is not supported on Windows Server {windows}"
        )
    elif min_level != "RTM":
        level_ok = servicing_level_at_least(state.get("mssql_level"), min_level)
        requirement = f"needs {min_level} or later on Windows Server {windows}"
        if level_ok is None:
            prerequisites.append(f"SQL Server {mssql} {requirement}")
        elif not level_ok:
            problems.append(f"SQL Server {mssql} {state['mssql_level']} {requirement}")

    entry = _bigfix_entry(compat, bigfix)
    if entry is None:
        problems.append(
            f"BigFix {bigfix_line(bigfix)} is not in the compatibility data"
        )
    else:
        for component, name, version in (
            ("windows", "Windows Server", windows),
            ("mssql", "SQL Server", mssql),
        ):
            minimum = entry[component].get(version)
            if minimum is None:
                problems.append(f"BigFix {bigfix} does not support {name} {version}")
            elif version_tuple(bigfix) < version_tuple(minimum):
                problems.append(
                    f"BigFix {bigfix} does not support {name} {version}"
                    f" (needs {minimum} or later)"
                )

        db_compat_level = state.get("db_compat_level")
        min_compat = entry.get("min_db_compat_level")
        if db_compat_level is not None and min_compat and db_compat_level < min_compat:
            problems.append(
                f"database compatibility level {db_compat_level} is below the"
                f" {min_compat} BigFix {bigfix_line(bigfix)} needs"
            )

    return {
        "supported": not problems,
        "problems": problems,
        "prerequisites": prerequisites,
    }


def default_target(compat: dict) -> dict:
    """Get the newest Windows Server and SQL Server the newest BigFix supports."""
    newest = max(compat["bigfix_server"], key=version_tuple)
    entry = compat["bigfix_server"][newest]
    return {
        "windows": max(entry["windows"], key=product_sort_key),
        "mssql": max(entry["mssql"], key=product_sort_key),
    }


def _bigfix_candidates(compat: dict, current: str) -> List[str]:
    """BigFix versions worth upgrading to: every minimum in the data, newest first."""
    versions = set()
    for entry in compat["bigfix_server"].values():
        versions.update(entry["windows"].values())
        versions.update(entry["mssql"].values())
    for path in compat.get("bigfix_upgrade_paths", {}).values():
        versions.add(path["min_from"])

    candidates = []
    for version in versions:
        if version_tuple(version) <= version_tuple(current):
            continue
        line = bigfix_line(version)
        if line != bigfix_line(current):
            path = compat.get("bigfix_upgrade_paths", {}).get(line)
            # an upgrade into a new line is only possible if it is listed:
            if not path or version_tuple(current) < version_tuple(path["min_from"]):
                continue
        candidates.append(version)
    return sorted(candidates, key=version_tuple, reverse=True)


def _upgrade_edges(compat: dict, state: dict) -> List[tuple]:
    """Every single component upgrade from a state: (component, to, new state)."""
    edges = []
    for version in _bigfix_candidates(compat, state["bigfix"]):
        edges.append(("bigfix", version, dict(state, bigfix=version)))

    mssql_targets = [
        target
        for target, sources in compat["mssql_upgrade_paths"]["versions"].items()
        if state["mssql"] in sources
    ]
    for target in sorted(mssql_targets, key=product_sort_key, reverse=True):
        edges.append(("mssql", target, dict(state, mssql=target)))

    windows_targets = compat["windows_upgrade_paths"]["versions"].get(
        state["windows"], []
    )
    for target in sorted(windows_targets, key=product_sort_key, reverse=True):
        edges.append(("windows", target, dict(state, windows=target)))
    return edges


def _is_goal(state: dict, target: dict) -> bool:
    if target.get("windows") and state["windows"] != target["windows"]:
        return False
    if target.get("mssql") and state["mssql"] != target["mssql"]:
        return False
    if target.get("bigfix"):
        return version_tuple(state["bigfix"]) >= version_tuple(target["bigfix"])
    return True


def _state_key(state: dict) -> tuple:
    return (state["bigfix"], state["windows"], state["mssql"])


def _core_state(state: dict) -> dict:
    return {key: state[key] for key in ("bigfix", "windows", "mssql")}


def _step_details(compat: dict, current: dict, path: List[tuple]) -> List[dict]:
    """Add the prerequisites and notes for each upgrade step of a path.

    The database compatibility level is tracked along the path, since an
    in-place SQL Server upgrade does not raise it.
    """
    max_compat = compat["mssql_max_compat_level"]["versions"]
    db_compat = current.get("db_compat_level") or max_compat.get(current["mssql"])
    mssql_level = current.get("mssql_level")
    steps = []

    for before, component, target, after in path:
        prerequisites = []
        notes = []
        service_pack = None
        if component == "mssql":
            min_level = compat["mssql_upgrade_paths"]["versions"][target][
                before["mssql"]
            ]
            if min_level != "RTM":
                level_ok = servicing_level_at_least(mssql_level, min_level)
                if not level_ok:
                    service_pack = {"mssql": before["mssql"], "level": min_level}
                if level_ok is None:
                    prerequisites.append(
                        f"SQL Server {before['mssql']} must be at {min_level} or later"
                        f" to upgrade to SQL Server {target}"
                    )
                elif not level_ok:
                    prerequisites.append(
                        f"Apply SQL Server {before['mssql']} {min_level} or later first"
                        f" (it was at {mssql_level} when this plan was made, the step"
                        " checks it again)"
                    )
            mssql_level = None
            notes.extend(compat["mssql_upgrade_paths"].get("notes", []))
        elif component == "windows":
            notes.extend(compat["windows_upgrade_paths"].get("notes", []))
        elif bigfix_line(target) != bigfix_line(before["bigfix"]):
            path_info = compat["bigfix_upgrade_paths"][bigfix_line(target)]
            prerequisites.extend(path_info.get("prerequisites", []))

        # a newer SQL Server can need a service pack on this Windows version:
        os_level = (
            _mssql_on_windows(compat).get(after["mssql"], {}).get(after["windows"])
        )
        if os_level and os_level != "RTM":
            prerequisites.append(
                f"SQL Server {after['mssql']} needs {os_level} or later on"
                f" Windows Server {after['windows']}"
            )

        min_compat = (_bigfix_entry(compat, after["bigfix"]) or {}).get(
            "min_db_compat_level"
        )
        if min_compat and db_compat is not None and db_compat < min_compat:
            when = "first" if component == "bigfix" else "after this upgrade"
            prerequisites.append(
                f"Raise the compatibility level of {' and '.join(BIGFIX_DATABASES)}"
                f" to at least {min_compat} {when} (SQL Server {after['mssql']}"
                f" supports up to {max_compat.get(after['mssql'])})"
            )
            db_compat = min_compat
            compat_needed: Optional[int] = min_compat
        else:
            compat_needed = None

        steps.append(
            {
                "component": component,
                "from": before[component],
                "to": target,
                "prerequisites": prerequisites,
                "notes": notes,
            }
        )
        if service_pack:
            steps[-1]["service_pack"] = service_pack
        if compat_needed:
            steps[-1]["compat_needed"] = compat_needed
        if component == "bigfix" and compat_needed:
            steps[-1]["check_compat"] = compat_needed
        min_host = (compat.get("hyperv_guests") or {}).get("versions", {}).get(target)
        if component == "windows" and min_host:
            steps[-1]["hyperv_min_host"] = min_host
        steps[-1]["mssql_after"] = after["mssql"]
    _plan_compat_raises(steps, max_compat)
    for step in steps:
        step.pop("mssql_after", None)
        step.pop("compat_needed", None)
    return steps


def _plan_compat_raises(steps: List[dict], max_compat: dict) -> None:
    """Raise the database compatibility level once, after the latest SQL Server
    upgrade before it's needed, to the highest level needed from there on.

    An in-place SQL Server upgrade keeps the old level, BigFix needs a minimum.
    """
    for index, step in enumerate(steps):
        needed = step.get("compat_needed")
        if not needed:
            continue
        last = index if step["component"] == "mssql" else index - 1
        for earlier in range(last, -1, -1):
            candidate = steps[earlier]
            supported = max_compat.get(candidate["mssql_after"]) or 0
            if candidate["component"] == "mssql" and supported >= needed:
                candidate["raise_compat"] = max(
                    candidate.get("raise_compat", 0), needed
                )
                break


def windows_upgrade_route(compat: dict, current: str, minimum: str) -> Optional[list]:
    """The fewest in-place Windows Server upgrades from `current` to `minimum` or
    later, from Microsoft's upgrade paths.

    None if there is no route.
    """
    paths = compat["windows_upgrade_paths"]["versions"]
    goal = product_sort_key(minimum)
    parents: Dict[str, Optional[str]] = {current: None}
    level = [current]
    # level by level, so of the shortest routes the lowest version wins:
    while level:
        reached = [v for v in level if product_sort_key(v) >= goal]
        if reached:
            version: Optional[str] = min(reached, key=product_sort_key)
            route = []
            while version is not None and parents[version] is not None:
                route.append(version)
                version = parents[version]
            return route[::-1]
        next_level = []
        for version in level:
            for upgrade in paths.get(version, []):
                if upgrade not in parents:
                    parents[upgrade] = version
                    next_level.append(upgrade)
        level = next_level
    return None


def hyperv_guest_check(compat: dict, host: Optional[str], guests: List[str]) -> dict:
    """Check a Hyper-V host runs every planned Windows Server version of its
    guests, and plan the host's own upgrades if it doesn't.
    """
    section = compat.get("hyperv_guests") or {}
    minimums = section.get("versions", {})
    if not host:
        return {
            "supported": None,
            "problems": ["the host's Windows Server version is unknown"],
            "host_upgrades": [],
        }
    needed = host
    problems = []
    for guest in dict.fromkeys(guests):
        minimum = minimums.get(guest)
        if minimum and product_sort_key(host) < product_sort_key(minimum):
            problems.append(
                f"a Windows Server {guest} guest needs a Hyper-V host of Windows"
                f" Server {minimum} or later, this host is {host}"
            )
            needed = max(needed, minimum, key=product_sort_key)
    result: Dict[str, Any] = {
        "supported": not problems,
        "host": host,
        "needed_host": needed,
        "problems": problems,
        "host_upgrades": [],
        "sources": section.get("sources", []),
    }
    if problems:
        route = windows_upgrade_route(compat, host, needed)
        if route is None:
            problems.append(f"no in-place upgrade route from {host} to {needed}")
        else:
            result["host_upgrades"] = route
    return result


def find_upgrade_path(compat: dict, current: dict, target: dict) -> dict:
    """Find the shortest order of single upgrades that stays supported throughout.

    A breadth first search over (BigFix, Windows Server, SQL Server) versions,
    where every state after the current one must be a supported combination.
    The current state itself can be unsupported, it is what is being fixed.

    Arguments:
        compat: from load_compat()
        current: from current_state()
        target: `windows` and `mssql` versions to reach, and optionally the
            minimum `bigfix` version.
    Returns:
        `reachable`, the `steps` with their prerequisites, the `states` the
        path passes through, and the first steps that were `rejected` and why.
    """
    start = _core_state(current)
    result: Dict[str, Any] = {
        "current": start,
        "target": target,
        "reachable": False,
        "steps": [],
        "states": [start],
        "rejected": [],
    }
    if _is_goal(start, target):
        result["reachable"] = True
        return result

    for component, version, state in _upgrade_edges(compat, start):
        check = check_state(compat, state)
        if not check["supported"]:
            result["rejected"].append(
                {
                    "component": component,
                    "from": start[component],
                    "to": version,
                    "reasons": check["problems"],
                }
            )

    parents: Dict[tuple, Optional[tuple]] = {_state_key(start): None}
    queue = collections.deque([start])
    while queue:
        state = queue.popleft()
        for component, version, new_state in _upgrade_edges(compat, state):
            key = _state_key(new_state)
            if key in parents or not check_state(compat, new_state)["supported"]:
                continue
            parents[key] = (state, component, version)
            if _is_goal(new_state, target):
                path = []
                node = new_state
                while (parent := parents[_state_key(node)]) is not None:
                    before, step_component, step_version = parent
                    path.append((before, step_component, step_version, node))
                    node = before
                path.reverse()
                result["reachable"] = True
                result["states"] = [start] + [step[3] for step in path]
                result["steps"] = _step_details(compat, current, path)
                return result
            queue.append(new_state)

    return result


# ---------------------------------------------------------------- REST collection


def _probe(func, *args) -> Any:
    """Run one collection probe, recording an error instead of raising."""
    try:
        return func(*args)
    except Exception as err:  # pylint: disable=broad-exception-caught
        logging.warning("probe %s failed: %s", getattr(func, "__name__", func), err)
        return {"error": f"{type(err).__name__}: {err}"}


def _relevance(bes_conn, relevance: str) -> list:
    """Run session relevance, raising on a relevance error."""
    response = bes_conn.session_relevance_json(relevance)
    if response.get("error"):
        raise RuntimeError(response["error"])
    return response.get("result", [])


def _serverinfo(bes_conn) -> dict:
    return json.loads(bes_conn.get("serverinfo").text)


def _masthead(bes_conn) -> dict:
    serial, fqdn = _relevance(bes_conn, MASTHEAD_RELEVANCE)[0]
    return {"serial": serial, "fqdn": fqdn}


def parse_masthead_parameters(xml: str) -> dict:
    """Get the simple `<Name>value</Name>` masthead parameters, booleans as bool.

    A regex, not an XML parser: the document is flat, and this reads nothing
    from it but these elements.
    """
    parsed: Dict[str, Any] = {}
    for name, value in re.findall(r"<(\w+)>([^<]*)</\1>", xml):
        parsed[name] = {"true": True, "false": False}.get(value.lower(), value)
    return parsed


def _masthead_parameters(bes_conn) -> dict:
    # NOTE: needs a master operator, the error is kept if not:
    xml = bes_conn.get("admin/masthead/parameters").text
    return {"xml": xml, "parsed": parse_masthead_parameters(xml)}


def _root_server(bes_conn) -> dict:
    rows = _relevance(bes_conn, ROOT_COMPUTER_RELEVANCE)
    if not rows:
        return {"error": "no computer has the root server flag"}
    computer_id, name, os_name, last_report = rows[0]
    properties: Dict[str, list] = {}
    for prop_name, value in _probe(_relevance, bes_conn, ROOT_PROPERTIES_RELEVANCE):
        properties.setdefault(prop_name, []).append(value)
    return {
        "id": computer_id,
        "name": name,
        "os": os_name,
        "last_report_time": last_report,
        "properties": properties,
    }


def _query_value(bes_conn, relevance: str) -> Any:
    result = _relevance(bes_conn, relevance)
    return result[0] if len(result) == 1 else result


def collect_rest_info(bes_conn) -> dict:
    """Collect what the REST API can tell about the root server, from anywhere."""
    if bes_conn is None:
        return {"skipped": "no BigFix REST connection"}

    return {
        "serverinfo": _probe(_serverinfo, bes_conn),
        "masthead": _probe(_masthead, bes_conn),
        "masthead_parameters": _probe(_masthead_parameters, bes_conn),
        "main_operator": _probe(bes_conn.am_i_main_operator),
        "root_server": _probe(_root_server, bes_conn),
        "counts": {
            query["name"]: _probe(_query_value, bes_conn, query["relevance"])
            for query in REST_QUERIES
        },
    }


# ---------------------------------------------------------------- local collection


class LocalHost:
    """The Windows host this runs on: registry, PowerShell, sqlcmd and ports.

    Tests use a fake with the same methods.
    """

    def is_windows(self) -> bool:
        """Check if running on Windows."""
        return platform.system() == "Windows"

    def is_admin(self) -> bool:
        """Check if running elevated, as an administrator."""
        try:
            import ctypes  # pylint: disable=import-outside-toplevel

            return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
        except (AttributeError, OSError):
            return False

    def _open_key(self, path: str):
        import winreg  # pylint: disable=import-outside-toplevel,import-error

        # NOTE: the 64 bit view, so `Wow6432Node` paths mean the same thing
        # whether this python is 32 or 64 bit:
        return winreg.OpenKey(  # type: ignore[attr-defined]
            winreg.HKEY_LOCAL_MACHINE,  # type: ignore[attr-defined]
            path,
            0,
            winreg.KEY_READ | winreg.KEY_WOW64_64KEY,  # type: ignore[attr-defined]
        )

    def reg_values(self, path: str) -> Optional[dict]:
        """Get all values of an HKLM key, or None if the key doesn't exist."""
        import winreg  # pylint: disable=import-outside-toplevel,import-error

        try:
            key = self._open_key(path)
        except FileNotFoundError:
            return None
        values = {}
        with key:
            index = 0
            while True:
                try:
                    name, data, _type = winreg.EnumValue(  # type: ignore[attr-defined]
                        key, index
                    )
                except OSError:
                    break
                values[name] = data
                index += 1
        return values

    def reg_subkeys(self, path: str) -> Optional[List[str]]:
        """Get the subkey names of an HKLM key, or None if it doesn't exist."""
        import winreg  # pylint: disable=import-outside-toplevel,import-error

        try:
            key = self._open_key(path)
        except FileNotFoundError:
            return None
        names = []
        with key:
            index = 0
            while True:
                try:
                    names.append(winreg.EnumKey(key, index))  # type: ignore[attr-defined]
                except OSError:
                    break
                index += 1
        return names

    def powershell_json(self, script: str) -> Any:
        """Run a PowerShell script that outputs JSON, and parse it."""
        result = besapi.plugin_utilities.run_logged(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script]
        )
        return json.loads(result.stdout) if result.stdout.strip() else None

    def sqlcmd(self, server: str, query: str) -> List[List[str]]:
        """Run a query with Windows authentication, returning rows of columns."""
        result = besapi.plugin_utilities.run_logged(self._sqlcmd(server, query))
        return [line.split("|") for line in result.stdout.splitlines() if line.strip()]

    @staticmethod
    def _sqlcmd(server: str, query: str) -> List[str]:
        extra_paths = [
            rf"C:\Program Files\Microsoft SQL Server\{folder}\Tools\Binn\SQLCMD.EXE"
            for folder in ("170", "160", "150", "140", "130", "120", "110", "100")
        ]
        sqlcmd = besapi.plugin_utilities.find_executable("sqlcmd", extra_paths)
        if not sqlcmd:
            raise FileNotFoundError("sqlcmd was not found")
        return [
            sqlcmd,
            "-S",
            server,
            "-E",
            "-b",
            "-h",
            "-1",
            "-W",
            "-s",
            "|",
            "-Q",
            query,
        ]

    def port_open(self, port: int) -> bool:
        """Check if something is listening on a local TCP port."""
        try:
            with socket.create_connection(("localhost", port), timeout=3):
                return True
        except OSError:
            return False

    def file_exists(self, path: str) -> bool:
        """Check if a file exists."""
        return os.path.isfile(path)

    def walk(self, top: str):
        """Walk a folder tree like os.walk, top down so folders can be pruned."""
        return os.walk(top)

    def connect_share(self, share_root: str, user: str, password: str) -> None:
        """Connect to an SMB share with credentials, without a drive letter.

        Uses the Windows API rather than `net use`, so the password is never on
        a command line where other processes could see it.
        """
        # pylint: disable=import-outside-toplevel,import-error
        import win32netcon  # type: ignore[import-not-found]
        import win32wnet  # type: ignore[import-not-found]

        resource = win32wnet.NETRESOURCE()
        resource.dwType = win32netcon.RESOURCETYPE_DISK
        resource.lpRemoteName = share_root
        win32wnet.WNetAddConnection2(resource, password, user, 0)

    def disconnect_share(self, share_root: str) -> None:
        """Remove a connection made by connect_share()."""
        # pylint: disable=import-outside-toplevel,import-error
        import win32wnet  # type: ignore[import-not-found]

        win32wnet.WNetCancelConnection2(share_root, 0, True)

    def tcp_connect(self, server: str, port: int, timeout: float = 5) -> Optional[str]:
        """Try a TCP connection, None if it worked, otherwise the error."""
        try:
            with socket.create_connection((server, port), timeout=timeout):
                return None
        except OSError as err:
            return str(err)

    def dir_exists(self, path: str) -> bool:
        """Check if a folder exists."""
        return os.path.isdir(path)

    def make_dirs(self, path: str) -> None:
        """Create a folder and its parents."""
        os.makedirs(path, exist_ok=True)

    def write_probe(self, folder: str) -> None:
        """Check a folder can be written to."""
        check_writable(folder)

    def disk_free(self, path: str) -> int:
        """Free bytes where a path is, a local folder or a share."""
        return shutil.disk_usage(path).free

    def local_user(self, name: str) -> Optional[dict]:
        """A local account's details, None if it doesn't exist."""
        # pylint: disable=import-outside-toplevel,import-error
        import pywintypes  # type: ignore[import-not-found]
        import win32net  # type: ignore[import-not-found]

        try:
            info = win32net.NetUserGetInfo(None, name, 1)
        except pywintypes.error as err:
            if err.winerror == 2221:  # NERR_UserNotFound
                return None
            raise
        return {
            "name": info["name"],
            "comment": info.get("comment"),
            "flags": info["flags"],
        }

    def create_local_user(self, name: str, password: str, comment: str) -> None:
        """Create a local account with the Windows API, not a command line."""
        # pylint: disable=import-outside-toplevel,import-error
        import win32net  # type: ignore[import-not-found]
        import win32netcon  # type: ignore[import-not-found]

        win32net.NetUserAdd(
            None,
            1,
            {
                "name": name,
                "password": password,
                "priv": win32netcon.USER_PRIV_USER,
                "comment": comment,
                "flags": win32netcon.UF_SCRIPT
                | win32netcon.UF_DONT_EXPIRE_PASSWD
                | win32netcon.UF_PASSWD_CANT_CHANGE,
            },
        )

    def set_local_user_password(self, name: str, password: str) -> None:
        """Set a local account's password with the Windows API."""
        # pylint: disable=import-outside-toplevel,import-error
        import win32net  # type: ignore[import-not-found]

        win32net.NetUserSetInfo(None, name, 1003, {"password": password})

    def delete_local_user(self, name: str) -> None:
        """Remove a local account."""
        # pylint: disable=import-outside-toplevel,import-error
        import win32net  # type: ignore[import-not-found]

        win32net.NetUserDel(None, name)

    def run(self, cmd: List[str]) -> str:
        """Run a command, raising if it fails."""
        return besapi.plugin_utilities.run_logged(cmd).stdout

    def run_stream(
        self, cmd: List[str], on_line, timeout: Optional[float] = None
    ) -> tuple:
        """Run a command, giving each output line to `on_line` as it comes.

        Returns (exit code, output). The exit code is None when it ran longer
        than `timeout` seconds and was stopped.
        """
        try:
            process = subprocess.Popen(  # nosec B603
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                text=True,
                errors="replace",
                bufsize=1,
            )
        except OSError as err:
            return None, f"could not run it: {err}\n"
        timed_out = threading.Event()
        timer = None
        if timeout:

            def stop():
                timed_out.set()
                process.kill()

            timer = threading.Timer(timeout, stop)
            timer.start()
        lines = []
        try:
            for line in process.stdout:  # type: ignore[union-attr]
                line = line.rstrip("\r\n")
                lines.append(line)
                on_line(line)
            process.wait()
        finally:
            if timer:
                timer.cancel()
        output = "".join(line + "\n" for line in lines)
        if timed_out.is_set():
            return None, f"timed out after {timeout}s, stopped\n{output}"
        return process.returncode, output

    def sqlcmd_stream(self, server: str, query: str, on_line) -> None:
        """Run T-SQL, giving each output line as it comes, like a backup's
        progress, raising if it fails.
        """
        cmd = self._sqlcmd(server, query)
        code, output = self.run_stream(cmd, on_line)
        if code != 0:
            raise subprocess.CalledProcessError(code or 1, cmd[:1], output)

    def run_capture(self, cmd: List[str], timeout: float = 300) -> tuple:
        """Run a command a person typed here, returning (exit code, output).

        The exit code is None when it ran longer than `timeout` seconds.
        """
        try:
            result = subprocess.run(  # nosec B603
                cmd,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as err:
            partial = err.stdout or ""
            if isinstance(partial, bytes):
                partial = partial.decode(errors="replace")
            return None, f"timed out after {timeout}s, stopped\n{partial}"
        except OSError as err:
            return None, f"could not run it: {err}\n"
        return result.returncode, (result.stdout or "") + (result.stderr or "")

    def run_secret(self, cmd: List[str]) -> None:
        """Run a command with a secret in its arguments, logging none of it."""
        result = subprocess.run(  # nosec B603
            cmd, capture_output=True, text=True, check=False
        )
        if result.returncode:
            # NOTE: the arguments and output could hold the secret, never shown:
            raise RuntimeError(
                f"{os.path.basename(cmd[0])} failed with exit code {result.returncode}"
            )


def is_local_root_server(host) -> bool:
    """Check if this is the BigFix root server: Windows, with its registry key."""
    return host.is_windows() and host.reg_values(BIGFIX_SERVER_KEY) is not None


def is_local_sql_server(server: str, hostname: str) -> bool:
    """Check if a SQL server name, maybe with an instance or port, is this host."""
    name = re.split(r"[\\,]", server.strip())[0].lower()
    return name in {".", "localhost", "(local)", "127.0.0.1", hostname.lower()}


def pending_reboot(host) -> dict:
    """Check the usual indicators of a pending reboot, which block upgrades."""
    session_manager = host.reg_values(SESSION_MANAGER_KEY) or {}
    return {
        "component_based_servicing": host.reg_values(CBS_REBOOT_PENDING_KEY)
        is not None,
        "windows_update": host.reg_values(WU_REBOOT_REQUIRED_KEY) is not None,
        "pending_file_rename": bool(session_manager.get("PendingFileRenameOperations")),
    }


def _json_safe(value: Any) -> Any:
    if isinstance(value, bytes):
        return f"<{len(value)} bytes>"
    return value


def _reg_tree(host, path: str, depth: int = 2) -> Optional[dict]:
    """Dump a registry key's values and subkeys, a few levels deep."""
    values = host.reg_values(path)
    if values is None:
        return None
    tree: Dict[str, Any] = {
        "values": {name: _json_safe(data) for name, data in values.items()}
    }
    if depth > 0:
        tree["subkeys"] = {
            name: _reg_tree(host, path + "\\" + name, depth - 1)
            for name in host.reg_subkeys(path) or []
        }
    return tree


def _as_list(value: Any) -> list:
    """ConvertTo-Json gives an object for one item, a list for more."""
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _windows_info(host) -> dict:
    values = host.reg_values(WINDOWS_CURRENT_VERSION_KEY) or {}
    info: Dict[str, Any] = {
        name: values[name] for name in WINDOWS_VERSION_VALUES if name in values
    }
    info["pending_reboot"] = _probe(pending_reboot, host)
    info["features"] = _probe(host.powershell_json, PS_FEATURES)
    return info


def _sql_instances(host) -> dict:
    instances = {}
    for name, instance_id in (host.reg_values(SQL_INSTANCE_NAMES_KEY) or {}).items():
        setup = (
            host.reg_values(
                rf"SOFTWARE\Microsoft\Microsoft SQL Server\{instance_id}\Setup"
            )
            or {}
        )
        netlib = (
            host.reg_values(
                rf"SOFTWARE\Microsoft\Microsoft SQL Server\{instance_id}"
                r"\MSSQLServer\SuperSocketNetLib"
            )
            or {}
        )
        instances[name] = {"id": instance_id}
        instances[name].update({k: setup[k] for k in SQL_SETUP_VALUES if k in setup})
        instances[name].update({k: netlib[k] for k in SQL_NETLIB_VALUES if k in netlib})
    return instances


def _bigfix_dsns(host) -> dict:
    """The ODBC data sources BigFix uses: named `bes_...`, or named in its registry.

    Web Reports uses one named by `FillAggregateDB\\LocalDBDSN`, for example
    `LocalBESReportingServer`.
    """
    aggregate = host.reg_values(BIGFIX_SERVER_KEY + r"\FillAggregateDB") or {}
    named = (
        {str(aggregate["LocalDBDSN"]).lower()} if aggregate.get("LocalDBDSN") else set()
    )
    dsns = {}
    for base in (ODBC_INI_KEY, ODBC_INI_WOW_KEY):
        for name in host.reg_subkeys(base) or []:
            if name.lower().startswith("bes_") or name.lower() in named:
                dsns[f"{base}\\{name}"] = host.reg_values(base + "\\" + name) or {}
    return dsns


def _bigfix_sql_server(dsns: dict) -> Optional[str]:
    """The SQL server BigFix uses, from its bes_bfenterprise data source."""
    by_name = sorted(
        dsns.items(), key=lambda item: "bfenterprise" not in item[0].lower()
    )
    for _path, values in by_name:
        if values.get("Server"):
            return values["Server"]
    return None


def _sql_server_properties(host, server: str) -> dict:
    version, level, edition, collation, sysadmin = host.sqlcmd(
        server, SQL_SERVER_PROPERTIES
    )[0]
    return {
        "ProductVersion": version,
        "ProductLevel": level,
        "Edition": edition,
        "Collation": collation,
        "IsSysAdmin": sysadmin.strip() == "1",
    }


def _int_or_none(value: str) -> Optional[int]:
    return int(value) if value and value.strip().isdigit() else None


def _sql_databases(host, server: str) -> dict:
    databases = {}
    for name, state, recovery, compat_level, size_mb, last_backup in host.sqlcmd(
        server, SQL_DATABASES
    ):
        databases[name] = {
            "state": state,
            "recovery_model": recovery,
            "compatibility_level": _int_or_none(compat_level),
            "size_mb": _int_or_none(size_mb),
            "last_full_backup": None if last_backup == "NULL" else last_backup,
        }
    return databases


def _sql_info(host, sql_server: Optional[str], services: list) -> dict:
    dsns = _probe(_bigfix_dsns, host)
    server = (
        sql_server
        or (_bigfix_sql_server(dsns) if "error" not in dsns else None)
        or "localhost"
    )
    sql_services = [s for s in services if _is_sql_service(s)]
    return {
        "instances": _probe(_sql_instances, host),
        "bigfix_dsns": dsns,
        "bigfix_sql_server": server,
        "bigfix_sql_is_local": is_local_sql_server(server, socket.gethostname()),
        "services": sql_services,
        "agents": [s for s in sql_services if _is_sql_agent(s)],
        "server_properties": _probe(_sql_server_properties, host, server),
        "databases": _probe(_sql_databases, host, server),
    }


def _is_bigfix_service(service: dict) -> bool:
    display_name = service.get("DisplayName") or ""
    return display_name.startswith("BES ") or "bigfix" in display_name.lower()


def _is_sql_service(service: dict) -> bool:
    name = (service.get("Name") or "").upper()
    return name.startswith(("MSSQL", "SQL")) and not _is_bigfix_service(service)


def _is_sql_agent(service: dict) -> bool:
    """SQL Server Agent: SQLSERVERAGENT, or SQLAgent$<instance> for named ones."""
    name = (service.get("Name") or "").upper()
    return name == "SQLSERVERAGENT" or name.startswith("SQLAGENT$")


def _bigfix_ports(host) -> dict:
    """Check the default ports plus the BigFix and Web Reports ports it is set to."""
    ports = list(PORTS)
    server_port = (host.reg_values(BIGFIX_SERVER_KEY) or {}).get("Port")
    web_reports_url = (host.reg_values(BIGFIX_SERVER_KEY + r"\BESReports") or {}).get(
        "WRHTTP"
    )
    try:
        if server_port:
            ports.append(int(server_port))
        if web_reports_url and urllib.parse.urlsplit(web_reports_url).port:
            ports.append(urllib.parse.urlsplit(web_reports_url).port)
    except ValueError:
        logging.warning("unexpected port in the BigFix registry, using defaults")
    # unique, in order:
    return {str(port): host.port_open(port) for port in dict.fromkeys(ports)}


def _key_file_folders(values: dict, install_folder: Optional[str]) -> List[str]:
    """Where to look for key files: all of `BigFix Enterprise` if that's the parent."""
    server_folder = str(values.get("EnterpriseServerFolder") or install_folder or "")
    server_folder = server_folder.rstrip("\\")
    if not server_folder:
        return []
    parent = ntpath.dirname(server_folder)
    if ntpath.basename(parent).lower() == "bigfix enterprise":
        return [parent]
    folders = [server_folder]
    www_folder = str(values.get("wwwRootFolder") or "").rstrip("\\")
    if www_folder and not www_folder.lower().startswith(server_folder.lower() + "\\"):
        folders.append(www_folder)
    return folders


def _drive_roots(values: dict, install_folder: Optional[str]) -> List[str]:
    """The root of the server's drive, where a license.pvk is often kept."""
    server_folder = str(values.get("EnterpriseServerFolder") or install_folder or "")
    drive = ntpath.splitdrive(server_folder)[0]
    return [drive + "\\"] if len(drive) == 2 else []


def find_key_files(
    host,
    folders: List[str],
    max_depth: int = KEY_FILE_SEARCH_DEPTH,
    top_only: Optional[List[str]] = None,
) -> dict:
    """Find the masthead and license files by name, reporting paths only.

    Folders in top_only, like the drive root, are searched without subfolders.
    """
    found: Dict[str, List[str]] = {name: [] for name in SEARCHED_KEY_FILES}
    other_afxm = []
    top_only = [folder for folder in top_only or [] if folder not in folders]
    for root in folders + top_only:
        limit = 0 if root in top_only else max_depth
        for dirpath, dirnames, filenames in host.walk(root):
            relative = dirpath[len(root) :].strip("\\")
            depth = len(relative.split("\\")) if relative else 0
            # prune in place, so the walk doesn't descend into these:
            dirnames[:] = (
                []
                if depth >= limit
                else [d for d in dirnames if d.lower() not in KEY_FILE_SKIP_FOLDERS]
            )
            for filename in filenames:
                path = ntpath.join(dirpath, filename)
                if filename.lower() in found:
                    found[filename.lower()].append(path)
                elif filename.lower().endswith(".afxm"):
                    other_afxm.append(path)
    return {
        "searched": folders + top_only,
        "found": {name: sorted(paths) for name, paths in found.items()},
        "other_afxm": sorted(other_afxm)[:20],
    }


def _installer_transforms(host) -> dict:
    """The cached MSI transforms of the installed BigFix products, and if each exists.

    An upgrade first removes the old version, which needs its cached
    transforms (like `1033.MST` in a temp folder) to still be there.
    """
    found: Dict[str, Dict[str, bool]] = {}
    for key in host.reg_subkeys(MSI_PRODUCTS_KEY) or []:
        values = host.reg_values(MSI_PRODUCTS_KEY + "\\" + key) or {}
        product = str(values.get("ProductName") or "")
        if not BIGFIX_MSI_PRODUCT_PATTERN.search(product):
            continue
        transforms = found.setdefault(product, {})
        for transform in str(values.get("Transforms") or "").split(";"):
            # `|` marks a secure path, `:` a transform embedded in the package:
            transform = transform.strip()
            if not transform or transform.startswith(":"):
                continue
            path = transform.lstrip("|@")
            transforms[path] = host.file_exists(path)
    return found


def _bigfix_info(host, services: list) -> dict:
    bigfix_services = [s for s in services if _is_bigfix_service(s)]
    install_folder = None
    for service in bigfix_services:
        if service.get("Name") == "BESRootServer" and service.get("PathName"):
            install_folder = ntpath.dirname(service["PathName"].strip().strip('"'))

    values = host.reg_values(BIGFIX_SERVER_KEY) or {}
    info: Dict[str, Any] = {
        "version": values.get("Version"),
        "install_folder": install_folder,
        "services": bigfix_services,
        "ports": _probe(_bigfix_ports, host),
        "registry": _probe(_reg_tree, host, BIGFIX_SERVER_KEY),
        "installer_transforms": _probe(_installer_transforms, host),
        # paths only, never contents:
        "key_files": _probe(
            find_key_files,
            host,
            _key_file_folders(values, install_folder),
            KEY_FILE_SEARCH_DEPTH,
            _drive_roots(values, install_folder),
        ),
    }
    return info


def collect_local_info(host, sql_server: Optional[str] = None) -> dict:
    """Collect details only available on the root server itself, as admin."""
    if not is_local_root_server(host):
        return {"skipped": "not running on the BigFix root server"}
    if not host.is_admin():
        return {"skipped": "on the root server, but requires administrator rights"}

    services = _probe(host.powershell_json, PS_SERVICES)
    services = [] if isinstance(services, dict) else _as_list(services)
    return {
        "windows": _probe(_windows_info, host),
        "hardware": {
            "computer_system": _probe(host.powershell_json, PS_COMPUTER_SYSTEM),
            "operating_system": _probe(host.powershell_json, PS_OPERATING_SYSTEM),
            "disks": _probe(lambda: _as_list(host.powershell_json(PS_DISKS))),
        },
        "sql": _sql_info(host, sql_server, services),
        "bigfix": _bigfix_info(host, services),
    }


def _dicts(value: Any) -> List[dict]:
    """A PowerShell JSON result as a list of objects, a single one or an error."""
    if isinstance(value, dict):
        return [] if "error" in value else [value]
    return [item for item in _as_list(value) if isinstance(item, dict)]


def collect_hyperv_info(
    host, root_ip: Optional[str], vm_names: Optional[List[str]] = None
) -> dict:
    """Collect the Hyper-V host's details, and find the BigFix VMs.

    The BigFix VMs are the ones named by --vm-name, else the ones with the root
    server's address.
    """
    if not host.is_windows():
        return {"skipped": "not Windows"}
    if _probe(host.powershell_json, PS_HYPERV_HOST) is not True:
        return {"skipped": "not a Hyper-V host"}
    if not host.is_admin():
        return {"skipped": "a Hyper-V host, but requires administrator rights"}
    windows = _probe(_windows_info, host)
    vms = _dicts(_probe(host.powershell_json, PS_HYPERV_VMS))
    info: Dict[str, Any] = {
        "windows": windows,
        "windows_version": windows_server_version(_get(windows, "ProductName")),
        "vms": vms,
        "switches": _dicts(_probe(host.powershell_json, PS_HYPERV_SWITCHES)),
        "disks": _dicts(_probe(host.powershell_json, PS_DISKS)),
        "errors": [],
    }
    names = {str(vm.get("Name")) for vm in vms}
    info["root_ip"] = root_ip
    if vm_names:
        info["bigfix_vms"] = [name for name in vm_names if name in names]
        info["errors"] += [
            f"--vm-name {name} is not a VM on this host"
            for name in vm_names
            if name not in names
        ]
        info["bigfix_vms_matched_by"] = "--vm-name"
        return info
    by_address = [
        str(vm.get("Name"))
        for vm in vms
        if root_ip and root_ip in (vm.get("IPAddresses") or [])
    ]
    # with no address match, a single VM named like BigFix, to confirm. The root
    # server's name can resolve to another address here, like a public one:
    by_name = [name for name in sorted(names) if "bigfix" in name.lower()]
    if root_ip and not by_address:
        info["errors"].append(
            f"no VM has the root server's address {root_ip}, it may be a public"
            " or NAT address"
        )
    if by_address:
        info["bigfix_vms"], info["bigfix_vms_matched_by"] = by_address, "address"
    elif len(by_name) == 1:
        info["bigfix_vms"], info["bigfix_vms_matched_by"] = by_name, "name"
    else:
        info["bigfix_vms"], info["bigfix_vms_matched_by"] = [], None
        info["errors"].append(
            "could not tell which VM is the root server, give --vm-name"
            + ("" if root_ip else ", the root server's address wasn't found")
        )
    return info


def vm_disk_bytes(vm: dict) -> int:
    """A VM's disk space, with every parent of a checkpoint's differencing disk."""
    total = 0
    for disk in vm.get("Disks") or []:
        chain = disk.get("Chain") or [disk]
        total += sum(int(link.get("Bytes") or 0) for link in chain)
    return total


# ---------------------------------------------------------------- report

REDACTED = "<redacted>"
SECRET_KEY_PATTERN = re.compile(r"pass|pwd|secret|token|credential|private.?key", re.I)
# flags about a secret, like `SOAPPasswordIsEncrypted`, not the secret itself:
SECRET_FLAG_KEY_PATTERN = re.compile(r"(IsEncrypted|Encryption)$", re.I)
SECRET_IN_STRING_PATTERN = re.compile(r"(?i)\b(pwd|password)=[^;]*")
IPV4_PATTERN = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")


def redact(data: Any, hosts: Optional[List[str]] = None) -> Any:
    """Remove secrets at any depth, and optionally host names and IP addresses.

    Arguments:
        data: JSON like data.
        hosts: host names to mask. If given, IPv4 addresses are masked too.
    """
    if isinstance(data, dict):
        return {
            key: (
                REDACTED
                if SECRET_KEY_PATTERN.search(str(key))
                and not SECRET_FLAG_KEY_PATTERN.search(str(key))
                else redact(value, hosts)
            )
            for key, value in data.items()
        }
    if isinstance(data, list):
        return [redact(item, hosts) for item in data]
    if isinstance(data, str):
        if data.startswith(("{obf}", "{dpapi}")):
            return REDACTED
        data = SECRET_IN_STRING_PATTERN.sub(lambda m: f"{m.group(1)}={REDACTED}", data)
        if hosts is not None:
            for host in sorted({h for h in hosts if h}, key=len, reverse=True):
                data = re.sub(rf"\b{re.escape(host)}\b", "<host>", data)
            data = IPV4_PATTERN.sub("<ip>", data)
    return data


def _get(data: Any, *keys) -> Any:
    """Get a nested value, None if any level is missing or an error."""
    for key in keys:
        if not isinstance(data, dict) or key not in data:
            return None
        data = data[key]
    return data


def current_state(rest: dict, local: dict) -> dict:
    """Work out the current BigFix, Windows Server and SQL Server versions.

    Local details win when available, otherwise the REST API is used.
    """
    state = {
        "bigfix": _get(rest, "serverinfo", "version")
        or _get(local, "bigfix", "version"),
        "windows": windows_server_version(_get(local, "windows", "ProductName"))
        or windows_server_version(_get(rest, "root_server", "os")),
        "mssql": sql_major_from_version(
            _get(local, "sql", "server_properties", "ProductVersion")
            or _get(rest, "serverinfo", "dbVersion")
        ),
        "mssql_level": _get(local, "sql", "server_properties", "ProductLevel"),
    }
    compat_levels = [
        _get(local, "sql", "databases", name, "compatibility_level")
        for name in BIGFIX_DATABASES
    ]
    compat_levels = [level for level in compat_levels if level is not None]
    if compat_levels:
        state["db_compat_level"] = min(compat_levels)
    return {key: value for key, value in state.items() if value is not None}


def parse_windows_datetime(value: Optional[str]) -> Optional[datetime.datetime]:
    """Parse a PowerShell `ToString('o')` time, which has 7 fractional digits.

    A time with no offset is taken as UTC.
    """
    match = re.match(
        r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?(Z|[+-]\d\d:\d\d)?$",
        str(value or ""),
    )
    if not match:
        return None
    base, fraction, offset = match.groups()
    fraction = ((fraction or "") + "000000")[:6]
    offset = "+00:00" if offset in (None, "Z") else offset
    return datetime.datetime.fromisoformat(f"{base}.{fraction}{offset}")


def _bigfix_sql_instance(local: dict) -> Optional[dict]:
    """The registry details of the SQL instance BigFix uses, if it is local."""
    server = _get(local, "sql", "bigfix_sql_server") or ""
    name = server.split("\\", 1)[1] if "\\" in server else "MSSQLSERVER"
    instances = _get(local, "sql", "instances") or {}
    for instance_name, instance in instances.items():
        if instance_name.lower() == name.lower() and isinstance(instance, dict):
            return instance
    return None


def _bigfix_database_bytes(local: dict) -> int:
    databases = _get(local, "sql", "databases") or {}
    return (
        sum(
            (databases.get(name) or {}).get("size_mb") or 0
            for name in BIGFIX_DATABASES
            if isinstance(databases.get(name), dict)
        )
        * 1024**2
    )


def report_warnings(local: dict, now: Optional[datetime.datetime] = None) -> List[str]:
    """Things to fix or know about before starting, from the local details."""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    warnings = []
    for indicator, pending in (_get(local, "windows", "pending_reboot") or {}).items():
        if pending:
            warnings.append(f"a reboot is pending ({indicator}), it blocks upgrades")

    boot = parse_windows_datetime(
        _get(local, "hardware", "operating_system", "LastBootUpTime")
    )
    if boot and (now - boot).days > LONG_UPTIME_DAYS:
        warnings.append(
            f"the server has been up for {(now - boot).days} days: reboot it and"
            " check it comes back cleanly before starting"
        )

    pvk_paths = _get(local, "bigfix", "key_files", "found", "license.pvk")
    if pvk_paths:
        warnings.append(
            f"license.pvk is on the server ({', '.join(pvk_paths)}), keep it offline"
        )
    found = _get(local, "bigfix", "key_files", "found") or {}
    # the backup copies the server's actionsite.afxm as masthead.afxm:
    if found.get("masthead.afxm") == [] and found.get(MASTHEAD_SOURCE) == []:
        warnings.append(
            "no masthead.afxm or actionsite.afxm was found on the server,"
            " have a masthead copy before the backup"
        )

    if _get(local, "sql", "server_properties", "IsSysAdmin") is False:
        warnings.append("the current user is not a SQL Server sysadmin")
    if _get(local, "sql", "bigfix_sql_is_local") is False:
        warnings.append("the BigFix database is on a remote SQL server")
    edition = _get(local, "sql", "server_properties", "Edition") or ""
    if "developer" in edition.lower() or "evaluation" in edition.lower():
        warnings.append(
            f"SQL Server is {edition}: an in-place upgrade keeps the edition, check"
            " licensing with your license owner before relying on it in production"
        )

    databases = _get(local, "sql", "databases") or {}
    for name in BIGFIX_DATABASES:
        database = databases.get(name)
        if isinstance(database, dict) and not database.get("last_full_backup"):
            warnings.append(f"{name} has never had a full backup, according to msdb")

    dsns = _get(local, "sql", "bigfix_dsns") or {}
    drivers = sorted(
        {
            ntpath.basename(str(values.get("Driver")))
            for values in dsns.values()
            if isinstance(values, dict)
            and "sqlncli" in str(values.get("Driver")).lower()
        }
    )
    if drivers:
        warnings.append(
            f"BigFix connects with SQL Server Native Client ({', '.join(drivers)}),"
            " per HCL BigFix 11 Patch 8 and later need Microsoft ODBC Driver 17"
        )

    transforms = _get(local, "bigfix", "installer_transforms") or {}
    for product, paths in transforms.items():
        if not isinstance(paths, dict):
            continue
        for path, exists in paths.items():
            if not exists:
                warnings.append(
                    f"the {product} installer's cached transform {path} is missing,"
                    " so the upgrade can't remove the old version: put back the same"
                    " file from the installer of the installed version first"
                )

    version = _get(local, "bigfix", "version")
    certificate = (_bigfix_sql_instance(local) or {}).get("Certificate")
    if (
        certificate is not None
        and not str(certificate).strip()
        and (
            not version
            or version_tuple(version) < version_tuple(ODBC18_INSTALLER_VERSION)
        )
    ):
        warnings.append(
            "SQL Server uses its self-generated certificate, which BigFix"
            f" {ODBC18_INSTALLER_VERSION} setup's ODBC Driver 18 connection doesn't"
            " trust, so its database upgrade fails: give SQL Server a trusted"
            " certificate first, or finish the database upgrade with BESAdmin"
        )

    disks = _get(local, "hardware", "disks")
    disks = disks if isinstance(disks, list) else []
    for disk in disks:
        if disk.get("FreeSpace") is not None and disk["FreeSpace"] < LOW_DISK_BYTES:
            warnings.append(f"low free disk space on {disk.get('DeviceID')}")

    # a full backup next to the databases needs about their size again:
    data_root = (_bigfix_sql_instance(local) or {}).get("SQLDataRoot") or ""
    data_drive = ntpath.splitdrive(data_root)[0].upper()
    database_bytes = _bigfix_database_bytes(local)
    for disk in disks:
        free = disk.get("FreeSpace")
        if str(disk.get("DeviceID")).upper() != data_drive or free is None:
            continue
        needed = database_bytes * BACKUP_SPACE_FACTOR + LOW_DISK_BYTES
        if free < needed:
            warnings.append(
                f"not enough free space on {data_drive} for a full backup of the"
                f" BigFix databases (about {needed / 1024**3:.0f} GB needed,"
                f" {free / 1024**3:.0f} GB free): back up to another volume or a share"
            )
    return warnings


def mark_met_prerequisites(path: dict, rest: dict) -> None:
    """Mark upgrade prerequisites the current server already meets, in place."""
    parameters = _get(rest, "masthead_parameters", "parsed") or {}
    if parameters.get("Enhanced91Security") is not True:
        return
    for step in path.get("steps", []):
        step["prerequisites"] = [
            (
                "Enhanced Security is already enabled (masthead Enhanced91Security)"
                if prerequisite.startswith("Enable Enhanced Security")
                else prerequisite
            )
            for prerequisite in step["prerequisites"]
        ]


def build_report(
    bes_conn,
    host,
    compat: dict,
    target: Optional[dict] = None,
    sql_server: Optional[str] = None,
    redact_hosts: bool = False,
    vm_names: Optional[List[str]] = None,
) -> dict:
    """Build the full JSON report, with the upgrade assessment, secrets removed.

    On the Hyper-V host, it also checks the host runs the root server's planned
    Windows versions.
    """
    # pylint: disable=too-many-arguments,too-many-locals
    rest = collect_rest_info(bes_conn)
    local = collect_local_info(host, sql_server)
    root_ips = _get(rest, "root_server", "properties", "IP Address") or []
    # without REST, from the host of this computer's client masthead:
    root_ip = str(root_ips[0]) if root_ips else discover_root_ip(CLIENT_MASTHEAD_PATHS)
    hyperv = collect_hyperv_info(host, root_ip, vm_names)
    target = dict(
        default_target(compat), **{k: v for k, v in (target or {}).items() if v}
    )

    assessment: Dict[str, Any] = {"target": target, "warnings": report_warnings(local)}
    state = current_state(rest, local)
    assessment["current_state"] = state
    path: Optional[dict] = None
    if all(state.get(key) for key in ("bigfix", "windows", "mssql")):
        assessment["current_state_check"] = check_state(compat, state)
        path = find_upgrade_path(compat, state, target)
        mark_met_prerequisites(path, rest)
        assessment["compatibility"] = path
        local_sql = _get(local, "sql", "bigfix_sql_is_local") is not False
        assessment["planned_steps"] = [
            {"id": step.id, "title": step.title}
            for step in build_steps(path, local_sql=local_sql)
        ]
    else:
        assessment["compatibility"] = {
            "error": "could not work out the current versions, see current_state"
        }
    if "skipped" not in hyperv:
        guests = [state["windows"]] if state.get("windows") else []
        guests += [
            step["to"]
            for step in (path or {}).get("steps", [])
            if step["component"] == "windows"
        ]
        # the target, even when the root server's own versions aren't known:
        if target.get("windows") and target["windows"] not in guests:
            guests.append(target["windows"])
        check = hyperv_guest_check(compat, hyperv.get("windows_version"), guests)
        assessment["hyperv"] = dict(check, guests=guests)
    assessment["sources"] = sorted(
        {url for section in compat.values() for url in _sources(section)}
    )

    report = {
        "meta": {
            "script_version": __version__,
            "besapi_version": besapi.besapi.__version__,
            "generated_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "hostname": socket.gethostname(),
            "python": platform.python_version(),
            "platform": platform.platform(),
            "running_on_root_server": is_local_root_server(host),
            "is_admin": host.is_admin() if host.is_windows() else None,
        },
        "rest": rest,
        "local": local,
        "hyperv": hyperv,
        "upgrade_assessment": assessment,
    }

    hosts = None
    if redact_hosts:
        hosts = [
            socket.gethostname(),
            _get(rest, "masthead", "fqdn"),
            _get(rest, "root_server", "name"),
            _get(local, "sql", "bigfix_sql_server"),
        ]
    return redact(report, hosts)


def _sources(section: Any) -> List[str]:
    """Source URLs anywhere in a compat data section."""
    if not isinstance(section, dict):
        return []
    urls = list(section.get("sources", []))
    for value in section.values():
        if isinstance(value, dict):
            urls.extend(_sources(value))
    return urls


# ---------------------------------------------------------------- walkthrough


@dataclasses.dataclass
class Step:
    """One step of the walkthrough.

    `actions` are done by the script, by name from ACTIONS, the instructions
    are for the operator, who confirms each step is complete.
    """

    id: str
    title: str
    instructions: str
    actions: List[str] = dataclasses.field(default_factory=list)
    # True when a person has to change something, who then answers done, else
    # the script did it and the operator reviews it and answers next:
    manual: bool = False
    # what the person has to do, said again just before the question:
    todo: str = ""
    # checks run when done is answered, by name from VERIFIERS:
    verify: List[str] = dataclasses.field(default_factory=list)


def _id_part(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", value.lower()).strip("_")


def _upgrade_instructions(step: dict, local_sql: bool) -> str:
    component, before, target = step["component"], step["from"], step["to"]
    lines = []
    if component == "mssql":
        if not local_sql:
            lines.append(
                "The BigFix database is on a remote SQL server: upgrade SQL Server"
                f" {before} to {target} on that host, with its own backups first."
            )
        else:
            lines.append(
                f"Upgrade SQL Server {before} to {target} in place: run the SQL"
                f" Server {target} setup.exe, choose Upgrade from a previous version,"
                " and select the instance BigFix uses."
            )
    elif component == "windows":
        lines.append(
            f"Upgrade Windows Server {before} to {target} in place: mount the"
            f" Windows Server {target} media, run setup.exe, keep files and apps,"
            " and keep the same edition and Desktop Experience. Rerun this script"
            " after the reboots."
        )
    else:
        if not local_sql:
            lines.append(
                "The BigFix database is on a remote SQL server: just before this"
                " upgrade, rebuild its fragmented indexes there, as a reindex during"
                " the upgrade's schema changes can make it take far longer."
            )
        lines.append(
            f"Upgrade the BigFix server from {before} to {target} or later, with the"
            " BigFix server installer or the upgrade Fixlet in BES Support."
        )
    lines.extend(f"Prerequisite: {item}" for item in step["prerequisites"])
    lines.extend(f"Note: {item}" for item in step["notes"])
    return "\n".join(lines)


def _upgrade_checks(step: dict, service_pack: Optional[dict]) -> List[str]:
    """Checks run as an upgrade step starts, before the operator upgrades."""
    checks = []
    if service_pack:
        checks.append(f"check_service_pack:{service_pack['level']}")
    if step.get("check_compat"):
        checks.append(f"check_compat:{step['check_compat']}")
    if step.get("hyperv_min_host"):
        checks.append(f"check_hyperv_host:{step['hyperv_min_host']}")
    return checks


def _upgrade_todo(step: dict, local_sql: bool) -> str:
    """What the operator does for an upgrade step, said just before asking."""
    component, target = step["component"], step["to"]
    if component == "mssql":
        where = "on this server" if local_sql else "on the SQL server host"
        return (
            f"Run SQL Server {target} setup.exe {where} as Administrator, choose"
            " Upgrade from a previous version, pick the instance BigFix uses, and"
            " let it finish, rebooting if it asks. Then install the latest"
            f" Cumulative Update for SQL Server {target}, and come back here."
        )
    if component == "windows":
        return (
            f"Mount the Windows Server {target} media, run setup.exe, keep files and"
            " apps and the same edition, and let it reboot. Then rerun this script"
            " and answer done."
        )
    return (
        f"Upgrade the BigFix server to {target} or later, with its installer or"
        " the upgrade Fixlet. Then come back here."
    )


def _upgrade_verify(step: dict, local_sql: bool) -> List[str]:
    """Checks run when done is answered for an upgrade step."""
    component, target = step["component"], step["to"]
    if component == "mssql":
        # a remote SQL Server is still reached by its name from this server:
        return [f"verify_mssql:{target}"]
    if component == "windows":
        return [f"verify_windows:{target}"]
    return [f"verify_bigfix:{target}"] + (["verify_bigfix_db"] if local_sql else [])


def _service_pack_instructions(service_pack: dict) -> str:
    version, level = service_pack["mssql"], service_pack["level"]
    return (
        f"Install SQL Server {version} {level} on the instance BigFix uses, with"
        " BigFix still stopped: run the service pack setup as Administrator, pick"
        " the instance, and reboot if setup asks. Only use Microsoft-signed media."
        f" The next step checks SQL Server reports {level} before upgrading. If"
        " setup fails, see Summary.txt in the newest folder under Setup"
        " Bootstrap\\Log."
    )


def build_steps(path: dict, local_sql: bool = True) -> List[Step]:
    """Build the walkthrough steps for an upgrade path from find_upgrade_path().

    BigFix is stopped before the backup, as HCL's backup procedure says, and
    stays stopped for the first snapshot.
    """
    backup_actions = ["registry_export", "key_files", "masthead", "client_data"]
    backup_actions += ["folder_backup", "db_info"]
    if local_sql:
        backup_actions.append("sql_backup")
    backup_actions += ["server_keys", "restore_notes", "verify_backup"]

    steps = [
        Step(
            "preflight",
            "Preflight checks and baseline",
            "Review the checks. Fix any pending reboot, low disk space or failed"
            " service before continuing.",
            ["collect_baseline"],
        ),
        Step(
            "data_cleanup",
            "Clear out old data",
            "Less data makes the backup, the index rebuild and the BigFix"
            " upgrade's database changes quicker, so while BigFix still runs:\n"
            "  1. Delete computers that have not reported in a long time: the"
            " script lists them, and deletes them if you agree.\n"
            "  2. Run the BESAdmin cleanup options, which also remove the data of"
            " deleted computers.\n"
            "  3. Run BESAdmin's Property ID Mapper.\n"
            "Fragmented indexes are rebuilt just before the BigFix upgrade, after"
            " this cleanup. In a small or recently cleaned environment, skip this.",
            ["stale_computers"],
            manual=True,
            todo="Run the BESAdmin cleanup options, then BESAdmin's Property ID"
            " Mapper, and come back here. skip if there's nothing to clear out.",
        ),
        Step(
            "stop_services_0",
            "Stop BigFix for the backup",
            "BigFix services are stopped in HCL's order and set to Manual. Close"
            " all consoles, and stop remote WebUI or Web Reports servers.",
            ["remote_processes", "stop_services"],
        ),
        Step(
            "backup",
            "Back up BigFix",
            "Following HCL's server backup: registry, keys, masthead, the server's"
            " own client identity, server folders, DB info, COPY_ONLY database"
            " backups, and optionally the decrypted server keys. RESTORE_NOTES.txt"
            " in the backup folder says how to restore. The backup is then checked"
            " against what was recorded, before you look at it too. Copy the"
            " backups off this server, and keep license.pvk offline.",
            backup_actions,
        ),
    ]
    for number, step in enumerate(path["steps"], start=1):
        upgrade_id = f"upgrade_{number}_{step['component']}_{_id_part(step['to'])}"
        if number > 1:
            steps.append(
                Step(
                    f"stop_services_{number}",
                    "Stop BigFix services",
                    "BigFix services are stopped and set to Manual so they stay"
                    " stopped across reboots. Close all consoles.",
                    ["stop_services"],
                )
            )
        steps.extend(
            [
                Step(
                    f"snapshot_{number}",
                    "Snapshot the VM",
                    "Take a VM snapshot now, ideally with the VM shut down, or at"
                    " least with services stopped, so SQL Server is consistent."
                    f" Name it like `before {step['component']} {step['to']}`. In a"
                    " session with the Hyper-V host, it's asked to take it.",
                    [f"checkpoint:snapshot_{number}"],
                ),
            ]
        )
        service_pack = step.get("service_pack") if local_sql else None
        if service_pack:
            steps.append(
                Step(
                    f"service_pack_{number}",
                    f"Apply SQL Server {service_pack['mssql']}"
                    f" {service_pack['level']}",
                    _service_pack_instructions(service_pack),
                    manual=True,
                    todo=f"Run the SQL Server {service_pack['mssql']}"
                    f" {service_pack['level']} setup on this server as Administrator,"
                    " pick the instance BigFix uses, and reboot if it asks. Then come"
                    " back here.",
                    verify=[f"verify_service_pack:{service_pack['level']}"],
                )
            )
        if step["component"] == "bigfix" and local_sql:
            steps.append(
                Step(
                    f"pre_upgrade_{number}",
                    "Check before the BigFix upgrade",
                    "A BigFix upgrade changes the database schema, and an installer"
                    " can report success with it left partially upgraded. So first:"
                    " a fresh database backup, then SQL Server's patch level, recent"
                    " crashes, scalar UDF inlining and memory are checked, and"
                    " CHECKDB is offered. Last, fragmented indexes are rebuilt, so"
                    " the upgrade doesn't spend hours reindexing.",
                    [
                        "sql_backup",
                        "check_sql_patch",
                        "check_sql_health",
                        "check_udf_inlining",
                        "checkdb",
                        "sql_memory_note",
                        # last, as close to the upgrade as can be:
                        "reindex",
                    ],
                )
            )
        steps.extend(
            [
                Step(
                    upgrade_id,
                    f"Upgrade {step['component']} to {step['to']}",
                    _upgrade_instructions(step, local_sql),
                    _upgrade_checks(step, service_pack),
                    manual=True,
                    todo=_upgrade_todo(step, local_sql),
                    verify=_upgrade_verify(step, local_sql),
                ),
                Step(
                    f"start_services_{number}",
                    "Start BigFix services",
                    "BigFix services are started again."
                    + (
                        " First the databases' compatibility level is raised to"
                        f" {step['raise_compat']}, which BigFix needs."
                        if step.get("raise_compat")
                        else ""
                    )
                    + (
                        " On SQL Server 2019 and later, TSQL_SCALAR_UDF_INLINING is"
                        " turned off in the BigFix databases, after asking."
                        if step["component"] == "mssql"
                        else ""
                    ),
                    (
                        [f"raise_compat:{step['raise_compat']}"]
                        if step.get("raise_compat")
                        else []
                    )
                    # after any SQL Server upgrade, as 2019 and later have it:
                    + (["udf_inlining_off"] if step["component"] == "mssql" else [])
                    + ["start_services"],
                ),
                Step(
                    f"validate_{number}",
                    "Validate",
                    "The server is checked against the baseline. Check the console"
                    " connects and clients report before continuing.",
                    ["validate"]
                    + (["check_web_reports"] if step["component"] == "bigfix" else []),
                ),
            ]
        )
    steps.extend(
        [
            Step(
                "final_validation",
                "Final validation",
                "The server is checked against the baseline, and the services'"
                " original start types are restored.",
                ["validate", "restore_start_types"],
            ),
            Step(
                "cleanup",
                "Clean up",
                "After an agreed soak period, delete the VM snapshots, and securely"
                " remove old backups that are no longer needed, especially the"
                " decrypted server keys and client KeyStorage.",
                manual=True,
                todo="After the soak period, delete the VM snapshots and the old"
                " backups you no longer need. quit leaves this for later.",
            ),
        ]
    )
    return steps


def load_state(path: str) -> dict:
    """Load walkthrough progress, or start fresh."""
    try:
        with open(path, encoding="utf-8") as state_file:
            return json.load(state_file)
    except FileNotFoundError:
        return {"done": [], "reports": {}}


def save_state(path: str, state: dict) -> None:
    """Save walkthrough progress, atomically so a crash can't corrupt it.

    Readable by its owner only on POSIX, it can hold session resume tokens. On
    Windows it inherits its folder's permissions.
    """
    temp_path = path + ".tmp"
    with contextlib.suppress(FileNotFoundError):
        os.remove(temp_path)
    descriptor = os.open(temp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as state_file:
        json.dump(state, state_file, indent=2)
    os.replace(temp_path, path)


def mark_step_done(state: dict, step_id: str) -> None:
    """Record a step as complete."""
    if step_id not in state["done"]:
        state["done"].append(step_id)


def leave_out_new_steps(steps: List[Step], state: dict) -> None:
    """Skip steps not done that come before a done one.

    Only a step new in this version of the script can be like that, and it
    would run out of order, like clearing out data with the services stopped.
    """
    done = set(state["done"])
    last = max((i for i, step in enumerate(steps) if step.id in done), default=0)
    for step in steps[:last]:
        if step.id not in done:
            print(f"NOTE: leaving out {step.id}, new since this walkthrough started")
            mark_step_done(state, step.id)
            state.setdefault("skipped", []).append(step.id)


def next_step(steps: List[Step], state: dict) -> Optional[Step]:
    """Get the first step not done yet, None when finished."""
    return next((step for step in steps if step.id not in state["done"]), None)


# HCL's backup procedure stops WebUI, Web Reports, Client, GatherDB, FillDB,
# then the Root Server. Lower stops first, any other BES service before them:
SERVICE_STOP_RANKS = [
    ("webui", 0),
    ("web reports", 1),
    ("webreports", 1),
    ("client", 2),
    ("gather", 3),
    ("filldb", 4),
    ("root server", 5),
    ("rootserver", 5),
]


def service_stop_order(services: List[dict]) -> List[str]:
    """Get BigFix service names in the order to stop them, reverse to start."""

    def rank(service: dict) -> int:
        names = f"{service.get('DisplayName', '')} {service.get('Name', '')}".lower()
        return next((r for keyword, r in SERVICE_STOP_RANKS if keyword in names), -1)

    return [service["Name"] for service in sorted(services, key=rank)]


def services_to_start(services: List[dict]) -> List[str]:
    """Services to start again: only those running at baseline, reverse stop order."""
    running = [service for service in services if service.get("State") == "Running"]
    return list(reversed(service_stop_order(running)))


def compare_baselines(before: dict, after: dict) -> List[str]:
    """Find meaningful differences between two local reports."""
    differences = []

    def services(report):
        found = _get(report, "bigfix", "services")
        return {s["Name"]: s for s in found} if isinstance(found, list) else {}

    after_services = services(after)
    for name, service in services(before).items():
        if name not in after_services:
            differences.append(f"service {name} is missing")
        elif after_services[name].get("State") != service.get("State"):
            differences.append(
                f"service {name} was {service.get('State')},"
                f" now {after_services[name].get('State')}"
            )

    after_ports = _get(after, "bigfix", "ports") or {}
    for port, listening in (_get(before, "bigfix", "ports") or {}).items():
        if after_ports.get(port) != listening:
            differences.append(
                f"port {port} was {'open' if listening else 'closed'},"
                f" now {'open' if after_ports.get(port) else 'closed'}"
            )

    after_databases = _get(after, "sql", "databases") or {}
    for name, database in (_get(before, "sql", "databases") or {}).items():
        if not isinstance(database, dict):
            continue
        if name not in after_databases:
            differences.append(f"database {name} is missing")
        elif after_databases[name].get("state") != database.get("state"):
            differences.append(
                f"database {name} was {database.get('state')},"
                f" now {after_databases[name].get('state')}"
            )

    for label, keys in (
        ("SQL Server version", ("sql", "server_properties", "ProductVersion")),
        ("Windows", ("windows", "ProductName")),
        ("Windows build", ("windows", "CurrentBuild")),
        ("BigFix version", ("bigfix", "version")),
    ):
        old, new = _get(before, *keys), _get(after, *keys)
        if old != new:
            differences.append(f"{label} changed: {old} -> {new}")
    return differences


def require_walkthrough_host(host) -> None:
    """Exit unless running on the root server as an administrator."""
    if not is_local_root_server(host):
        raise SystemExit("The walkthrough must run on the BigFix root server itself.")
    if not host.is_admin():
        raise SystemExit("The walkthrough requires an elevated administrator prompt.")


SAFE_NAME_PATTERN = re.compile(r"^[A-Za-z0-9_]+$")
UNSAFE_PATH_PATTERN = re.compile(r"['\";\[\]]")


def supports_backup_compression(mssql: Optional[str], edition: Optional[str]) -> bool:
    """Check if this SQL Server version and edition can create compressed backups.

    SQL Server 2008 only in Enterprise and Developer, 2008 R2 and later also in
    Standard. Never in Express, Web or Workgroup.
    """
    if not mssql or not edition:
        return False
    edition = edition.lower()
    editions = ["enterprise", "developer"]
    if mssql != "2008":
        editions += ["standard", "datacenter"]
    return any(name in edition for name in editions)


def sql_backup_queries(
    database: str, backup_path: str, compression: bool = False
) -> List[str]:
    """T-SQL to back up a database COPY_ONLY, so the backup chain is unchanged,
    then verify it.
    """
    if not SAFE_NAME_PATTERN.match(database):
        raise ValueError(f"unexpected database name: {database!r}")
    if UNSAFE_PATH_PATTERN.search(backup_path):
        raise ValueError(f"unexpected characters in backup path: {backup_path!r}")
    options = "COPY_ONLY, CHECKSUM, INIT, STATS = 10"
    if compression:
        options += ", COMPRESSION"
    return [
        f"BACKUP DATABASE [{database}] TO DISK = N'{backup_path}' WITH {options}",
        f"RESTORE VERIFYONLY FROM DISK = N'{backup_path}' WITH CHECKSUM",
    ]


class BackupError(Exception):
    """A backup could not be made or verified."""


def is_unc_path(path: str) -> bool:
    """Check if a path is on an SMB share, like `\\\\server\\share\\folder`."""
    return path.startswith("\\\\")


def unc_share_root(path: str) -> Optional[str]:
    """Get the `\\\\server\\share` part of a UNC path, None if not UNC."""
    if not is_unc_path(path):
        return None
    server, share = path[2:].split("\\")[:2]
    return f"\\\\{server}\\{share}"


def check_backup_dir_arg(path: str) -> None:
    """Refuse a --backup-dir that isn't a full path, such as a UNC path whose
    backslashes a bash-like shell (Git Bash, MSYS) removed.
    """
    if is_unc_path(path) or ntpath.splitdrive(path)[0] or path.startswith("/"):
        return
    raise SystemExit(
        f'--backup-dir "{path}" is not a full path. If you gave a share like'
        r" \\server\share, your shell removed a backslash: run from cmd or"
        " PowerShell, or quote it in single quotes"
    )


def utc_now() -> datetime.datetime:
    """Now, in UTC: every time this script keeps is UTC, on every node."""
    return datetime.datetime.now(datetime.timezone.utc)


def backup_run_folder(base: str, hostname: str, now: datetime.datetime) -> str:
    """A folder per run under the backup location, so runs never overwrite.

    Named by UTC time, marked Z.
    """
    return os.path.join(base, f"{hostname}_{now:%Y%m%d_%H%M%S}Z")


def same_volume(path_a: str, path_b: str) -> bool:
    """Check if two Windows paths are on the same local drive."""
    drive_a = ntpath.splitdrive(path_a)[0].upper()
    return (
        bool(drive_a)
        and not is_unc_path(path_a)
        and (drive_a == ntpath.splitdrive(path_b)[0].upper())
    )


def default_staging_dir(local: dict) -> Optional[str]:
    """The Backup folder of the SQL instance BigFix uses, which it can write to."""
    data_root = (_bigfix_sql_instance(local) or {}).get("SQLDataRoot")
    return ntpath.join(data_root, "Backup") if data_root else None


def check_writable(folder: str) -> None:
    """Check a folder can be written to, by writing and removing a test file."""
    probe = os.path.join(folder, f"bigfix_upgrade_write_test_{os.getpid()}.tmp")
    with open(probe, "w", encoding="utf-8") as probe_file:
        probe_file.write("write test\n")
    os.remove(probe)


def sha256_file(path: str) -> str:
    """The SHA-256 of a file, read in chunks since backups are large."""
    digest = hashlib.sha256()
    with open(path, "rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


# long work reports its progress this often, in seconds:
PROGRESS_INTERVAL = 60
COPY_CHUNK = 8 * 1024 * 1024
SQL_PROGRESS = (
    "SET NOCOUNT ON; SELECT command, CAST(percent_complete AS decimal(5, 1)),"
    " estimated_completion_time / 60000 FROM sys.dm_exec_requests"
    " WHERE command LIKE 'BACKUP%' OR command LIKE 'RESTORE%'"
)


class ProgressPoller:
    """Calls `report` every PROGRESS_INTERVAL seconds while its block runs, for
    progress a command doesn't print itself, like a SQL backup's or an export's.
    """

    def __init__(self, report):
        self.report = report
        # The thread that started it, so its prints are forwarded like its own:
        self._parent = threading.get_ident()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def _run(self) -> None:
        adopt = getattr(sys.stdout, "adopt", None)
        if adopt:
            adopt(self._parent)
        try:
            while not self._stop.wait(PROGRESS_INTERVAL):
                try:
                    self.report()
                except Exception as err:  # pylint: disable=broad-exception-caught
                    logging.debug("progress check failed: %s", err)
        finally:
            release = getattr(sys.stdout, "release", None)
            if release:
                release()

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self._stop.set()
        self._thread.join(timeout=5)


class _CopyProgress:
    """Counts files and bytes copied, printing them every PROGRESS_INTERVAL."""

    def __init__(self, label: str, total: Optional[tuple] = None):
        self.label = label
        self.total_files, self.total_bytes = total or (0, 0)
        self.files = self.bytes = 0
        self._last = time.monotonic()

    def add(self, files: int, size: int) -> None:
        self.files += files
        self.bytes += size
        if time.monotonic() - self._last >= PROGRESS_INTERVAL:
            self._last = time.monotonic()
            print(
                f"  {self.label}: {self.files} of {self.total_files} files,"
                f" {self.bytes / 1024**3:.1f} of {self.total_bytes / 1024**3:.1f} GB"
            )


def _copy_file_with_progress(source: str, dest: str) -> None:
    """Copy a big file in chunks, printing GB copied every PROGRESS_INTERVAL."""
    size = os.path.getsize(source)
    done = 0
    last = time.monotonic()
    with open(source, "rb") as reader, open(dest, "wb") as writer:
        while True:
            chunk = reader.read(COPY_CHUNK)
            if not chunk:
                break
            writer.write(chunk)
            done += len(chunk)
            if time.monotonic() - last >= PROGRESS_INTERVAL:
                last = time.monotonic()
                print(
                    f"  {os.path.basename(source)}: {done / 1024**3:.1f} of"
                    f" {size / 1024**3:.1f} GB copied"
                )


def copy_verified(source: str, dest_folder: str) -> dict:
    """Copy a file, compare SHA-256 hashes, and only then remove the source."""
    dest = os.path.join(dest_folder, os.path.basename(source))
    _copy_file_with_progress(source, dest)
    source_hash, dest_hash = sha256_file(source), sha256_file(dest)
    if source_hash != dest_hash:
        raise BackupError(
            f"copy of {source} to {dest} does not match, the staging copy is kept"
        )
    os.remove(source)
    return {"file": dest, "sha256": dest_hash}


def choose_backup_mode(
    host, server: str, folder: str, compression: bool = False
) -> str:
    """Check if SQL Server itself can write backups to a folder.

    A tiny backup of `model` is tried there: `direct` if it works, otherwise
    `staged`, backing up locally and copying as the operator. The SQL Server
    service account often can't reach a share, like NETWORKSERVICE on a
    workgroup server.
    """
    probe = os.path.join(folder, f"bigfix_upgrade_probe_{os.getpid()}.bak")
    query = sql_backup_queries("model", probe, compression)[0]
    try:
        host.sqlcmd(server, query)
        return "direct"
    except Exception as err:  # pylint: disable=broad-exception-caught
        logging.info("SQL Server can't back up to %s, staging instead: %s", folder, err)
        return "staged"
    finally:
        with contextlib.suppress(OSError):
            os.remove(probe)


def connect_backup_share(ctx, getpass_fn=getpass.getpass) -> None:
    """Connect to the backup share with --backup-share-user, if one was given.

    The password is only passed to the connection, never kept or logged.
    """
    root = unc_share_root(ctx.args.backup_dir or "")
    user = ctx.args.backup_share_user
    if root and not user:
        # in a session, the share account the coordinator handed out:
        share = session_share(ctx)
        if share.get("user") and unc_share_root(share.get("unc") or "") == root:
            connect_replacing_stale(
                ctx.host, root, share["user"], share.get("password") or ""
            )
            logging.info("connected to %s as %s, from the session", root, share["user"])
        return
    if not root or not user:
        return
    ctx.host.connect_share(root, user, getpass_fn(f"Password for {user} on {root}: "))
    logging.info("connected to %s as %s", root, user)


def session_share(ctx) -> dict:
    """The backup share the session handed out, {} on its own."""
    getter = getattr(ctx.session, "share_credentials", None)
    return dict(getter() or {}) if getter else {}


@dataclasses.dataclass
class WalkthroughContext:
    """What the walkthrough actions need."""

    args: Any
    host: Any
    state: dict
    state_path: str
    # ask the operator, replaceable in tests:
    ask: Any = None
    input_fn: Any = None
    getpass_fn: Any = None
    share_connected: bool = False
    # the multi-node session this walkthrough runs in, None on its own:
    session: Any = None
    # set by an action when the operator has to do the step after all:
    manual_needed: bool = False
    # the REST connection, None when there isn't one:
    bes_conn: Any = None

    def confirm(self, prompt: str, default: str = "yes") -> bool:
        """Ask the operator to confirm, yes or no, Enter takes the default."""
        return (self.ask or _ask)(prompt, ["yes", "no"], default) == "yes"

    def read(self, prompt: str) -> str:
        """Ask the operator for a value."""
        return (self.input_fn or input)(prompt).strip()

    def read_secret(self, prompt: str) -> str:
        """Ask the operator for a secret, not echoed."""
        return (self.getpass_fn or getpass.getpass)(prompt)

    @property
    def dry_run(self) -> bool:
        """Only print what would be done."""
        return bool(self.args.dry_run)

    def execute(self, cmd: List[str]) -> None:
        """Run a command, or print it in a dry run."""
        if self.dry_run:
            print("DRY RUN, would run:", " ".join(cmd))
            return
        if hasattr(self.host, "run_stream"):
            # each line as it comes, so a long command shows its progress:
            code, output = self.host.run_stream(cmd, lambda line: print("  ", line))
            if code != 0:
                raise subprocess.CalledProcessError(code or 1, cmd, output)
            return
        self.host.run(cmd)

    def sql(self, query: str) -> None:
        """Run T-SQL on the BigFix SQL server, or print it in a dry run."""
        if self.dry_run:
            print("DRY RUN, would run SQL:", query)
            return
        server = self.sql_server()
        long_running = query.lstrip().upper().startswith(("BACKUP", "RESTORE"))

        def report() -> None:
            # SQL Server's own progress, whatever sqlcmd buffers:
            for row in self.host.sqlcmd(server, SQL_PROGRESS):
                if len(row) >= 3:
                    print(f"  {row[0]}: {row[1]}% done, about {row[2]} min left")

        with ProgressPoller(report) if long_running else contextlib.nullcontext():
            if hasattr(self.host, "sqlcmd_stream"):
                self.host.sqlcmd_stream(server, query, lambda line: print("  ", line))
                return
            for row in self.host.sqlcmd(server, query):
                print("  ", "|".join(row))

    def sql_server(self) -> str:
        """The SQL server BigFix uses, from the baseline."""
        return _get(self.state, "baseline", "sql", "bigfix_sql_server") or "localhost"

    def backup_dir(self) -> str:
        """This run's folder under --backup-dir, a local folder or UNC share path.

        Connects to the share first if --backup-share-user was given, and checks
        the folder can be written to. The folder is kept in the state file, so a
        resumed walkthrough keeps using it.
        """
        share = session_share(self)
        if (
            share.get("unc")
            and not share.get("user")
            and (
                not self.args.backup_dir
                or unc_share_root(self.args.backup_dir) == unc_share_root(share["unc"])
            )
        ):
            message = (
                "the share owner (the Hyper-V host) hasn't handed out the share"
                " account yet: answer its questions (see status), then run"
                " walkthrough again"
            )
            if not self.dry_run:
                raise SystemExit(message)
            print(f"NOTE: {message}")
        if not self.args.backup_dir and session_share(self).get("unc"):
            # in a session, the share the coordinator handed out:
            self.args.backup_dir = session_share(self)["unc"]
        if not self.args.backup_dir:
            raise SystemExit("--backup-dir is required for the backup step")
        check_backup_dir_arg(self.args.backup_dir)
        if not self.share_connected:
            if self.dry_run:
                share = session_share(self)
                user = self.args.backup_share_user or (
                    share.get("user")
                    if unc_share_root(share.get("unc") or "")
                    == unc_share_root(self.args.backup_dir or "")
                    else None
                )
                if user and unc_share_root(self.args.backup_dir or ""):
                    print(f"DRY RUN, would connect as {user}")
            else:
                connect_backup_share(self)
            self.share_connected = True
        run_dir = self.state.get("backup_run_dir")
        if run_dir and not _is_under(run_dir, self.args.backup_dir):
            # saved on another share or folder: a new backup goes where asked
            print(
                f"NOTE: not reusing {run_dir}, backing up under {self.args.backup_dir}"
            )
            run_dir = None
        if not run_dir:
            run_dir = backup_run_folder(
                self.args.backup_dir, socket.gethostname(), utc_now()
            )
            self.state["backup_run_dir"] = run_dir
        if not self.dry_run and not os.path.isdir(run_dir):
            os.makedirs(run_dir)
            check_writable(run_dir)
        return run_dir


def _action_collect_baseline(ctx: WalkthroughContext) -> None:
    local = redact(collect_local_info(ctx.host, ctx.args.sql_instance))
    ctx.state["baseline"] = local
    for warning in report_warnings(local):
        print("WARNING:", warning)


def _action_registry_export(ctx: WalkthroughContext) -> None:
    # NOTE: contains the encrypted REST password, protect the backup folder:
    out = os.path.join(ctx.backup_dir(), "bigfix_registry.reg")
    ctx.execute(["reg.exe", "export", r"HKLM\SOFTWARE\Wow6432Node\BigFix", out, "/y"])


def _action_key_files(ctx: WalkthroughContext) -> None:
    found = _get(ctx.state, "baseline", "bigfix", "key_files", "found") or {}
    dest = os.path.join(ctx.backup_dir(), "key_files")
    for name in KEY_FILES:
        paths = found.get(name)
        paths = paths if isinstance(paths, list) else []
        if not paths:
            print(f"NOTE: {name} was not found on this server, add your copy to {dest}")
        if name == "license.pvk" and paths:
            print("WARNING: license.pvk is on the server, keep it offline instead")
        for index, source in enumerate(paths, start=1):
            # several copies can exist, keep them all apart, and the masthead
            # copy HCL asks for (from actionsite.afxm) is masthead.afxm:
            if name == "masthead.afxm":
                target = os.path.join(dest, f"found_{index}_{name}")
            else:
                target = os.path.join(
                    dest, name if len(paths) == 1 else f"{index}_{name}"
                )
            if ctx.dry_run:
                print(f"DRY RUN, would copy {source} to {target}")
                continue
            if not os.path.isfile(source):
                print(f"NOTE: {source} is gone since the baseline, not copied")
                continue
            os.makedirs(dest, exist_ok=True)
            shutil.copy2(source, target)
            ctx.state.setdefault("key_file_copies", {})[target] = source


def _action_sql_backup(ctx: WalkthroughContext) -> None:
    baseline = ctx.state.get("baseline") or {}
    databases = _get(baseline, "sql", "databases") or {}
    names = [name for name in BIGFIX_DATABASES if name in databases]
    properties = _get(baseline, "sql", "server_properties") or {}
    compression = supports_backup_compression(
        sql_major_from_version(properties.get("ProductVersion")),
        properties.get("Edition"),
    )
    stamp = utc_now().strftime("%Y%m%d_%H%M%SZ")
    run_dir = ctx.backup_dir()
    server = ctx.sql_server()

    if ctx.dry_run:
        staging = ctx.args.staging_dir or default_staging_dir(baseline)
        needed = _bigfix_database_bytes(baseline) * BACKUP_SPACE_FACTOR
        free = None
        with contextlib.suppress(OSError, TypeError):
            free = shutil.disk_usage(staging).free if staging else None
        print(
            f"DRY RUN, the real run tests whether SQL Server can write to {run_dir}"
            f" first. If it can't, it stages in {staging or '--staging-dir'}"
            + (
                f" ({free / 1024**3:.0f} GB free, the databases are about"
                f" {needed / 1024**3:.0f} GB uncompressed)"
                if free is not None
                else ""
            )
            + " and copies from there"
        )
        for name in names:
            path = os.path.join(run_dir, f"{name}_{stamp}.bak")
            for query in sql_backup_queries(name, path, compression):
                print("DRY RUN, would run SQL:", query)
        return

    mode = choose_backup_mode(ctx.host, server, run_dir, compression)
    print(f"SQL Server backups: {mode}, compression {'on' if compression else 'off'}")
    folders = [run_dir]
    staging = None
    if mode == "staged":
        staging = ctx.args.staging_dir or default_staging_dir(baseline)
        if not staging:
            raise BackupError(
                "SQL Server can't write to the backup folder, give --staging-dir"
            )
        print(f"staging in {staging}, then copying as {getpass.getuser()}")
        folders.append(staging)

    # worst case, no compression:
    needed = _bigfix_database_bytes(baseline) * BACKUP_SPACE_FACTOR
    for folder in folders:
        free = shutil.disk_usage(folder).free
        if free < needed:
            print(
                f"WARNING: {folder} has {free / 1024**3:.0f} GB free, the databases"
                f" are about {needed / 1024**3:.0f} GB uncompressed"
            )
            if not ctx.confirm("Continue with the backup anyway?"):
                raise BackupError(f"not enough free space in {folder}")
    data_root = (_bigfix_sql_instance(baseline) or {}).get("SQLDataRoot") or ""
    if same_volume(run_dir, data_root):
        print("WARNING: the backups are on the same volume as the databases")

    backups = ctx.state.setdefault("backups", [])
    for name in names:
        file_name = f"{name}_{stamp}.bak"
        path = os.path.join(staging if staging else run_dir, file_name)
        for query in sql_backup_queries(name, path, compression):
            ctx.sql(query)
        record = copy_verified(path, run_dir) if staging else {"file": path}
        record.update(database=name, mode=mode, compression=compression)
        backups.append(record)
        save_state(ctx.state_path, ctx.state)


def _server_folder(baseline: dict) -> str:
    """The BES Server folder: from the registry, the root server service, or HCL's
    default.
    """
    folder = (
        _get(baseline, "bigfix", "registry", "values", "EnterpriseServerFolder")
        or _get(baseline, "bigfix", "install_folder")
        or DEFAULT_SERVER_FOLDER
    )
    return str(folder).rstrip("\\/")


def _client_folder(baseline: dict) -> str:
    """The BES Client folder, from the BESClient service, or the default."""
    services = _get(baseline, "bigfix", "services")
    for service in services if isinstance(services, list) else []:
        if service.get("Name") == "BESClient" and service.get("PathName"):
            return os.path.dirname(str(service["PathName"]).strip().strip('"'))
    return DEFAULT_CLIENT_FOLDER


def server_backup_items(baseline: dict) -> List[tuple]:
    """HCL's server backup items as (label, full path), in the server folder."""
    server = _server_folder(baseline)
    return [
        ("/".join(parts), os.path.join(server, *parts)) for parts in SERVER_BACKUP_ITEMS
    ]


def _excluded_paths(path: str, excluded: List[str]) -> set:
    return {
        os.path.normcase(os.path.join(path, *relative.split("/")))
        for relative in excluded
    }


def _tree_size(path: str, excluded: Optional[List[str]] = None) -> tuple:
    """(files, bytes) of a file or a folder tree, less its excluded subfolders."""
    if os.path.isfile(path):
        return 1, os.path.getsize(path)
    skip = _excluded_paths(path, excluded or [])
    files = size = 0
    for dirpath, dirnames, filenames in os.walk(path):
        dirnames[:] = [
            name
            for name in dirnames
            if os.path.normcase(os.path.join(dirpath, name)) not in skip
        ]
        for filename in filenames:
            with contextlib.suppress(OSError):
                size += os.path.getsize(os.path.join(dirpath, filename))
                files += 1
    return files, size


def _copy_item(
    source: str,
    dest: str,
    excluded: Optional[List[str]] = None,
    label: Optional[str] = None,
    total: Optional[tuple] = None,
) -> None:
    """Copy a file or folder, printing progress for a labelled folder."""
    if os.path.isdir(source):
        skip = _excluded_paths(source, excluded or [])
        progress = _CopyProgress(label, total) if label else None

        def ignore(folder: str, names: List[str]) -> List[str]:
            return [
                name
                for name in names
                if os.path.normcase(os.path.join(folder, name)) in skip
            ]

        def copy(src: str, dst: str) -> str:
            result = shutil.copy2(src, dst)
            if progress:
                with contextlib.suppress(OSError):
                    progress.add(1, os.path.getsize(src))
            return result

        shutil.copytree(
            source, dest, dirs_exist_ok=True, ignore=ignore, copy_function=copy
        )
    else:
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        shutil.copy2(source, dest)


def _action_remote_processes(ctx: WalkthroughContext) -> None:
    if not ctx.confirm(
        "Are remote WebUI and Web Reports servers that use the BigFix databases"
        " stopped? (Enter if there are none)"
    ):
        print("Stop them before continuing, HCL's backup procedure needs them stopped.")


def _action_folder_backup(ctx: WalkthroughContext) -> None:
    run_dir = ctx.backup_dir()
    dest_root = os.path.join(run_dir, "server_files")
    record = ctx.state.setdefault("server_files", {})
    keep_cache = getattr(ctx.args, "backup_download_cache", False)
    chosen = []
    for label, path in server_backup_items(ctx.state.get("baseline") or {}):
        if not os.path.exists(path):
            record[label] = {"missing": True}
            continue
        excluded = [] if keep_cache else BACKUP_DOWNLOAD_CACHE.get(label, [])
        files, size = _tree_size(path, excluded)
        if size > LARGE_BACKUP_BYTES and not ctx.confirm(
            f"{label} is {size / 1024**3:.1f} GB in {files} files, back it up too?"
        ):
            record[label] = {"skipped": True, "files": files, "bytes": size}
            continue
        chosen.append((label, path, files, size, excluded))

    needed = sum(item[3] for item in chosen) * BACKUP_SPACE_FACTOR
    if ctx.dry_run:
        # the run folder isn't made in a dry run, check its parent if it exists:
        if os.path.isdir(ctx.args.backup_dir):
            free = shutil.disk_usage(ctx.args.backup_dir).free
            print(
                f"{'WARNING: only' if free < needed else 'OK,'}"
                f" {free / 1024**3:.1f} GB free in {ctx.args.backup_dir} for about"
                f" {needed / 1024**3:.1f} GB of server files"
            )
        else:
            print(f"NOTE: {ctx.args.backup_dir} isn't reachable, free space unchecked")
    else:
        free = shutil.disk_usage(run_dir).free
        if free < needed and not ctx.confirm(
            f"only {free / 1024**3:.1f} GB free for about {needed / 1024**3:.1f} GB"
            " of server files, continue anyway?",
            default="no",
        ):
            raise BackupError(
                f"not enough free space in {run_dir} for the server files"
            )

    for label, path, files, size, excluded in chosen:
        dest = os.path.join(dest_root, *label.split("/"))
        if excluded:
            print(
                f"NOTE: leaving out {', '.join(excluded)} from {label}, the"
                " download cache, use --backup-download-cache to keep it"
            )
        if ctx.dry_run:
            print(
                f"DRY RUN, would copy {path} ({files} files,"
                f" {size / 1024**3:.1f} GB) to {dest}"
            )
            continue
        _copy_item(path, dest, excluded, label=label, total=(files, size))
        record[label] = {"files": files, "bytes": size, "copied_to": dest}
        if excluded:
            record[label]["excluded"] = excluded
        save_state(ctx.state_path, ctx.state)


def _action_masthead(ctx: WalkthroughContext) -> None:
    sources = _get(
        ctx.state, "baseline", "bigfix", "key_files", "found", MASTHEAD_SOURCE
    )
    if not sources:
        print(f"NOTE: {MASTHEAD_SOURCE} was not found, keep your own masthead copy")
        return
    # the server's own copy, nearest the top of the BES Server folder:
    server = _server_folder(ctx.state.get("baseline") or {}).lower()

    def preference(path: str) -> tuple:
        in_server = path.lower().startswith(server + "\\") or path.lower().startswith(
            server + "/"
        )
        return (not in_server, path.count("\\") + path.count("/"), path)

    source = min(sources, key=preference)
    dest = os.path.join(ctx.backup_dir(), "key_files", "masthead.afxm")
    if ctx.dry_run:
        print(f"DRY RUN, would copy {source} to {dest}")
        return
    _copy_item(source, dest)
    ctx.state["masthead_copy"] = {"from": source, "to": dest}


def _action_client_data(ctx: WalkthroughContext) -> None:
    """The root server's own client identity, so its restore makes no duplicate.

    See https://help.hcl-software.com/bigfix/11.0/platform/Platform/Installation/t_preserving_bundling_when_clientreinstalled.html
    """
    folder = os.path.join(ctx.backup_dir(), "client_data")
    values = ctx.host.reg_values(CLIENT_GLOBAL_OPTIONS_KEY) or {}
    # registry value names ignore case, the client writes ComputerId:
    computer_id = next(
        (data for name, data in values.items() if name.lower() == "computerid"), None
    )
    # REG_BINARY, a little-endian number:
    if isinstance(computer_id, bytes):
        computer_id = int.from_bytes(computer_id, "little")
    key_storage = os.path.join(
        _client_folder(ctx.state.get("baseline") or {}), "KeyStorage"
    )
    if not ctx.dry_run:
        # reg.exe can't create folders:
        os.makedirs(folder, exist_ok=True)
    ctx.execute(
        [
            "reg.exe",
            "export",
            "HKLM\\" + CLIENT_GLOBAL_OPTIONS_KEY,
            os.path.join(folder, "GlobalOptions.reg"),
            "/y",
        ]
    )
    if ctx.dry_run:
        print(f"DRY RUN, would save ComputerID {computer_id} and copy {key_storage}")
        return
    os.makedirs(folder, exist_ok=True)
    with open(os.path.join(folder, "ComputerID.txt"), "w", encoding="utf-8") as saved:
        saved.write(f"{computer_id}\n")
    copied = os.path.isdir(key_storage)
    if copied:
        _copy_item(key_storage, os.path.join(folder, "KeyStorage"))
    else:
        print(f"WARNING: {key_storage} was not found")
    ctx.state["client_data"] = {"computer_id": computer_id, "key_storage": copied}
    print(
        "NOTE: before restoring this client, set ClientIdentityMatch to 100 in the"
        " BigFix Administrative Tool, Advanced Options"
    )


def table_columns_query(table: str) -> str:
    """T-SQL for the column names of a BFEnterprise table from DB_INFO_TABLES."""
    if table not in DB_INFO_TABLES:
        raise ValueError(f"unexpected table: {table!r}")
    return (
        "SET NOCOUNT ON; SELECT name FROM BFEnterprise.sys.columns WHERE object_id ="
        f" OBJECT_ID('BFEnterprise.dbo.{table}') ORDER BY column_id"
    )


def table_rows_query(table: str) -> str:
    """T-SQL for all rows of a BFEnterprise table from DB_INFO_TABLES."""
    if table not in DB_INFO_TABLES:
        raise ValueError(f"unexpected table: {table!r}")
    return f"SET NOCOUNT ON; SELECT * FROM [BFEnterprise].[dbo].[{table}]"


def _action_db_info(ctx: WalkthroughContext) -> None:
    """Record DBINFO and REPLICATION_SERVERS, as HCL's backup says, to check a
    restore.
    """
    path = os.path.join(ctx.backup_dir(), "db_info.json")
    if ctx.dry_run:
        for table in DB_INFO_TABLES:
            print("DRY RUN, would run SQL:", table_rows_query(table))
        return
    info: Dict[str, Any] = {}
    for table in DB_INFO_TABLES:
        try:
            columns = ctx.host.sqlcmd(ctx.sql_server(), table_columns_query(table))
            rows = ctx.host.sqlcmd(ctx.sql_server(), table_rows_query(table))
            info[table] = {"columns": [row[0] for row in columns], "rows": rows}
        except Exception as err:  # pylint: disable=broad-exception-caught
            info[table] = {"error": str(err)}
    with open(path, "w", encoding="utf-8") as saved:
        json.dump(info, saved, indent=2)


def _action_server_keys(ctx: WalkthroughContext) -> None:
    """Optionally decrypt the server's Encrypted* key files with ServerKeyTool.

    It needs license.pvk and its password, which ServerKeyTool only takes on its
    command line: it's run without logging, and the password is never kept.
    """
    server = _server_folder(ctx.state.get("baseline") or {})
    tool = os.path.join(server, "ServerKeyTool.exe")
    if not os.path.isfile(tool):
        ctx.state["server_keys"] = {"error": f"ServerKeyTool.exe not found in {server}"}
        print(f"NOTE: ServerKeyTool.exe not found in {server}, key files not decrypted")
        return
    if not ctx.confirm(
        "Decrypt the server key files with ServerKeyTool, as HCL's backup does?"
        " It needs license.pvk and its password",
        default="no",
    ):
        ctx.state["server_keys"] = {"skipped": True}
        return
    found = _get(ctx.state, "baseline", "bigfix", "key_files", "found", "license.pvk")
    default = found[0] if isinstance(found, list) and found else ""
    pvk = (
        ctx.read(
            f"Path to license.pvk [{default}]: "
            if default
            else "Path to license.pvk, like a USB drive: "
        ).strip('"')
        or default
    )
    if not pvk:
        ctx.state["server_keys"] = {"skipped": True}
        return
    out = os.path.join(ctx.backup_dir(), "server_keys")
    arguments = [
        "/decrypt",
        f"/dirIn:{server}",
        f"/dirOut:{out}",
        f"/sitePvkLocation:{pvk}",
    ]
    if ctx.dry_run:
        print("DRY RUN, would run:", tool, *arguments, "/sitePvkPassword:<password>")
        return
    command = [
        tool,
        *arguments,
        "/sitePvkPassword:" + ctx.read_secret("license.pvk password: "),
    ]
    os.makedirs(out, exist_ok=True)
    try:
        ctx.host.run_secret(command)
    except Exception as err:  # pylint: disable=broad-exception-caught
        ctx.state["server_keys"] = {"error": str(err)}
        print(f"WARNING: ServerKeyTool failed: {err}")
        return
    finally:
        del command
    ctx.state["server_keys"] = {"decrypted_to": out}
    print(
        f"WARNING: {out} now holds decrypted server keys, as sensitive as"
        " license.pvk: keep the backup secure, and remove them when done"
    )


BACKUP_MANIFEST = "backup_manifest.json"
SAFE_FOLDER_NAME = re.compile(r"^[A-Za-z0-9_.-]+$")


def _relative(path: Any, run_dir: str) -> Optional[str]:
    """Path inside run_dir as a relative path with "/", or None if outside."""
    if not path or not _is_under(str(path), run_dir):
        return None
    full = str(path).replace("\\", "/").rstrip("/")
    base = run_dir.replace("\\", "/").rstrip("/")
    return full[len(base) :].lstrip("/") or "."


def write_backup_manifest(state: dict, run_dir: str, databases: List[str]) -> dict:
    """Write what this backup wrote, as BACKUP_MANIFEST in its folder.

    Paths are relative to the folder, so the share's own host can check the
    backup on its local disk. Only this run's records go in: the state keeps
    earlier backups' too.
    """
    entries = []
    for record in state.get("backups") or []:
        relative = _relative(record.get("file"), run_dir)
        if relative:
            entries.append(
                {
                    "database": record.get("database"),
                    "file": relative,
                    "sha256": record.get("sha256"),
                }
            )
    server_files = {}
    for label, record in (state.get("server_files") or {}).items():
        if record.get("skipped") or record.get("missing"):
            server_files[label] = {
                k: record.get(k) for k in ("skipped", "missing") if record.get(k)
            }
            continue
        relative = _relative(record.get("copied_to"), run_dir)
        if relative:
            server_files[label] = {
                "path": relative,
                "files": record.get("files"),
                "bytes": record.get("bytes"),
            }
    masthead = _relative((state.get("masthead_copy") or {}).get("to"), run_dir)
    files = {"masthead": masthead or "key_files/masthead.afxm"}
    for target in state.get("key_file_copies") or {}:
        relative = _relative(target, run_dir)
        if relative:
            files[relative.rsplit("/", 1)[-1]] = relative
    files.update(
        {
            "registry export": "bigfix_registry.reg",
            "client ComputerID": "client_data/ComputerID.txt",
            "restore notes": "RESTORE_NOTES.txt",
        }
    )
    manifest = {
        "written": utc_now().isoformat(),
        "expected_databases": list(databases),
        "databases": entries,
        "server_files": server_files,
        "files": files,
        "db_info": "db_info.json",
    }
    with open(os.path.join(run_dir, BACKUP_MANIFEST), "w", encoding="utf-8") as out:
        json.dump(manifest, out, indent=2)
    return manifest


def _inside(folder: str, relative: Any) -> Optional[str]:
    """The local path of a manifest entry, or None if it leaves the folder."""
    text = str(relative or "")
    parts = text.replace("\\", "/").split("/")
    if (
        not text
        or text.startswith(("/", "\\"))
        or ":" in text
        or any(part in ("..", "") for part in parts)
    ):
        return None
    return os.path.join(folder, *parts)


def check_backup_folder(folder: str, hash_fn=None) -> List[tuple]:
    """Check a backup folder on this computer's disk against its manifest.

    Returns (level, message) pairs, level "ok", "warn" or "FAIL". Nothing is
    read outside the folder, and nothing is changed.
    """
    # pylint: disable=too-many-branches,too-many-locals,too-many-statements
    hash_fn = hash_fn or sha256_file
    try:
        with open(os.path.join(folder, BACKUP_MANIFEST), encoding="utf-8") as saved:
            manifest = json.load(saved)
    except (OSError, ValueError) as err:
        return [("FAIL", f"no readable {BACKUP_MANIFEST} in {folder}: {err}")]
    results: List[tuple] = []

    def local(label: str, relative: Any) -> Optional[str]:
        path = _inside(folder, relative)
        if path is None:
            results.append(("FAIL", f"{label}: {relative!r} is outside the backup"))
        return path

    def present(label: str, relative: Any) -> None:
        path = local(label, relative)
        if path is None:
            return
        if os.path.isfile(path) and os.path.getsize(path) > 0:
            results.append(("ok", f"{label}: {relative}"))
        else:
            results.append(("FAIL", f"{label} is missing or empty: {relative}"))

    databases = manifest.get("databases") or []
    for name in manifest.get("expected_databases") or []:
        found = [d for d in databases if d.get("database") == name]
        if not found:
            results.append(("FAIL", f"no {name} backup in this folder"))
            continue
        entry = found[-1]
        path = local(name, entry.get("file"))
        if path is None:
            continue
        if not (os.path.isfile(path) and os.path.getsize(path) > 0):
            results.append(
                ("FAIL", f"{name} backup is missing or empty: {entry['file']}")
            )
            continue
        size = os.path.getsize(path) / 1024**3
        if not entry.get("sha256"):
            results.append(("ok", f"{name}: {size:.1f} GB, written there directly"))
        elif hash_fn(path) == entry["sha256"]:
            results.append(
                ("ok", f"{name}: {size:.1f} GB, SHA-256 matches the copy taken")
            )
        else:
            results.append(
                ("FAIL", f"{name}: {entry['file']} doesn't match its SHA-256")
            )
    if databases:
        results.append(
            (
                "ok",
                "SQL Server checked each backup with RESTORE VERIFYONLY WITH"
                " CHECKSUM when it was taken",
            )
        )

    for label, entry in sorted((manifest.get("server_files") or {}).items()):
        if entry.get("skipped"):
            results.append(("warn", f"{label}: left out, as answered"))
            continue
        if entry.get("missing"):
            results.append(("warn", f"{label}: not on the server"))
            continue
        path = local(label, entry.get("path"))
        if path is None:
            continue
        if os.path.isfile(path):
            files, size = 1, os.path.getsize(path)
        else:
            files, size = _tree_size(path) if os.path.isdir(path) else (0, 0)
        if (files, size) == (entry.get("files"), entry.get("bytes")):
            results.append(("ok", f"{label}: {files} files, {size / 1024**2:.1f} MB"))
        else:
            results.append(
                (
                    "FAIL",
                    f"{label}: {files} files and {size} bytes in the backup,"
                    f" {entry.get('files')} files and {entry.get('bytes')} bytes"
                    " were copied",
                )
            )

    for label, relative in (manifest.get("files") or {}).items():
        present(label, relative)
    db_info = local("db_info.json", manifest.get("db_info") or "db_info.json")
    if db_info:
        try:
            with open(db_info, encoding="utf-8") as saved:
                json.load(saved)
            results.append(("ok", "db_info.json reads as JSON"))
        except (OSError, ValueError) as err:
            results.append(("FAIL", f"db_info.json can't be read: {err}"))
    return results


def share_host_backup_check(share_folder: str, params: dict) -> dict:
    """On the computer hosting the share: check one backup folder in it, on
    the local disk rather than through the share.

    Only a plain folder name in the share is accepted.
    """
    name = str(params.get("folder") or "")
    if not SAFE_FOLDER_NAME.match(name) or name in (".", ".."):
        return {"ok": False, "error": f"not a backup folder name: {name!r}"}
    folder = os.path.join(share_folder, name)
    if not os.path.isdir(folder):
        return {"ok": False, "error": f"{name} isn't in the share's folder"}
    return {
        "ok": True,
        "checked_by": socket.gethostname(),
        "folder": folder,
        "results": [list(r) for r in check_backup_folder(folder)],
    }


def _action_verify_backup(ctx: WalkthroughContext) -> None:
    """Write the backup's manifest, and have it checked where the share's
    files are, before the operator looks too.
    """
    if ctx.dry_run:
        print(
            f"DRY RUN, would write {BACKUP_MANIFEST} and have the share's host"
            " check the backup against it"
        )
        return
    run_dir = ctx.backup_dir()
    databases = (
        list(_get(ctx.state, "baseline", "sql", "databases") or {})
        if ctx.state.get("local_sql", True)
        else []
    )
    databases = [name for name in BIGFIX_DATABASES if name in databases]
    write_backup_manifest(ctx.state, run_dir, databases)
    reply: dict = {"ok": False, "error": "not in a share session"}
    if ctx.session is not None and hasattr(ctx.session, "remote_action"):
        print("asking the share's host to check the backup on its own disk")
        reply = ctx.session.remote_action(
            "share_host",
            "verify_backup",
            {"folder": os.path.basename(run_dir.rstrip("\\/"))},
            timeout=3600,
        )
    if reply.get("ok"):
        where = f"{reply.get('checked_by')}, {reply.get('folder')}"
        results = [tuple(r) for r in reply.get("results") or []]
    else:
        print(f"NOTE: {reply.get('error')}, checking it from here instead")
        where = run_dir
        results = check_backup_folder(run_dir)
    print(f"backup check, on {where}:")
    for level, message in results:
        print(f"  [{level}] {message}")
    failed = [m for level, m in results if level == "FAIL"]
    warned = [m for level, m in results if level == "warn"]
    print(
        f"backup check: {len(results) - len(failed) - len(warned)} ok,"
        f" {len(warned)} notes, {len(failed)} problems"
        + (". Fix the problems before going on." if failed else "")
    )
    ctx.state["backup_check"] = {
        "run_dir": run_dir,
        "checked_on": where,
        "at": utc_now().isoformat(),
        "problems": failed,
        "notes": warned,
    }
    print(
        "Please also look in the backup folder yourself, and copy it somewhere"
        " safe, before you say the step is done."
    )


def _action_restore_notes(ctx: WalkthroughContext) -> None:
    """Write RESTORE_NOTES.txt: what was backed up, and HCL's recovery steps.

    Only from the state file, which never holds secrets.
    """
    state = ctx.state
    run_dir = ctx.backup_dir()
    lines = [
        f"BigFix server backup in {run_dir}",
        f"made {utc_now().isoformat(timespec='seconds')} by"
        f" {os.path.basename(__file__)} {__version__}",
        "",
        "Contents:",
    ]
    for backup in state.get("backups") or []:
        lines.append(f"- database {backup.get('database')}: {backup.get('file')}")
    lines.append(f"- database info: {os.path.join(run_dir, 'db_info.json')}")
    for label, item in (state.get("server_files") or {}).items():
        status = item.get("copied_to") or (
            "missing" if item.get("missing") else "skipped"
        )
        lines.append(f"- server file {label}: {status}")
    if state.get("masthead_copy"):
        lines.append(f"- masthead.afxm: {state['masthead_copy']['to']}")
    for target in state.get("key_file_copies") or {}:
        lines.append(f"- key file: {target}")
    lines.append(f"- registry: {os.path.join(run_dir, 'bigfix_registry.reg')}")
    client = state.get("client_data") or {}
    lines.append(
        f"- the root server's client: ComputerID {client.get('computer_id')},"
        " KeyStorage (holds its private key, protect it)"
    )
    keys = state.get("server_keys") or {}
    lines.append(
        f"- server keys: decrypted to {keys['decrypted_to']}, as sensitive as license.pvk"
        if keys.get("decrypted_to")
        else "- server keys: not decrypted, keep license.pvk and its password"
    )
    lines += [
        "",
        "Restore, following HCL's Server Recovery in order:",
        "https://help.hcl-software.com/bigfix/11.0/platform/Platform/Installation/c_recovery_procedure.html",
        "1. check the masthead URL reaches the new server",
        "2. on the same computer, remove the existing BigFix components",
        "3. reinstall SQL Server if needed",
        "4. restore the BFEnterprise and BESReporting databases",
        "5. restore the backed up server files",
        "6. encrypt the server keys again:",
        '   ServerKeyTool.exe /encrypt /dirIn:"<backup>\\server_keys"'
        ' /dirOut:"<BigFix Server folder>" /sitePvkLocation:"<path to license.pvk>"'
        " /sitePvkPassword:<password>",
        "7. continue with the installer steps on HCL's Server Recovery page",
        "",
        "Restore the root server's own client without a duplicate computer:",
        "https://help.hcl-software.com/bigfix/11.0/platform/Platform/Installation/t_preserving_bundling_when_clientreinstalled.html",
        "- first set ClientIdentityMatch to 100 (BigFix Administrative Tool, Advanced Options)",
        "- install the client, stop it, remove RegCount, ComputerID and"
        " ReportSequenceNumber from GlobalOptions, delete __BESData and KeyStorage",
        "- put back ComputerID and KeyStorage from client_data, start the client",
    ]
    if ctx.dry_run:
        print("DRY RUN, would write RESTORE_NOTES.txt:\n" + "\n".join(lines))
        return
    with open(
        os.path.join(run_dir, "RESTORE_NOTES.txt"), "w", encoding="utf-8"
    ) as notes:
        notes.write("\n".join(lines) + "\n")


def _bigfix_services(ctx: WalkthroughContext) -> List[dict]:
    services = _get(ctx.state, "baseline", "bigfix", "services")
    return services if isinstance(services, list) else []


def service_command(cmdlet: str, name: str, *options: str) -> List[str]:
    """A PowerShell service command, like Stop-Service, for one service by name."""
    return _powershell(" ".join([cmdlet, "-Name", _ps_quote(name), *options]))


def _action_stop_services(ctx: WalkthroughContext) -> None:
    services = _bigfix_services(ctx)
    # remember the original start types once, to restore at the end:
    ctx.state.setdefault(
        "start_modes", {s["Name"]: s.get("StartMode") for s in services}
    )
    for name in service_stop_order(services):
        ctx.execute(service_command("Set-Service", name, "-StartupType", "Manual"))
        ctx.execute(service_command("Stop-Service", name, "-Force"))


def _action_start_services(ctx: WalkthroughContext) -> None:
    for name in services_to_start(_bigfix_services(ctx)):
        ctx.execute(service_command("Start-Service", name))


def _action_restore_start_types(ctx: WalkthroughContext) -> None:
    # Win32_Service StartMode names, to Set-Service StartupType names:
    startup_types = {"Auto": "Automatic", "Manual": "Manual", "Disabled": "Disabled"}
    for name, mode in (ctx.state.get("start_modes") or {}).items():
        if mode in startup_types:
            ctx.execute(
                service_command(
                    "Set-Service", name, "-StartupType", startup_types[mode]
                )
            )


def _action_check_service_pack(ctx: WalkthroughContext, required: str) -> None:
    """Stop before a SQL Server upgrade until its service pack is applied."""
    rows = ctx.host.sqlcmd(ctx.sql_server(), SQL_PRODUCT_LEVEL)
    level = rows[0][0] if rows and rows[0] else None
    if servicing_level_at_least(level, required):
        print(f"OK, SQL Server is at {level}")
        return
    message = f"SQL Server is at {level}, apply {required} first"
    if ctx.dry_run:
        print(f"WARNING: {message}")
        return
    raise SystemExit(f"{message}, then rerun to continue with this step")


def compat_levels(host, server: str) -> Dict[str, int]:
    """The BigFix databases' compatibility levels, read-only."""
    levels = {}
    for row in host.sqlcmd(server, SQL_COMPAT_LEVELS):
        if len(row) >= 2 and row[0] in BIGFIX_DATABASES and str(row[1]).isdigit():
            levels[row[0]] = int(row[1])
    return levels


def _compat_level(value: Any) -> int:
    level = int(str(value).strip())
    if level not in VALID_COMPAT_LEVELS:
        raise ValueError(f"{value} isn't a SQL Server compatibility level")
    return level


def _action_raise_compat(ctx: WalkthroughContext, level: str) -> None:
    """Raise BFEnterprise and BESReporting to the level BigFix needs, after the
    operator agrees.

    --db-compat-level picks another level.
    """
    target = _compat_level(getattr(ctx.args, "db_compat_level", None) or level)
    rows = ctx.host.sqlcmd(ctx.sql_server(), SQL_PRODUCT_VERSION)
    version = rows[0][0] if rows and rows[0] else None
    running = sql_major_from_version(version)
    highest = MAX_COMPAT_LEVEL.get(running or "")
    if highest is not None and target > highest:
        raise SystemExit(
            f"SQL Server here is {running} ({version}), which only takes"
            f" compatibility levels up to {highest}, so it can't be raised to"
            f" {target}. The SQL Server upgrade before this step doesn't look done:"
            " finish it, then rerun this script with --step and that upgrade"
            " step's id (like upgrade_1_mssql_2017) to check it and go on."
        )
    levels = compat_levels(ctx.host, ctx.sql_server())
    print(
        "database compatibility levels: "
        + ", ".join(f"{name} {value}" for name, value in levels.items())
    )
    low = [name for name, value in levels.items() if value < target]
    if not low:
        print(f"OK, already at {target} or later")
        return
    if not ctx.confirm(
        f"Raise the compatibility level of {' and '.join(low)} to {target}? BigFix"
        " needs it, and it's changed back with the same command"
    ):
        print(
            "not changed: raise it before the BigFix upgrade, whose first check"
            f" stops below {level}"
        )
        return
    for name in low:
        # the name is one of BIGFIX_DATABASES, the level a checked number:
        ctx.sql(f"ALTER DATABASE [{name}] SET COMPATIBILITY_LEVEL = {target}")


def sql_udf_inlining_query(database: str) -> str:
    """Read-only: whether TSQL_SCALAR_UDF_INLINING is on in one BigFix database."""
    if database not in BIGFIX_DATABASES:
        raise ValueError(f"{database} isn't a BigFix database")
    return (
        "SET NOCOUNT ON; SELECT CAST(value AS int) FROM"
        f" [{database}].sys.database_scoped_configurations"
        " WHERE name = 'TSQL_SCALAR_UDF_INLINING'"
    )


def _action_udf_inlining_off(ctx: WalkthroughContext) -> None:
    """Turn off scalar UDF inlining in the BigFix databases, after asking.

    TSQL_SCALAR_UDF_INLINING is a database scoped setting from SQL Server 2019,
    on by default there.
    """
    rows = ctx.host.sqlcmd(ctx.sql_server(), SQL_PRODUCT_VERSION)
    version = rows[0][0] if rows and rows[0] else None
    major = version_tuple(str(version))[:1] if version else ()
    if not major or major[0] < 15:
        print(
            f"scalar UDF inlining: not in SQL Server {sql_major_from_version(version)}"
            " (from 2019), nothing to turn off yet"
        )
        return
    on = []
    for name in BIGFIX_DATABASES:
        found = ctx.host.sqlcmd(ctx.sql_server(), sql_udf_inlining_query(name))
        value = found[0][0] if found and found[0] else None
        if str(value).strip() == "0":
            print(f"scalar UDF inlining: {name}: already off")
        else:
            on.append(name)
    if not on:
        return
    if not ctx.dry_run and not ctx.confirm(
        f"Turn off TSQL_SCALAR_UDF_INLINING in {' and '.join(on)}, for BigFix? It's"
        " turned on again with the same command set to ON"
    ):
        print("not changed: scalar UDF inlining is still on")
        return
    for name in on:
        # the name is one of BIGFIX_DATABASES:
        ctx.sql(
            f"USE [{name}]; ALTER DATABASE SCOPED CONFIGURATION SET"
            " TSQL_SCALAR_UDF_INLINING = OFF"
        )


# ---- checks around a BigFix upgrade, from the BigFix 11.0.7 upgrade incident:
# the installer reported success while the database was left partially upgraded

SQL_UPGRADE_FLAG = (
    "SET NOCOUNT ON; SELECT CAST(IsDeleted AS int) FROM [BFEnterprise].dbo.ADMINFIELDS"
    " WHERE FieldName = N'PreviousUpgradeNotCompleted'"
)
SQL_PATCH_LEVEL = (
    "SET NOCOUNT ON; SELECT CAST(SERVERPROPERTY('ProductVersion') AS nvarchar(128)),"
    " CAST(SERVERPROPERTY('ProductLevel') AS nvarchar(128)),"
    " CAST(ISNULL(SERVERPROPERTY('ProductUpdateLevel'), '') AS nvarchar(128))"
)
SQL_MEMORY = (
    "SET NOCOUNT ON; SELECT (SELECT CAST(value_in_use AS bigint) FROM sys.configurations"
    " WHERE name = 'max server memory (MB)'),"
    " (SELECT physical_memory_kb / 1024 FROM sys.dm_os_sys_info)"
)
# SQL Server terminating a session, assertions and exception dumps, in 30 days:
PS_SQL_CRASH_EVENTS = (
    "@(Get-WinEvent -FilterHashtable @{LogName='Application';"
    " ProviderName='MSSQLSERVER'; Id=17310,17065,17066,17068;"
    " StartTime=(Get-Date).AddDays(-30)} -MaxEvents 500"
    " -ErrorAction SilentlyContinue) | Measure-Object |"
    " Select-Object Count | ConvertTo-Json -Compress"
)
ROOT_SERVER_WAITING = "Waiting for the database"
BIGFIX_PARTIAL_UPGRADE_RECOVERY = (
    "The BigFix database looks partially upgraded. Don't reboot or rebuild: with"
    " the BES services stopped, do this yourself, in order:\n"
    "  1. Protect the current state: BACKUP DATABASE BFEnterprise and"
    " BESReporting WITH COPY_ONLY to a new file.\n"
    "  2. Check integrity: DBCC CHECKDB (BFEnterprise) WITH NO_INFOMSGS,"
    " ALL_ERRORMSGS, and the same for BESReporting.\n"
    "  3. On SQL Server 2019 and later: ALTER DATABASE SCOPED CONFIGURATION SET"
    " TSQL_SCALAR_UDF_INLINING = OFF in both databases.\n"
    "  4. Turn on BESAdmin logging: in HKLM\\SOFTWARE\\Wow6432Node\\BigFix\\"
    "Enterprise Server\\BESAdmin, the string value DebugOut ="
    " C:\\BESAdminDebugOut.txt.\n"
    "  5. From an elevated prompt in the BES Server folder, re-run the installer's"
    ' upgrade (start /wait gives its real exit code): start /wait ""'
    " BESAdmin.exe /silentupgrade /lang:ENU /dsn:enterprise_setup"
    ' /dbName:"BFEnterprise" /mastheadLocation:"<BES Server folder>\\'
    'ActionSite.afxm" /sitePvkLocation:""\n'
    "  6. Start BESRootServer first and check BESRelay.log says Successfully"
    " connected to database, then FillDB, GatherDB and BESWebReportsServer."
)


def fetch_root_page(timeout: float = 15) -> str:
    """The root server's page on this computer, to tell it's serving."""
    # localhost only, whose certificate is the deployment's own, unverifiable here:
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with urllib.request.urlopen(  # nosec B310
        "https://localhost:52311/", timeout=timeout, context=context
    ) as response:
        return response.read(65536).decode("utf-8", errors="replace")


def _verify_bigfix_db(ctx, _argument: str) -> tuple:
    """After a BigFix upgrade: the database finished upgrading, and the root
    server is serving rather than waiting for it.

    Only read: a partial upgrade is reported with what to do, never fixed here.
    """
    rows = ctx.host.sqlcmd(ctx.sql_server(), SQL_UPGRADE_FLAG)
    flag = rows[0][0] if rows and rows[0] else None
    if flag is not None and str(flag).strip() == "0":
        return (
            False,
            "the PreviousUpgradeNotCompleted flag is still set in BFEnterprise.\n"
            + BIGFIX_PARTIAL_UPGRADE_RECOVERY,
        )
    try:
        page = fetch_root_page()
    except Exception as err:  # pylint: disable=broad-exception-caught
        return None, f"couldn't check the root server's page: {err}"
    if ROOT_SERVER_WAITING.lower() in page.lower():
        return (
            False,
            "the root server is waiting for the database.\n"
            + BIGFIX_PARTIAL_UPGRADE_RECOVERY,
        )
    return True, "the database upgrade finished and the root server is serving"


def _ask_to_go_on(ctx, problem: str) -> None:
    """Stop before the BigFix upgrade, unless the operator agrees to go on."""
    print(f"WARNING: {problem}")
    if ctx.dry_run:
        return
    if not ctx.confirm("Go on with the BigFix upgrade anyway?", default="no"):
        raise SystemExit(f"{problem}. Fix it, then rerun to continue at this step")


def _action_check_sql_patch(ctx: WalkthroughContext) -> None:
    """Before a BigFix upgrade: SQL Server isn't on RTM without any CU."""
    rows = ctx.host.sqlcmd(ctx.sql_server(), SQL_PATCH_LEVEL)
    version, level, update = (
        (list(rows[0]) + ["", "", ""])[:3] if rows else ("", "", "")
    )
    name = sql_major_from_version(version) or version
    print(
        f"SQL Server {name} {version}, {level}"
        + (f" {update}" if update else ", no Cumulative Update")
    )
    major = version_tuple(str(version))[:1] if version else ()
    # from 2016 SQL Server is serviced by Cumulative Updates, not service packs:
    if major and major[0] >= 13 and str(level).upper() == "RTM" and not update:
        _ask_to_go_on(
            ctx,
            f"SQL Server {name} is on RTM with no Cumulative Update. RTM builds have"
            " known crashes fixed in early CUs, one left a BigFix upgrade partially"
            " done: install the latest Cumulative Update first",
        )
        return
    print(
        "OK. Check it's the latest Cumulative Update for this SQL Server before"
        " upgrading BigFix."
    )


def _action_check_sql_health(ctx: WalkthroughContext) -> None:
    """Before a BigFix upgrade: SQL Server hasn't been crashing lately."""
    found = _probe(ctx.host.powershell_json, PS_SQL_CRASH_EVENTS)
    count = int((found or {}).get("Count") or 0) if isinstance(found, dict) else 0
    if count:
        _ask_to_go_on(
            ctx,
            f"SQL Server logged {count} terminated sessions, assertions or"
            " exception dumps (events 17310, 17065, 17066, 17068) in 30 days."
            " Look at its ERRORLOG and SQLDump files first",
        )
        return
    print("OK, no SQL Server crashes in the Application log in 30 days")


def _action_checkdb(ctx: WalkthroughContext) -> None:
    """Optional: DBCC CHECKDB on the BigFix databases, read-only, can be long."""
    if not ctx.confirm(
        "Run DBCC CHECKDB on BFEnterprise and BESReporting first? It only reads,"
        " and can take 20 minutes or more on a large database",
        default="no",
    ):
        print("CHECKDB skipped")
        return
    for name in BIGFIX_DATABASES:
        # the name is one of BIGFIX_DATABASES:
        ctx.sql(f"DBCC CHECKDB ([{name}]) WITH NO_INFOMSGS, ALL_ERRORMSGS")
    print("CHECKDB finished: any errors are printed above")


# indexes smaller than this aren't worth it, as HCL and Microsoft suggest:
REINDEX_MIN_PAGES = 1000
REINDEX_MIN_FRAGMENTATION = 5
# at or above this, rebuild instead of reorganize:
REBUILD_FRAGMENTATION = 30


def _fragmented_indexes(database: str) -> str:
    """FROM and WHERE for a database's fragmented indexes worth fixing."""
    # the name is one of BIGFIX_DATABASES; LIMITED only reads the index pages
    # above the leaf level, so it's quick even on a large database:
    return (
        f" FROM sys.dm_db_index_physical_stats(DB_ID('{database}'), NULL, NULL,"
        " NULL, 'LIMITED') ps"
        f" JOIN [{database}].sys.indexes i ON i.object_id = ps.object_id"
        " AND i.index_id = ps.index_id"
        f" JOIN [{database}].sys.objects o ON o.object_id = ps.object_id"
        f" JOIN [{database}].sys.schemas s ON s.schema_id = o.schema_id"
        " WHERE ps.index_id > 0 AND ps.alloc_unit_type_desc = 'IN_ROW_DATA'"
        f" AND ps.page_count >= {REINDEX_MIN_PAGES}"
        f" AND ps.avg_fragmentation_in_percent >= {REINDEX_MIN_FRAGMENTATION}"
        " AND o.is_ms_shipped = 0 AND i.is_disabled = 0"
    )


def fragmented_indexes_query(database: str) -> str:
    """How many indexes in a database are fragmented, and their 8 KB pages."""
    return (
        "SET NOCOUNT ON; SELECT COUNT(*), COALESCE(SUM(ps.page_count), 0)"
        + _fragmented_indexes(database)
    )


def reindex_query(database: str) -> str:
    """Rebuild or reorganize a database's fragmented indexes, then update the
    statistics, printing each statement as it starts.
    """
    # REORGANIZE needs page locks, so an index without them is rebuilt:
    return (
        "SET NOCOUNT ON; DECLARE @statement nvarchar(max);"
        " DECLARE fragmented CURSOR LOCAL FAST_FORWARD FOR"
        f" SELECT N'ALTER INDEX ' + QUOTENAME(i.name) + N' ON [{database}].'"
        " + QUOTENAME(s.name) + N'.' + QUOTENAME(o.name)"
        " + CASE WHEN MAX(ps.avg_fragmentation_in_percent) >="
        f" {REBUILD_FRAGMENTATION} OR i.allow_page_locks = 0"
        " THEN N' REBUILD' ELSE N' REORGANIZE' END"
        + _fragmented_indexes(database)
        + " GROUP BY s.name, o.name, i.name, i.allow_page_locks;"
        " OPEN fragmented; FETCH NEXT FROM fragmented INTO @statement;"
        " WHILE @@FETCH_STATUS = 0 BEGIN"
        " RAISERROR('%s', 0, 1, @statement) WITH NOWAIT; EXEC (@statement);"
        " FETCH NEXT FROM fragmented INTO @statement; END;"
        " CLOSE fragmented; DEALLOCATE fragmented;"
        f" EXEC [{database}].sys.sp_updatestats;"
    )


def _action_reindex(ctx: WalkthroughContext) -> None:
    """Just before a BigFix upgrade: rebuild fragmented indexes, after asking.

    Otherwise the upgrade can spend hours reindexing as it changes the schema.
    """
    fragmented = {}
    for name in BIGFIX_DATABASES:
        rows = _probe(ctx.host.sqlcmd, ctx.sql_server(), fragmented_indexes_query(name))
        try:
            count, pages = (int(str(v).strip()) for v in rows[0][:2])
        except (TypeError, ValueError, IndexError, KeyError):
            print(f"NOTE: couldn't check {name} for fragmented indexes, skipping it")
            continue
        if count:
            fragmented[name] = (count, pages)
    if not fragmented:
        print("OK, no fragmented indexes to rebuild")
        return
    indexes = sum(count for count, _ in fragmented.values())
    megabytes = sum(pages for _, pages in fragmented.values()) * 8 // 1024
    if not ctx.confirm(
        f"Rebuild or reorganize {indexes} fragmented indexes ({megabytes} MB) in"
        f" {' and '.join(fragmented)}, then update statistics? It can take a while,"
        " and the transaction log grows by up to about that much",
        default="yes",
    ):
        print("Index rebuild skipped")
        return
    for name in fragmented:
        ctx.sql(reindex_query(name))
    print("Indexes rebuilt and statistics updated")


DEFAULT_STALE_DAYS = 90
# shown before asking to delete, the rest are only counted:
STALE_SHOWN = 10


def stale_computers_relevance(days: int) -> str:
    """Computers, apart from the root server, not reported in `days` days."""
    return (
        '(id of it, (name of it | "unknown"), (last report time of it as string'
        ' | "never")) of bes computers whose (not root server flag of it and'
        f" (last report time of it < now - {int(days)} * day | false))"
    )


def _stale_days(ctx: WalkthroughContext) -> int:
    answer = ctx.read(
        "Delete computers not reported in how many days?" f" [{DEFAULT_STALE_DAYS}]: "
    )
    if answer.isdigit() and int(answer) > 0:
        return int(answer)
    if answer:
        print(f"NOTE: {answer!r} isn't a number of days, using {DEFAULT_STALE_DAYS}")
    return DEFAULT_STALE_DAYS


def _action_stale_computers(ctx: WalkthroughContext) -> None:
    """Find computers not reported in a long time, and delete them if agreed.

    Deleting only marks them deleted in BigFix: BESAdmin's cleanup removes
    their data afterwards.
    """
    if ctx.bes_conn is None:
        print(
            "NOTE: no REST connection: delete computers that haven't reported in a"
            " long time in the console instead"
        )
        return
    days = _stale_days(ctx)
    rows = _probe(_relevance, ctx.bes_conn, stale_computers_relevance(days))
    if isinstance(rows, dict):
        print(f"NOTE: couldn't list stale computers: {rows.get('error')}")
        return
    if not rows:
        print(f"No computers have gone {days} days without reporting")
        return
    print(f"{len(rows)} computers haven't reported in {days} days, like:")
    for computer_id, name, last_report in rows[:STALE_SHOWN]:
        print(f"  {computer_id} {name}, last report {last_report}")
    if not ctx.confirm(
        f"Delete these {len(rows)} computers not reported in {days} days from"
        " BigFix? A computer that reports again comes back",
        default="no",
    ):
        print("No computers deleted")
        return
    if ctx.dry_run:
        print(f"DRY RUN, would delete {len(rows)} computers")
        return
    failed = []
    for computer_id, _name, _last_report in rows:
        try:
            ctx.bes_conn.delete(f"computer/{computer_id}")
        except Exception as err:  # pylint: disable=broad-exception-caught
            logging.warning("deleting computer %s failed: %s", computer_id, err)
            failed.append(str(computer_id))
    print(f"Deleted {len(rows) - len(failed)} of {len(rows)} computers")
    if failed:
        print(f"NOTE: deleting these failed, see the log: {', '.join(failed)}")


def _action_sql_memory_note(ctx: WalkthroughContext) -> None:
    """A note when SQL Server's memory cap is far below the computer's."""
    rows = _probe(ctx.host.sqlcmd, ctx.sql_server(), SQL_MEMORY)
    try:
        cap, total = (int(str(v).strip()) for v in rows[0][:2])
    except (TypeError, ValueError, IndexError):
        print("NOTE: couldn't read SQL Server's max server memory")
        return
    if cap >= 2**31 - 1:
        print(f"SQL Server max server memory is unlimited, on {total} MB")
    elif total and cap < total * 0.4:
        print(
            f"NOTE: SQL Server max server memory is {cap} MB of this computer's"
            f" {total} MB. A low cap was a contributing condition in a failed BigFix"
            " upgrade: consider raising it, leaving room for Windows and BigFix"
        )
    else:
        print(f"SQL Server max server memory is {cap} MB of {total} MB")


def _action_check_web_reports(ctx: WalkthroughContext) -> None:
    """After a BigFix upgrade: Web Reports is running, and a person logs in."""
    services = _dicts(_probe(ctx.host.powershell_json, PS_SERVICES))
    found = [s for s in services if s.get("Name") == "BESWebReportsServer"]
    if not found:
        print("NOTE: no BESWebReportsServer service on this server")
    elif str(found[0].get("State")) != "Running":
        print(f"WARNING: BESWebReportsServer is {found[0].get('State')}, not Running")
    else:
        print("OK, BESWebReportsServer is running")
    print(
        "Please log in to Web Reports too: its database upgrade runs against"
        " BFEnterprise, and should be re-run if anything looks off."
    )


def _action_check_compat(ctx: WalkthroughContext, level: str) -> None:
    """Stop before the BigFix upgrade while a database is below its level."""
    needed = _compat_level(level)
    levels = compat_levels(ctx.host, ctx.sql_server())
    low = [f"{name} ({value})" for name, value in levels.items() if value < needed]
    if not low:
        print(f"OK, the databases are at compatibility level {needed} or later")
        return
    message = (
        f"{' and '.join(low)} below compatibility level {needed}, which this"
        " BigFix version needs"
    )
    if ctx.dry_run:
        print(f"WARNING: {message}")
        return
    raise SystemExit(
        f"{message}: raise it with ALTER DATABASE ... SET COMPATIBILITY_LEVEL ="
        f" {needed}, then rerun to continue with this step"
    )


def _action_check_hyperv_host(ctx: WalkthroughContext, minimum: str) -> None:
    """Stop before a Windows upgrade the Hyper-V host can't run as a guest."""
    result: dict = {"ok": False, "error": "not in a session with the Hyper-V host"}
    if ctx.session:
        result = ctx.session.remote_action("hyperv", "host_version", {})
    if result.get("ok"):
        version = str(result.get("windows"))
        if product_sort_key(version) >= product_sort_key(minimum):
            print(f"OK, the Hyper-V host is Windows Server {version}")
            return
        message = (
            f"the Hyper-V host is Windows Server {version}, this guest needs"
            f" {minimum} or later: upgrade the host first"
        )
        if ctx.dry_run:
            print(f"WARNING: {message}")
            return
        raise SystemExit(message)
    print(f"NOTE: {result.get('error')}, so the Hyper-V host wasn't checked")
    if ctx.dry_run:
        print(f"WARNING: check the Hyper-V host is Windows Server {minimum} or later")
        return
    if not ctx.confirm(
        f"Is the Hyper-V host Windows Server {minimum} or later?", default="no"
    ):
        raise SystemExit(f"upgrade the Hyper-V host to {minimum} or later first")


def _action_checkpoint(ctx: WalkthroughContext, name: str) -> None:
    """Ask the session's Hyper-V node for a checkpoint of this VM, else the
    operator.

    The script never deletes a checkpoint.
    """
    result: dict = {"ok": False, "error": "not in a session with the Hyper-V host"}
    if ctx.session:
        ips = [
            str(entry.get("IPAddress"))
            for entry in _dicts(_probe(ctx.host.powershell_json, PS_HOST_IPS))
            if entry.get("IPAddress")
        ]
        # a dry run asks too, so the Hyper-V node checks it would find the VM:
        result = ctx.session.remote_action(
            "hyperv",
            "checkpoint",
            {"name": name, "ips": ips, **({"dry_run": True} if ctx.dry_run else {})},
        )
    if ctx.dry_run:
        if result.get("ok"):
            print(f"DRY RUN, the Hyper-V node would run: {result.get('would_run')}")
        else:
            print(
                f"DRY RUN, would ask the Hyper-V node for a checkpoint {name}, but:"
                f" {result.get('error')}"
            )
        return
    if not result.get("ok"):
        print(f"NOTE: {result.get('error')}, take the VM snapshot yourself")
        ctx.manual_needed = True
        return
    ctx.state.setdefault("checkpoints", []).append(
        {
            "vm": result.get("vm"),
            "checkpoint": result.get("checkpoint"),
            "time": utc_now().isoformat(),
        }
    )
    save_state(ctx.state_path, ctx.state)
    print(
        f"checkpoint {result.get('checkpoint')} of {result.get('vm')} taken. After"
        " the soak period remove it on the Hyper-V host with: Remove-VMSnapshot"
        f" -VMName '{result.get('vm')}' -Name '{result.get('checkpoint')}'"
    )


REST_WAIT_INTERVAL = 30
DEFAULT_REST_WAIT = 600


def _rest_answers(rest: dict) -> bool:
    """Whether REST really answers: while the root server waits for its
    database, serverinfo answers but the masthead and root server don't.
    """
    if "skipped" in rest:
        return False
    return all(
        isinstance(rest.get(probe), dict) and "error" not in rest[probe]
        for probe in ("serverinfo", "masthead", "root_server")
    )


def wait_for_rest(ctx: WalkthroughContext) -> dict:
    """BigFix REST, waiting in a real run for the root server to answer, which
    can take minutes after its services start, longer after an upgrade.
    """
    limit = float(getattr(ctx.args, "rest_wait", DEFAULT_REST_WAIT) or 0)
    waited = 0
    while True:
        rest = collect_rest_info(
            besapi.plugin_utilities.get_besapi_connection(ctx.args)
        )
        if _rest_answers(rest):
            if waited:
                print(f"OK, BigFix REST answers, after {waited}s")
            return rest
        if ctx.dry_run or waited >= limit:
            break
        time.sleep(REST_WAIT_INTERVAL)
        waited += REST_WAIT_INTERVAL
        print(f"waiting for BigFix REST, {waited}s so far, up to {limit:.0f}s")
    if ctx.dry_run:
        print("WARNING: the REST API is not answering:", rest)
    else:
        print(
            f"WARNING: BigFix REST didn't answer within {limit:.0f}s: {rest}. Check"
            " the root server service and its log before continuing"
        )
    return rest


def _action_validate(ctx: WalkthroughContext) -> None:
    local = redact(collect_local_info(ctx.host, ctx.args.sql_instance))
    ctx.state["reports"][utc_now().isoformat()] = local
    rest = wait_for_rest(ctx)
    differences = compare_baselines(ctx.state.get("baseline") or {}, local)
    for difference in differences:
        print("DIFFERENCE:", difference)
    state = current_state(rest, local)
    print("current state:", json.dumps(state))


ACTIONS: Dict[str, Callable[..., None]] = {
    "collect_baseline": _action_collect_baseline,
    "registry_export": _action_registry_export,
    "key_files": _action_key_files,
    "masthead": _action_masthead,
    "client_data": _action_client_data,
    "folder_backup": _action_folder_backup,
    "db_info": _action_db_info,
    "sql_backup": _action_sql_backup,
    "server_keys": _action_server_keys,
    "restore_notes": _action_restore_notes,
    "verify_backup": _action_verify_backup,
    "udf_inlining_off": _action_udf_inlining_off,
    # the same, checked again before a BigFix upgrade:
    "check_udf_inlining": _action_udf_inlining_off,
    "check_sql_patch": _action_check_sql_patch,
    "check_sql_health": _action_check_sql_health,
    "checkdb": _action_checkdb,
    "reindex": _action_reindex,
    "stale_computers": _action_stale_computers,
    "sql_memory_note": _action_sql_memory_note,
    "check_web_reports": _action_check_web_reports,
    "remote_processes": _action_remote_processes,
    "stop_services": _action_stop_services,
    "start_services": _action_start_services,
    "restore_start_types": _action_restore_start_types,
    "validate": _action_validate,
    "check_service_pack": _action_check_service_pack,
    "checkpoint": _action_checkpoint,
    "raise_compat": _action_raise_compat,
    "check_compat": _action_check_compat,
    "check_hyperv_host": _action_check_hyperv_host,
}


def _ask(prompt: str, choices: List[str], default: Optional[str] = None) -> str:
    """Ask until one of the choices is typed, Enter picks the default."""
    hint = "/".join(choices) + (f", Enter = {default}" if default else "")
    while True:
        answer = input(f"{prompt} [{hint}]: ").strip().lower()
        if not answer and default:
            return default
        if answer in choices:
            return answer


DEFAULT_DRY_RUN_FILE = "bigfix_root_server_upgrade_win.dryrun.txt"


def _auto_answer(prompt: str, choices: List[str], default: Optional[str] = None) -> str:
    """Answer a question without asking, for dry runs: the default, or go ahead."""
    answer = next(
        (c for c in (default, "done", "next", "yes") if c in choices), choices[0]
    )
    print(f"{prompt} [{'/'.join(choices)}]: {answer} (dry run)")
    return answer


class _Tee(io.TextIOBase):
    """Writes to the screen, and a copy of what's printed to other streams.

    Only the thread that made it is copied, so in a session the dry run file
    has the walkthrough's output and not the session's.
    """

    def __init__(self, screen, *copies):
        super().__init__()
        self.streams = (screen,) + copies
        self._thread = threading.get_ident()

    def write(self, text: str) -> int:  # type: ignore[override]
        self.streams[0].write(text)
        if threading.get_ident() == self._thread:
            for stream in self.streams[1:]:
                stream.write(text)
        return len(text)

    def flush(self) -> None:
        for stream in self.streams:
            stream.flush()


def _is_under(path: str, folder: str) -> bool:
    """Whether path is folder or inside it, for local and UNC paths alike."""

    def norm(value: str) -> str:
        return value.replace("/", "\\").rstrip("\\").lower()

    return norm(path) == norm(folder) or norm(path).startswith(norm(folder) + "\\")


def restart_from_step(state: dict, ids: List[str], step: str) -> None:
    """--step: redo `step` and every later one.

    Redoing the backup forgets its saved folder, so the new backup gets its
    own folder instead of mixing with the old one.
    """
    if step not in ids:
        raise SystemExit(f"unknown step {step}, one of: {', '.join(ids)}")
    state["done"] = ids[: ids.index(step)]
    if "backup" in ids and ids.index(step) <= ids.index("backup"):
        state.pop("backup_run_dir", None)


# the backup step's actions, run by `backup_bigfix`: all but the optional
# ServerKeyTool decryption, which needs input typed on the server itself
ON_DEMAND_BACKUP_ACTIONS = [
    "registry_export",
    "key_files",
    "masthead",
    "client_data",
    "folder_backup",
    "db_info",
    "sql_backup",
    "restore_notes",
    "verify_backup",
]


def run_backup_now(args, bes_conn, host, session) -> None:
    """`backup_bigfix`: a new BigFix backup now, into a new folder.

    BigFix is stopped first, as HCL's backup procedure needs, only after
    asking if it's running, and the services that were running are started
    again afterwards.
    """
    # pylint: disable=unused-argument
    state = load_state(args.state_file)
    ctx = WalkthroughContext(
        args,
        host,
        state,
        args.state_file,
        ask=session.ask if session else None,
        input_fn=lambda prompt: "",
        getpass_fn=lambda prompt: "",
        session=session,
    )
    if "baseline" not in state:
        ACTIONS["collect_baseline"](ctx)
    running = [s for s in _bigfix_services(ctx) if s.get("State") == "Running"]
    if running:
        names = ", ".join(str(s.get("Name")) for s in running)
        if not ctx.confirm(
            f"BigFix services {names} are running. Stop them for the backup, and"
            " start them again afterwards?",
            default="no",
        ):
            print("backup not taken: BigFix is still running")
            return
        ACTIONS["stop_services"](ctx)
    actions = [
        action
        for action in ON_DEMAND_BACKUP_ACTIONS
        if action != "sql_backup" or state.get("local_sql", True)
    ]
    try:
        # a new folder, never mixed with an earlier backup:
        state.pop("backup_run_dir", None)
        print("===== backup_bigfix: Back up BigFix now =====")
        for action in actions:
            if session:
                session.wait_if_halted()
            ACTIONS[action](ctx)
            save_state(args.state_file, state)
        print(f"backup_bigfix finished: {state.get('backup_run_dir')}")
    finally:
        for name in services_to_start(running):
            ctx.execute(service_command("Start-Service", name))
        save_state(args.state_file, state)


def run_walkthrough(args, bes_conn, host, compat: dict, session=None) -> int:
    """Guide the upgrade one step at a time, resuming from the state file.

    A dry run asks and changes nothing, and saves everything it prints to
    --dry-run-file, to hand over in one go. In a session, what it prints and
    answers also reaches the coordinator's log, and a halt still pauses it.
    """
    if not args.dry_run:
        return _run_walkthrough(
            args, bes_conn, host, compat, session.ask if session else _ask, session
        )
    path = getattr(args, "dry_run_file", None) or DEFAULT_DRY_RUN_FILE
    with open(path, "w", encoding="utf-8") as saved:
        with contextlib.redirect_stdout(cast(TextIO, _Tee(sys.stdout, saved))):
            # answered here even in a session, the answers show in its log:
            result = _run_walkthrough(
                args, bes_conn, host, compat, _auto_answer, session
            )
    print(f"dry run saved to {os.path.abspath(path)}")
    if session and hasattr(session, "send_artifact"):
        with open(path, encoding="utf-8") as saved:
            session.send_artifact("dryrun", saved.read())
    return result


def _run_walkthrough(args, bes_conn, host, compat: dict, ask, session=None) -> int:
    # pylint: disable=too-many-arguments
    if (
        host.is_windows()
        and not is_local_root_server(host)
        and _probe(host.powershell_json, PS_HYPERV_HOST) is True
    ):
        # on the Hyper-V host: its own backup and upgrade, phase 0
        return _run_hyperv_walkthrough(args, bes_conn, host, compat, ask, session)
    require_walkthrough_host(host)
    state = load_state(args.state_file)

    # NOTE: a dry run walks the steps in memory, and never saves the state:
    persist = (
        (lambda: None) if args.dry_run else (lambda: save_state(args.state_file, state))
    )
    if "plan" not in state:
        report = build_report(
            bes_conn, host, compat, _target_from_args(args), args.sql_instance
        )
        assessment = report["upgrade_assessment"]
        print(json.dumps(assessment, indent=2))
        if not _get(assessment, "compatibility", "reachable"):
            print("No supported upgrade path was found, see the assessment above.")
            return 1
        if ask("Use this upgrade plan?", ["yes", "no"], "yes") != "yes":
            return 1
        state["plan"] = assessment["compatibility"]
        state["local_sql"] = (
            _get(report, "local", "sql", "bigfix_sql_is_local") is not False
        )
        persist()

    steps = build_steps(state["plan"], local_sql=state.get("local_sql", True))
    leave_out_new_steps(steps, state)
    if args.step:
        restart_from_step(state, [step.id for step in steps], args.step)

    ctx = WalkthroughContext(
        args,
        host,
        state,
        args.state_file,
        ask=ask,
        # a dry run never asks for a license.pvk or its password:
        input_fn=(lambda prompt: "") if args.dry_run else None,
        getpass_fn=(lambda prompt: "") if args.dry_run else None,
        session=session,
        bes_conn=bes_conn,
    )

    return _walk_steps(args, steps, state, ctx, ask, session, persist)


# a manual step answered done sooner than this is asked about first:
FAST_DONE_SECONDS = 30
MAX_VERIFY_TRIES = 3
_monotonic = time.monotonic


def _windows_order(version: str) -> tuple:
    """Sort key for Windows Server versions like `2012 R2`."""
    match = re.match(r"(\d{4})(\s*R2)?", str(version or ""))
    return (int(match.group(1)), bool(match.group(2))) if match else (0, False)


def _verify_mssql(ctx, target: str) -> tuple:
    rows = ctx.host.sqlcmd(ctx.sql_server(), SQL_PRODUCT_VERSION)
    version = rows[0][0] if rows and rows[0] else None
    name = sql_major_from_version(version)
    if name is None:
        return None, f"couldn't check: SQL Server reported {version!r}"
    order = list(MAX_COMPAT_LEVEL)
    if name in order and target in order and order.index(name) >= order.index(target):
        return True, f"SQL Server reports {version} ({name})"
    return False, f"SQL Server still reports {version} ({name}), not {target}"


def _verify_service_pack(ctx, level: str) -> tuple:
    rows = ctx.host.sqlcmd(ctx.sql_server(), SQL_PRODUCT_VERSION)
    found = rows[0][1] if rows and len(rows[0]) > 1 else None
    if servicing_level_at_least(found, level):
        return True, f"SQL Server reports {found}"
    return False, f"SQL Server still reports {found}, not {level}"


def _verify_windows(ctx, target: str) -> tuple:
    name = _get(_windows_info(ctx.host), "ProductName")
    version = windows_server_version(name)
    if not version:
        return None, f"couldn't check: Windows reports {name!r}"
    if _windows_order(version) >= _windows_order(target):
        return True, f"Windows reports {name}"
    return False, f"Windows still reports {name}, not Windows Server {target}"


def _verify_bigfix(ctx, target: str) -> tuple:
    version = (ctx.host.reg_values(BIGFIX_SERVER_KEY) or {}).get("Version")
    if not version:
        return None, "couldn't check: the BigFix server version isn't in the registry"
    if version_tuple(str(version)) >= version_tuple(target):
        return True, f"the BigFix server reports {version}"
    return False, f"the BigFix server still reports {version}, not {target} or later"


VERIFIERS = {
    "verify_mssql": _verify_mssql,
    "verify_service_pack": _verify_service_pack,
    "verify_windows": _verify_windows,
    "verify_bigfix": _verify_bigfix,
    "verify_bigfix_db": _verify_bigfix_db,
}


def verify_step(ctx, step: Step) -> List[tuple]:
    """Run a step's checks: (passed, message), passed None when unknown."""
    results = []
    for check in step.verify:
        name, _sep, argument = check.partition(":")
        try:
            results.append(VERIFIERS[name](ctx, argument))
        except Exception as err:  # pylint: disable=broad-exception-caught
            results.append((None, f"couldn't check: {err}"))
    return results


def _what_to_do(step: Step, manual: bool) -> str:
    """The operator's part of a step, said just before asking."""
    if manual:
        return (
            f"YOUR TURN: {step.todo or step.instructions}\n"
            "When you've finished, type done. skip leaves this step out, quit stops"
            " here and keeps your place."
        )
    return (
        "Nothing for you to change in this step: review the output above, then"
        " type next. skip leaves it out, quit stops here and keeps your place."
    )


def _confirm_step(step: Step, ctx, ask, dry_run: bool) -> Optional[str]:
    """Ask until the step is answered: done, next or skip, or None to stop.

    done is checked against the step's checks, and a very quick done is asked
    about first.
    """
    manual = step.manual or bool(getattr(ctx, "manual_needed", False))
    print(_what_to_do(step, manual))
    choices = ["done", "skip", "quit"] if manual else ["next", "skip", "quit"]
    prompt = "Have you finished this step?" if manual else "Go on to the next step?"
    failures = 0
    while True:
        asked = _monotonic()
        answer = ask(prompt, choices)
        if answer == "quit":
            return None
        if answer != "done" or dry_run:
            return answer
        if (
            FAST_DONE_SECONDS
            and _monotonic() - asked < FAST_DONE_SECONDS
            and ask(
                f"That was quick: have you really finished {step.title}?",
                ["yes", "no"],
                "yes",
            )
            == "no"
        ):
            continue
        results = verify_step(ctx, step)
        for passed, message in results:
            print(
                ("OK, " if passed else "NOTE: " if passed is None else "NOT YET: ")
                + message
            )
        if not any(passed is False for passed, _ in results):
            return answer
        failures += 1
        if failures >= MAX_VERIFY_TRIES:
            print(
                f"Stopping: {step.title} still doesn't check out. Finish it, then"
                " rerun this script to continue at this step."
            )
            return "stop"
        print(f"It doesn't look finished yet. {step.todo or step.instructions}")


def _walk_steps(
    args, steps: List[Step], state: dict, ctx, ask, session, persist
) -> int:
    """Run the steps not done yet, one at a time, confirming each."""
    # pylint: disable=too-many-arguments

    def publish(step: Optional[Step], finished: bool = False) -> None:
        if session:
            session.set_state(
                {
                    "step": step.id if step else None,
                    "title": step.title if step else None,
                    "done": list(state["done"]),
                    "skipped": list(state.get("skipped", [])),
                    "total_steps": len(steps),
                    "dry_run": bool(args.dry_run),
                    "finished": finished,
                }
            )

    while True:
        step = next_step(steps, state)
        if step is None:
            publish(None, finished=True)
            print("All steps are complete.")
            return 0
        publish(step)
        if session:
            session.wait_if_halted()
        print(f"\n===== {step.id}: {step.title} =====\n{step.instructions}\n")
        # an action sets it when the operator has to do the step after all:
        ctx.manual_needed = False
        for action in step.actions:
            if session:
                # a halt waits here, never in the middle of an action:
                session.wait_if_halted()
            logging.info("running action %s for step %s", action, step.id)
            # an action can take one argument, as "name:argument":
            name, _sep, argument = action.partition(":")
            if argument:
                ACTIONS[name](ctx, argument)
            else:
                ACTIONS[name](ctx)
        persist()
        answer = _confirm_step(step, ctx, ask, bool(args.dry_run))
        if answer is None:
            return 0
        if answer == "stop":
            return 1
        mark_step_done(state, step.id)
        if answer == "skip":
            state.setdefault("skipped", []).append(step.id)
        persist()


# ---------------------------------------------------------------- Hyper-V walkthrough

PS_HYPERV_ADAPTERS = (
    "@(Get-VMNetworkAdapter -VMName * | Select-Object VMName, Name, SwitchName,"
    " MacAddress, DynamicMacAddressEnabled, IPAddresses) | ConvertTo-Json -Compress"
)
DEFAULT_HEARTBEAT_WAIT = 600
EXPORT_SPACE_FACTOR = 1.05


def tcp_reachable(ip: str, port: int, timeout: float = 5) -> bool:
    """Whether a TCP port answers on another computer."""
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def hyperv_backup_dir(info: dict) -> str:
    """A local folder for the exports, on the volume with the most free space.

    Local, since Hyper-V writes the export, not this user.
    """
    disks = [d for d in info.get("disks") or [] if isinstance(d, dict)]
    drive = (
        max(disks, key=lambda d: d.get("FreeSpace") or 0).get("DeviceID")
        if disks
        else "C:"
    )
    return f"{drive}\\bigfix_hyperv_backup"


def build_hyperv_steps(plan: dict) -> List[Step]:
    """Phase 0, on the Hyper-V host: back it up, and upgrade it if the root
    server's target Windows needs a newer host.
    """
    steps = [
        Step(
            "hv_preflight",
            "Hyper-V host checks",
            "The host, its VMs and the guest check. Fix a pending reboot before any"
            " upgrade.",
            ["hv_collect"],
        ),
        Step(
            "hv_config_backup",
            "Save the Hyper-V settings",
            "The VMs, virtual switches and network adapters are saved as JSON.",
            ["hv_config_backup"],
        ),
        Step(
            "hv_export",
            "Export the BigFix VMs",
            "Each BigFix VM is exported with its whole disk chain, shut down first"
            " for a consistent copy if you agree. This can take many hours for a"
            " large VM, and on an older host like 2012 R2 it can sit near 0% for"
            " an hour or more before the copy starts. Progress is shown every"
            " minute, from Hyper-V's own export status.",
            ["hv_export"],
        ),
    ]
    upgrades = plan.get("host_upgrades") or []
    if upgrades:
        steps.append(
            Step(
                "hv_shutdown",
                "Shut down the VMs",
                "Each running VM is shut down or saved before the host upgrade.",
                ["hv_shutdown"],
            )
        )
        for number, version in enumerate(upgrades, start=1):
            steps.append(
                Step(
                    f"hv_upgrade_{number}_windows_{_id_part(version)}",
                    f"Upgrade the Hyper-V host to Windows Server {version}",
                    f"Upgrade this host to Windows Server {version} in place: mount"
                    " the media, run setup.exe, keep files and apps, and keep the"
                    " same edition and Desktop Experience. The Hyper-V role and VMs"
                    " stay. Rerun this script after the reboots. Never run"
                    " Update-VMVersion as part of this, it's one-way.",
                    manual=True,
                    todo=f"Run Windows Server {version} setup.exe on this host, keep"
                    " files and apps, and let it reboot. Then rerun this script here"
                    " and answer done.",
                    verify=[f"verify_windows:{version}"],
                )
            )
        steps.append(
            Step(
                "hv_validate",
                "Validate the Hyper-V host",
                "The Hyper-V role and switches are checked, the VMs that were"
                " running are started, and the root server is checked on 52311.",
                ["hv_validate"],
            )
        )
    steps.append(
        Step(
            "hv_cleanup",
            "Clean up",
            "Keep the VM exports until the upgrade has soaked. Update-VMVersion is"
            " optional and one-way: without it the VMs can still move back to an"
            " older host. To give back disk space later, merge old checkpoints,"
            " clean up inside the guest, and compact its disks with Optimize-VHD,"
            " checking Microsoft's Optimize-VHD page first.",
        )
    )
    return steps


def _hyperv_vms(ctx) -> List[dict]:
    return _dicts(_probe(ctx.host.powershell_json, PS_HYPERV_VMS))


def _bigfix_vm_names(ctx) -> List[str]:
    return list((ctx.state.get("hyperv") or {}).get("bigfix_vms") or [])


def _action_hv_collect(ctx: WalkthroughContext) -> None:
    info = ctx.state.get("hyperv") or {}
    windows = info.get("windows") or {}
    print(f"host: Windows Server {info.get('windows_version')}")
    reboot = windows.get("pending_reboot") or {}
    if isinstance(reboot, dict) and any(v is True for v in reboot.values()):
        pending = ", ".join(k for k, v in reboot.items() if v is True)
        print(f"WARNING: a reboot is pending ({pending}), it blocks the upgrade")
    for vm in info.get("vms") or []:
        print(
            f"VM {vm.get('Name')}: {vm.get('State')}, heartbeat"
            f" {vm.get('Heartbeat') or '-'}, {vm_disk_bytes(vm) / 1024**3:.1f} GB of"
            f" disks, checkpoints {vm.get('Checkpoints') or 'none'}"
        )
    for disk in info.get("disks") or []:
        print(
            f"volume {disk.get('DeviceID')}"
            f" {(disk.get('FreeSpace') or 0) / 1024**3:.0f} GB free"
        )
    print(f"BigFix VMs: {', '.join(_bigfix_vm_names(ctx)) or 'none found'}")
    for error in info.get("errors") or []:
        print(f"WARNING: {error}")
    plan = ctx.state.get("hyperv_plan") or {}
    for problem in plan.get("problems") or []:
        print(f"WARNING: {problem}")
    upgrades = plan.get("host_upgrades") or []
    print(
        f"host upgrades: {' then '.join(upgrades)}"
        if upgrades
        else "no host upgrade needed"
    )


def _action_hv_config_backup(ctx: WalkthroughContext) -> None:
    info = ctx.state.get("hyperv") or {}
    config = {
        "vms": info.get("vms") or [],
        "switches": info.get("switches") or [],
        "adapters": _dicts(_probe(ctx.host.powershell_json, PS_HYPERV_ADAPTERS)),
        "saved": utc_now().isoformat(),
    }
    path = os.path.join(ctx.backup_dir(), "hyperv_config.json")
    if ctx.dry_run:
        print(
            f"DRY RUN, would save {len(config['vms'])} VMs,"
            f" {len(config['switches'])} switches and {len(config['adapters'])}"
            f" adapters to {path}"
        )
        return
    with open(path, "w", encoding="utf-8") as saved:
        json.dump(config, saved, indent=2, default=str)
    print(f"saved the Hyper-V settings to {path}")


def _free_bytes(folder: str) -> Optional[int]:
    """Free space where a folder is or will be: the nearest folder that exists."""
    path = folder
    while path:
        with contextlib.suppress(OSError):
            return shutil.disk_usage(path).free
        parent = os.path.dirname(path.rstrip("\\/"))
        if parent == path:
            break
        path = parent
    return None


# How far along a VM's export is, from Hyper-V's own records. The exported
# files can't show it: Hyper-V creates each disk at full size before copying.
# On 2012 R2 the export job's PercentComplete can stay 0 while the VM's status
# says "Exporting (2%)", as Hyper-V Manager shows, so both are read.
def ps_export_status(name: str) -> str:
    """PowerShell for a VM's running export jobs and its status strings."""
    return (
        "$ns = 'root\\virtualization\\v2'; [pscustomobject]@{"
        " Jobs = @(Get-CimInstance -Namespace $ns -ClassName Msvm_ConcreteJob |"
        " Where-Object { $_.JobState -eq 4 -and"
        " ($_.Caption + ' ' + $_.Description) -match 'export' } |"
        " Select-Object Caption, Description, PercentComplete);"
        " Status = @(Get-CimInstance -Namespace $ns -ClassName Msvm_ComputerSystem |"
        f" Where-Object ElementName -eq {_ps_quote(name)} |"
        " ForEach-Object { $_.StatusDescriptions }) } | ConvertTo-Json -Depth 3"
    )


def _export_percent(found: Any) -> Optional[int]:
    """The export's percentage, above 0, from the jobs or the VM's status."""
    found = found if isinstance(found, dict) else {}
    percents = [
        int(job["PercentComplete"])
        for job in _dicts(found.get("Jobs"))
        if job.get("PercentComplete") is not None
    ]
    status = found.get("Status") or []
    for text in [status] if isinstance(status, str) else status:
        percents += [int(p) for p in re.findall(r"(\d+)\s*%", str(text))]
    percents = [p for p in percents if p > 0]
    return max(percents) if percents else None


def _export_progress(host, name: str, started: float) -> str:
    """One progress line for a running export, from Hyper-V's own records."""
    minutes = (time.monotonic() - started) / 60
    try:
        percent = _export_percent(host.powershell_json(ps_export_status(name)))
    except Exception as err:  # pylint: disable=broad-exception-caught
        logging.debug("export status check failed: %s", err)
        percent = None
    if percent is not None:
        return f"  export of {name}: {percent}% done, {minutes:.0f} min so far"
    return f"  export of {name}: still running, {minutes:.0f} min so far"


def _action_hv_export(ctx: WalkthroughContext) -> None:
    run_dir = ctx.backup_dir()
    vms = {
        str(vm.get("Name")): vm
        for vm in (ctx.state.get("hyperv") or {}).get("vms") or []
    }
    for name in _bigfix_vm_names(ctx):
        vm = vms.get(name) or {}
        size = vm_disk_bytes(vm)
        # quoted first, so nothing runs if the path or name can't be:
        export = f"Export-VM -Name {_ps_quote(name)} -Path {_ps_quote(run_dir)}"
        free = _free_bytes(run_dir)
        space = (
            f", {free / 1024**3:.0f} GB free"
            if free is not None
            else ", free space unknown"
        )
        print(f"{name}: {size / 1024**3:.1f} GB of disks to export to {run_dir}{space}")
        if (
            not ctx.dry_run
            and free is not None
            and free < size * EXPORT_SPACE_FACTOR
            and not ctx.confirm(
                f"only {free / 1024**3:.0f} GB free for {size / 1024**3:.0f} GB,"
                " export anyway?",
                default="no",
            )
        ):
            raise BackupError(f"not enough free space in {run_dir} to export {name}")
        running = vm.get("State") == "Running"
        stopped = running and ctx.confirm(
            f"Shut down {name} first, for a consistent export?"
        )
        if stopped:
            ctx.execute(_powershell(f"Stop-VM -Name {_ps_quote(name)}"))
        started = time.monotonic()

        def report(name=name, started=started) -> None:
            print(_export_progress(ctx.host, name, started))

        with ProgressPoller(report) if not ctx.dry_run else contextlib.nullcontext():
            ctx.execute(_powershell(export))
        if not ctx.dry_run:
            ctx.state.setdefault("hyperv_exports", []).append(
                {
                    "vm": name,
                    "path": run_dir,
                    "bytes": size,
                    "time": utc_now().isoformat(),
                }
            )
            save_state(ctx.state_path, ctx.state)
        # left off when the host upgrade is next, it's shut down for that anyway:
        upgrade_next = bool((ctx.state.get("hyperv_plan") or {}).get("host_upgrades"))
        if stopped and ctx.confirm(
            f"Start {name} again?"
            + (" The host upgrade is next, so no is fine" if upgrade_next else ""),
            default="no" if upgrade_next else "yes",
        ):
            ctx.execute(_powershell(f"Start-VM -Name {_ps_quote(name)}"))


def _action_hv_shutdown(ctx: WalkthroughContext) -> None:
    was_running = []
    for vm in _hyperv_vms(ctx):
        name = str(vm.get("Name"))
        if vm.get("State") != "Running":
            continue
        choice = (ctx.ask or _ask)(
            f"{name} is running: shut it down, save its state, or skip it?",
            ["shutdown", "save", "skip"],
            "shutdown",
        )
        if choice == "skip":
            print(f"NOTE: {name} is left running, the host upgrade will stop it")
            continue
        verb = "Stop-VM" if choice == "shutdown" else "Save-VM"
        ctx.execute(_powershell(f"{verb} -Name {_ps_quote(name)}"))
        was_running.append(name)
    ctx.state["hyperv_was_running"] = was_running


def _action_hv_validate(ctx: WalkthroughContext) -> None:
    host = ctx.host
    if _probe(host.powershell_json, PS_HYPERV_HOST) is True:
        print("OK, the Hyper-V role is running")
    else:
        print("WARNING: the Hyper-V role isn't running")
    windows = windows_server_version(_get(_windows_info(host), "ProductName"))
    expected = ((ctx.state.get("hyperv_plan") or {}).get("host_upgrades") or [None])[-1]
    if expected and windows == expected:
        print(f"OK, the host is Windows Server {windows}")
    else:
        print(f"WARNING: the host is Windows Server {windows}, expected {expected}")
    now = {
        str(sw.get("Name"))
        for sw in _dicts(_probe(host.powershell_json, PS_HYPERV_SWITCHES))
    }
    for switch in (ctx.state.get("hyperv") or {}).get("switches") or []:
        name = str(switch.get("Name"))
        print(
            f"OK, switch {name} is back"
            if name in now
            else f"WARNING: switch {name} is missing"
        )
    started = []
    for name in ctx.state.get("hyperv_was_running") or []:
        if ctx.confirm(f"Start {name} again?"):
            ctx.execute(_powershell(f"Start-VM -Name {_ps_quote(name)}"))
            started.append(name)
    if ctx.dry_run:
        print("DRY RUN, would wait for each started VM's heartbeat")
    else:
        deadline = time.monotonic() + float(
            getattr(ctx.args, "heartbeat_wait", DEFAULT_HEARTBEAT_WAIT) or 0
        )
        waiting = set(started)
        while True:
            for vm in _hyperv_vms(ctx):
                name = str(vm.get("Name"))
                if name in waiting and str(vm.get("Heartbeat") or "").startswith("Ok"):
                    print(f"OK, {name} heartbeat {vm.get('Heartbeat')}")
                    waiting.discard(name)
            if not waiting or time.monotonic() >= deadline:
                break
            time.sleep(10)
        for name in sorted(waiting):
            print(f"WARNING: no heartbeat from {name} yet, check it in Hyper-V Manager")
    vms = {
        str(vm.get("Name")): vm
        for vm in (ctx.state.get("hyperv") or {}).get("vms") or []
    }
    addresses = [
        ip
        for name in _bigfix_vm_names(ctx)
        for ip in vms.get(name, {}).get("IPAddresses") or []
        if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", str(ip))
    ] or [ip for ip in [(ctx.state.get("hyperv") or {}).get("root_ip")] if ip]
    for ip in addresses[:1]:
        if tcp_reachable(ip, 52311):
            print(f"OK, the root server {ip} answers on 52311")
        else:
            print(f"WARNING: the root server {ip} doesn't answer on 52311 yet")
    print(
        "NOTE: Update-VMVersion isn't run: the VMs keep their configuration"
        " version, so they can still move back to an older host. Update them later"
        " only if you want to, it's one-way."
    )


ACTIONS.update(
    {
        "hv_collect": _action_hv_collect,
        "hv_config_backup": _action_hv_config_backup,
        "hv_export": _action_hv_export,
        "hv_shutdown": _action_hv_shutdown,
        "hv_validate": _action_hv_validate,
    }
)


def _run_hyperv_walkthrough(
    args, bes_conn, host, compat: dict, ask, session=None
) -> int:
    """Phase 0 on the Hyper-V host, resuming from its state file."""
    # pylint: disable=too-many-arguments
    if not host.is_admin():
        raise SystemExit("The walkthrough requires an elevated administrator prompt.")
    state = load_state(args.state_file)
    persist = (
        (lambda: None) if args.dry_run else (lambda: save_state(args.state_file, state))
    )
    if "hyperv_plan" not in state:
        root_ip = _root_ip_from_rest(bes_conn) or discover_root_ip(
            CLIENT_MASTHEAD_PATHS
        )
        info = collect_hyperv_info(host, root_ip, getattr(args, "vm_name", None))
        target = dict(
            default_target(compat),
            **{k: v for k, v in _target_from_args(args).items() if v},
        )
        guests = [target["windows"]] if target.get("windows") else []
        plan = hyperv_guest_check(compat, info.get("windows_version"), guests)
        print(
            json.dumps(
                {"hyperv_check": plan, "bigfix_vms": info.get("bigfix_vms")}, indent=2
            )
        )
        if ask("Use this Hyper-V host plan?", ["yes", "no"], "yes") != "yes":
            return 1
        state["hyperv"] = info
        state["hyperv_plan"] = plan
        persist()
    steps = build_hyperv_steps(state["hyperv_plan"])
    if not args.backup_dir:
        args.backup_dir = hyperv_backup_dir(state.get("hyperv") or {})
        print(f"backups and exports go to {args.backup_dir}, or give --backup-dir")
    ctx = WalkthroughContext(
        args,
        host,
        state,
        args.state_file,
        ask=ask,
        input_fn=(lambda prompt: "") if args.dry_run else None,
        getpass_fn=(lambda prompt: "") if args.dry_run else None,
        session=session,
    )
    return _walk_steps(args, steps, state, ctx, ask, session, persist)


# ---------------------------------------------------------------- shares

SHARE_ACCOUNT = "bfupgrade_share"
SHARE_ACCOUNT_COMMENT = (
    "Temporary BigFix upgrade share account, removed by --share-cleanup"
)
SAFE_SHARE_NAME_PATTERN = re.compile(r"^[A-Za-z0-9_$.-][A-Za-z0-9_$. -]{0,79}$")
SAFE_ACCOUNT_PATTERN = re.compile(r"^[A-Za-z0-9_.-]{1,20}$")
SAFE_QUALIFIED_ACCOUNT_PATTERN = re.compile(
    r"^[A-Za-z0-9_.-]{1,63}\\[A-Za-z0-9_.-]{1,20}$"
)
SAFE_RUN_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{1,40}$")
SHARE_FIX_ORDER = [
    "create_folder",
    "create_account",
    "create_share",
    "grant_share_access",
    "grant_folder_access",
    "firewall_smb",
    "firewall_coordinator",
    "firewall_discovery",
]

PS_SMB_CLIENT_CONFIG = (
    "Get-SmbClientConfiguration | Select-Object RequireSecuritySignature,"
    " EnableSecuritySignature, EnableInsecureGuestLogons | ConvertTo-Json -Compress"
)

# Windows error codes from connecting to a share, the likely cause and a fix.
# `{server}`, `{share}`, `{domain}` are filled in from the attempt:
NET_ERRORS = {
    5: (
        "access denied: the account signed in, but has no permission on the share",
        "on the share owner give the account Change on the share"
        " (Grant-SmbShareAccess) and Modify on the folder (icacls)",
    ),
    53: (
        "the network path was not found: the server did not answer SMB",
        "check the share owner's firewall allows TCP 445 from this computer, and"
        " its network profile is not Public",
    ),
    64: (
        "the connection was dropped by the server",
        "check the share owner's SMB server settings, like EncryptData and"
        " RejectUnencryptedAccess, and its event logs",
    ),
    67: (
        "the share name was not found on {server}",
        "check the share name with Get-SmbShare on the share owner: {share}",
    ),
    86: (
        "the password is wrong",
        "check the password, it is for the account on the share owner",
    ),
    1219: (
        "this computer already has a connection to {server} with other credentials",
        "remove it first: net use \\\\{server}\\{share} /delete  (or net use * /delete)",
    ),
    1225: ("the connection was refused", "check SMB is running on the share owner"),
    1231: ("the network is unreachable", "check routing between the two computers"),
    1232: ("the host is unreachable", "check the address and routing"),
    1240: (
        "the account is not allowed to sign in from this computer: often the"
        " share owner requires SMB signing, or blocks NTLM",
        "check RequireSecuritySignature on both sides (Get-SmbServerConfiguration,"
        " Get-SmbClientConfiguration) and any NTLM restriction policy",
    ),
    1272: (
        "guest access is blocked: the connection fell back to guest",
        "connect with a real account on the share owner, like {domain}\\user,"
        " guest access is blocked by default on newer Windows",
    ),
    1326: (
        "the user name or password is wrong",
        "in a workgroup the account must exist on the share owner, given as"
        " COMPUTERNAME\\user, like {domain}\\user, and have a password",
    ),
    1327: (
        "an account restriction stopped the sign in, often a blank password",
        "give the account a password, blank passwords can't be used over the network",
    ),
    1330: ("the account's password has expired", "set a new password for the account"),
    1331: ("the account is disabled", "enable the account on the share owner"),
    1385: (
        "the account is not granted network logon on the share owner",
        "check 'Access this computer from the network' in the share owner's"
        " local security policy",
    ),
    1909: ("the account is locked out", "unlock the account or wait for the lockout"),
}


class ShareError(Exception):
    """The backup share could not be set up."""


def _ps_quote(value: str) -> str:
    """Quote a value for PowerShell, refusing anything that could break out."""
    if any(char in str(value) for char in "'\"`$\r\n;|&"):
        raise ValueError(f"unsafe characters in {value!r}")
    return f"'{value}'"


def _powershell(script: str) -> List[str]:
    return ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script]


def _check_share_name(name: str) -> str:
    if not SAFE_SHARE_NAME_PATTERN.match(name or ""):
        raise ValueError(f"unexpected share name: {name!r}")
    return name


def _check_folder(folder: str) -> str:
    if not folder or UNSAFE_PATH_PATTERN.search(folder) or "$" in folder:
        raise ValueError(f"unexpected characters in folder: {folder!r}")
    return folder


def _check_qualified_account(account: str) -> str:
    if not SAFE_QUALIFIED_ACCOUNT_PATTERN.match(account or ""):
        raise ValueError(f"unexpected account name: {account!r}")
    return account


FIREWALL_KEYWORDS = {"any": "Any", "localsubnet": "LocalSubnet"}


def _check_addresses(peers: List[str]) -> List[str]:
    """Validate addresses, networks, or LocalSubnet/Any for a firewall rule."""
    checked = []
    for peer in peers:
        if str(peer).lower() in FIREWALL_KEYWORDS:
            checked.append(FIREWALL_KEYWORDS[str(peer).lower()])
        elif "/" in str(peer):
            checked.append(str(ipaddress.ip_network(peer, strict=False)))
        else:
            checked.append(str(ipaddress.ip_address(peer)))
    if not checked:
        raise ValueError("no peer addresses for the firewall rule")
    return checked


def firewall_group(run_id: str) -> str:
    """The firewall rule group of one run, removed together at cleanup."""
    if not SAFE_RUN_ID_PATTERN.match(run_id or ""):
        raise ValueError(f"unexpected run id: {run_id!r}")
    return f"BigFix upgrade {run_id}"


def firewall_rule_command(
    run_id: str, port: int, peers: List[str], label: str, protocol: str = "TCP"
) -> List[str]:
    """A firewall rule allowing one port, only from the given peers."""
    group = firewall_group(run_id)
    if not 0 < int(port) < 65536:
        raise ValueError(f"unexpected port: {port!r}")
    if protocol not in ("TCP", "UDP"):
        raise ValueError(f"unexpected protocol: {protocol!r}")
    addresses = ",".join(_check_addresses(peers))
    return _powershell(
        f"New-NetFirewallRule -DisplayName {_ps_quote(f'{group} {label}')}"
        f" -Group {_ps_quote(group)} -Direction Inbound -Protocol {protocol}"
        f" -LocalPort {int(port)} -RemoteAddress {addresses} -Action Allow"
        " -Profile Any | Out-Null"
    )


def firewall_allow_update_command(
    run_id: str, port: int, peers: List[str], label: str, protocol: str = "TCP"
) -> List[str]:
    """Set the remote addresses of a rule this tool made, or make it."""
    group = firewall_group(run_id)
    addresses = ",".join(_check_addresses(peers))
    name = _ps_quote(f"{group} {label}")
    create = firewall_rule_command(run_id, port, peers, label, protocol)[-1]
    return _powershell(
        f"if (Get-NetFirewallRule -DisplayName {name} -ErrorAction SilentlyContinue)"
        f" {{ Set-NetFirewallRule -DisplayName {name} -RemoteAddress {addresses} }}"
        f" else {{ {create} }}"
    )


def new_share_command(name: str, folder: str, account: str) -> List[str]:
    """Create an SMB share: Change for the account, Full for Administrators."""
    return _powershell(
        f"New-SmbShare -Name {_ps_quote(_check_share_name(name))}"
        f" -Path {_ps_quote(_check_folder(folder))}"
        f" -ChangeAccess {_ps_quote(_check_qualified_account(account))}"
        " -FullAccess 'BUILTIN\\Administrators' | Out-Null"
    )


def grant_share_access_command(name: str, account: str) -> List[str]:
    """Give an account Change on an existing share."""
    return _powershell(
        f"Grant-SmbShareAccess -Name {_ps_quote(_check_share_name(name))}"
        f" -AccountName {_ps_quote(_check_qualified_account(account))}"
        " -AccessRight Change -Force | Out-Null"
    )


def grant_folder_access_command(folder: str, account: str) -> List[str]:
    """Give an account Modify on a folder and everything below it."""
    return [
        "icacls.exe",
        _check_folder(folder),
        "/grant",
        f"{_check_qualified_account(account)}:(OI)(CI)M",
    ]


def new_share_password() -> str:
    """A random password that meets Windows complexity rules."""
    return (
        secrets.token_urlsafe(24)
        + secrets.choice(string.ascii_uppercase)
        + secrets.choice(string.ascii_lowercase)
        + secrets.choice(string.digits)
        + "!"
    )


def share_host_probe_scripts(share_name: str, folder: str) -> Dict[str, str]:
    """The read-only PowerShell probes of the share owner, by status key."""
    name = _ps_quote(_check_share_name(share_name))
    path = _ps_quote(_check_folder(folder))
    return {
        "lanmanserver": (
            "Get-Service LanmanServer | Select-Object"
            " @{n='Status';e={$_.Status.ToString()}} | ConvertTo-Json -Compress"
        ),
        "share": (
            f"$s = Get-SmbShare -Name {name} -ErrorAction SilentlyContinue;"
            " if ($s) { [pscustomobject]@{Name=$s.Name; Path=$s.Path;"
            " EncryptData=$s.EncryptData; Access=@(Get-SmbShareAccess -Name"
            f" {name} | Select-Object AccountName,"
            " @{n='AccessControlType';e={$_.AccessControlType.ToString()}},"
            " @{n='AccessRight';e={$_.AccessRight.ToString()}})}"
            " | ConvertTo-Json -Depth 4 -Compress }"
        ),
        "folder_acl": (
            f"if (Test-Path -LiteralPath {path}) {{ @((Get-Acl -LiteralPath {path})"
            ".Access | Select-Object @{n='Identity';e={$_.IdentityReference.Value}},"
            " @{n='Rights';e={$_.FileSystemRights.ToString()}},"
            " @{n='Type';e={$_.AccessControlType.ToString()}})"
            " | ConvertTo-Json -Compress }"
        ),
        "smb_server": (
            "Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol,"
            " EnableSMB2Protocol, RequireSecuritySignature, EncryptData,"
            " RejectUnencryptedAccess | ConvertTo-Json -Compress"
        ),
        "network_profiles": (
            "@(Get-NetConnectionProfile | Select-Object InterfaceAlias,"
            " @{n='NetworkCategory';e={$_.NetworkCategory.ToString()}})"
            " | ConvertTo-Json -Compress"
        ),
        "host_ips": PS_HOST_IPS,
        # enabled inbound allow rules, only those for TCP and UDP ports:
        "firewall_rules": (
            "@(Get-NetFirewallRule -Direction Inbound -Enabled True -Action Allow"
            " | ForEach-Object { $p = $_ | Get-NetFirewallPortFilter;"
            " if ($p.Protocol -eq 'TCP' -or $p.Protocol -eq 'UDP') {"
            " $a = $_ | Get-NetFirewallAddressFilter;"
            " [pscustomobject]@{DisplayName=$_.DisplayName; Protocol=$p.Protocol;"
            " Profile=$_.Profile.ToString(); LocalPort=@($p.LocalPort);"
            " RemoteAddress=@($a.RemoteAddress)} } }) | ConvertTo-Json -Depth 3"
            " -Compress"
        ),
    }


def collect_share_host_status(host, spec: dict, hostname: str) -> dict:
    """Collect the share owner's state for analyze_share_host()."""
    status: Dict[str, Any] = {"hostname": hostname}
    for key, script in share_host_probe_scripts(
        spec["share_name"], spec["folder"]
    ).items():
        status[key] = _probe(host.powershell_json, script)
    status["folder_exists"] = _probe(host.dir_exists, spec["folder"])
    if spec.get("account"):
        status["account"] = _probe(host.local_user, spec["account"])
    return status


def _host_networks(host_ips: Any) -> list:
    networks = []
    for entry in _as_list(host_ips) if not isinstance(host_ips, dict) else []:
        with contextlib.suppress(ValueError, KeyError, TypeError):
            networks.append(
                ipaddress.ip_network(
                    f"{entry['IPAddress']}/{entry['PrefixLength']}", strict=False
                )
            )
    return networks


def _address_matches(peer: str, remote: List[str], host_networks: list) -> bool:
    """Check if a firewall rule's RemoteAddress entries include a peer."""
    address = ipaddress.ip_address(peer)
    for entry in remote:
        entry = str(entry)
        if entry.lower() == "any":
            return True
        if entry.lower() == "localsubnet":
            if any(address in network for network in host_networks):
                return True
            continue
        with contextlib.suppress(ValueError):
            if "-" in entry:
                low, high = (ipaddress.ip_address(p) for p in entry.split("-", 1))
                # NOTE: IPv4 and IPv6 addresses can't be compared:
                if low.version == high.version == address.version and (
                    low <= address <= high  # type: ignore[operator]
                ):
                    return True
            elif address in ipaddress.ip_network(entry, strict=False):
                return True
    return False


def _rule_allows(
    rule: dict,
    port: int,
    peer: str,
    categories: set,
    networks: list,
    protocol: str = "TCP",
) -> bool:
    """Check if one firewall rule lets a peer reach a port."""
    if str(rule.get("Protocol") or "TCP").upper() != protocol:
        return False
    ports = [str(p).lower() for p in _as_list(rule.get("LocalPort"))]
    if str(port) not in ports and "any" not in ports:
        return False
    profile = str(rule.get("Profile") or "Any").lower()
    if categories and "any" not in profile:
        if not all(category.lower() in profile for category in categories):
            return False
    remote = [str(entry) for entry in _as_list(rule.get("RemoteAddress"))]
    if peer.lower() in FIREWALL_KEYWORDS:
        # a rule for the whole subnet, or anyone:
        return any(entry.lower() in (peer.lower(), "any") for entry in remote)
    return _address_matches(peer, remote, networks)


def _finding(check, ok, detail, fix=None, action=None) -> dict:
    finding = {"check": check, "ok": ok, "detail": detail, "fix": fix}
    if action:
        finding["action"] = action
    return finding


def analyze_share_host(status: dict, spec: dict) -> List[dict]:
    """Check the share owner can serve the backup share to the peers.

    Arguments:
        status: from collect_share_host_status()
        spec: `share_name`, `folder`, `account` (or None), `peers` (IPs), and
            `coordinator_port` (or None).
    Returns:
        findings, `ok` False for problems, with the `action` that fixes them
        where one can be done automatically.
    """
    findings = []
    hostname = status.get("hostname") or ""
    account = spec.get("account")
    qualified = f"{hostname}\\{account}".lower() if account else None

    service = _get(status, "lanmanserver", "Status")
    findings.append(
        _finding(
            "smb server service",
            service == "Running",
            f"LanmanServer is {service}",
            "Start-Service LanmanServer",
        )
    )
    findings.append(
        _finding(
            "folder",
            bool(status.get("folder_exists")),
            f"{spec['folder']} {'exists' if status.get('folder_exists') else 'is missing'}",
            f"create {spec['folder']}",
            None if status.get("folder_exists") else "create_folder",
        )
    )
    if account:
        findings.append(
            _finding(
                "account",
                bool(status.get("account")),
                f"local account {account}"
                f" {'exists' if status.get('account') else 'is missing'}",
                "create a temporary local account with a random password",
                None if status.get("account") else "create_account",
            )
        )

    share = status.get("share") if isinstance(status.get("share"), dict) else None
    if not share or "error" in share:
        findings.append(
            _finding(
                "share",
                False,
                f"share {spec['share_name']} does not exist",
                f"New-SmbShare -Name '{spec['share_name']}' -Path '{spec['folder']}'",
                "create_share",
            )
        )
    else:
        same_path = str(share.get("Path", "")).rstrip("\\").lower() == (
            spec["folder"].rstrip("\\").lower()
        )
        findings.append(
            _finding(
                "share",
                same_path,
                f"share {share.get('Name')} is {share.get('Path')}",
                None if same_path else f"use --share-folder {share.get('Path')}",
            )
        )
        if account:
            granted = any(
                str(entry.get("AccountName", "")).lower() in (qualified, "everyone")
                and entry.get("AccessControlType") == "Allow"
                and entry.get("AccessRight") in ("Change", "Full")
                for entry in _as_list(share.get("Access"))
            )
            findings.append(
                _finding(
                    "share access",
                    granted,
                    f"{hostname}\\{account} {'has' if granted else 'lacks'} Change"
                    " on the share",
                    "Grant-SmbShareAccess ... -AccessRight Change",
                    None if granted else "grant_share_access",
                )
            )

    if account:
        acl = status.get("folder_acl")
        allowed = any(
            str(entry.get("Identity", "")).lower() == qualified
            and entry.get("Type") == "Allow"
            and (
                "modify" in str(entry.get("Rights", "")).lower()
                or "fullcontrol" in str(entry.get("Rights", "")).lower()
            )
            for entry in (_as_list(acl) if not isinstance(acl, dict) else [])
        )
        findings.append(
            _finding(
                "folder access",
                allowed,
                f"{hostname}\\{account} {'has' if allowed else 'lacks'} Modify on"
                " the folder",
                "icacls <folder> /grant <account>:(OI)(CI)M",
                None if allowed else "grant_folder_access",
            )
        )

    profiles = status.get("network_profiles")
    profiles = _as_list(profiles) if not isinstance(profiles, dict) else []
    public = [p for p in profiles if p.get("NetworkCategory") == "Public"]
    findings.append(
        _finding(
            "network profile",
            not public,
            ", ".join(
                f"{p.get('InterfaceAlias')}: {p.get('NetworkCategory')}"
                for p in profiles
            )
            or "unknown",
            " ; ".join(
                f"Set-NetConnectionProfile -InterfaceAlias '{p.get('InterfaceAlias')}'"
                " -NetworkCategory Private"
                for p in public
            )
            or None,
        )
    )

    smb2 = _get(status, "smb_server", "EnableSMB2Protocol")
    if smb2 is False:
        findings.append(
            _finding(
                "smb2",
                False,
                "SMB2/3 is disabled on the server",
                "Set-SmbServerConfiguration -EnableSMB2Protocol $true",
            )
        )

    rules = status.get("firewall_rules")
    rules = _as_list(rules) if not isinstance(rules, dict) else []
    categories = {
        str(p.get("NetworkCategory")) for p in profiles if p.get("NetworkCategory")
    }
    networks = _host_networks(status.get("host_ips"))
    for peer in spec.get("peers") or []:
        if "/" in str(peer):
            continue
        allowed = any(_rule_allows(r, 445, peer, categories, networks) for r in rules)
        findings.append(
            _finding(
                f"firewall smb {peer}",
                allowed,
                f"TCP 445 from {peer} is {'allowed' if allowed else 'not allowed'}",
                f"allow TCP 445 from {peer} only",
                None if allowed else "firewall_smb",
            )
        )
    # the coordinator port: authenticated, so open to the local subnet by default:
    if spec.get("coordinator_port"):
        port = int(spec["coordinator_port"])
        remote = spec.get("coordinator_remote") or ["LocalSubnet"]
        for label, protocol, action in (
            ("coordinator", "TCP", "firewall_coordinator"),
            ("discovery", "UDP", "firewall_discovery"),
        ):
            allowed = all(
                any(
                    _rule_allows(r, port, str(entry), categories, networks, protocol)
                    for r in rules
                )
                for entry in remote
                if "/" not in str(entry)
            )
            findings.append(
                _finding(
                    f"firewall {label}",
                    allowed,
                    f"{protocol} {port} from {', '.join(remote)} is"
                    f" {'allowed' if allowed else 'not allowed'}",
                    f"allow {protocol} {port} from {', '.join(remote)}",
                    None if allowed else action,
                )
            )
    return findings


def setup_share_owner(
    host,
    spec: dict,
    state: dict,
    run_id: str,
    confirm,
    dry_run: bool,
    hostname: str,
    output=print,
) -> dict:
    """Check the share owner and fix what's missing, each fix confirmed first.

    Everything created is recorded in `state["share"]["created"]` for
    cleanup_share_owner(). The temporary account's password is only returned,
    never stored or logged.

    Returns:
        `user` and `password` for the peers, the password None if no
        temporary account password was set.
    """
    created = state.setdefault("share", {}).setdefault("created", {})
    account = spec.get("account")
    qualified = f"{hostname}\\{account}" if account else None
    # the share and its permissions are for this account:
    grantee = qualified or ""
    password = None

    status = collect_share_host_status(host, spec, hostname)
    findings = analyze_share_host(status, spec)
    for finding in findings:
        mark = {True: "OK  ", False: "FAIL", None: "INFO"}[finding["ok"]]
        output(f"{mark} {finding['check']}: {finding['detail']}")
        if finding["ok"] is False and finding.get("fix") and not finding.get("action"):
            output(f"     fix by hand: {finding['fix']}")

    if account and status.get("account"):
        if created.get("account") != account:
            raise ShareError(
                f"local account {account} exists but was not created by this tool:"
                " choose another with --share-account, or remove it"
            )
        if confirm(f"Set a new random password for the temporary account {account}?"):
            password = new_share_password()
            if not dry_run:
                host.set_local_user_password(account, password)

    actions = {f["action"] for f in findings if f.get("action")}
    peers = spec.get("peers") or []
    for action in SHARE_FIX_ORDER:
        if action not in actions:
            continue
        if action == "firewall_smb" and not peers:
            output(f"skipping {action}: give --allow with the peer addresses")
            continue
        detail = next(f for f in findings if f.get("action") == action)
        if not confirm(f"Fix {detail['check']}: {detail['fix']}?"):
            continue
        command = None
        if action == "create_folder":
            if not dry_run:
                host.make_dirs(spec["folder"])
            created["folder"] = spec["folder"]
        elif action == "create_account":
            password = new_share_password()
            if not dry_run:
                host.create_local_user(account, password, SHARE_ACCOUNT_COMMENT)
            created["account"] = account
        elif action == "create_share":
            command = new_share_command(spec["share_name"], spec["folder"], grantee)
            created["share"] = spec["share_name"]
        elif action == "grant_share_access":
            command = grant_share_access_command(spec["share_name"], grantee)
        elif action == "grant_folder_access":
            command = grant_folder_access_command(spec["folder"], grantee)
        elif action == "firewall_smb":
            command = firewall_rule_command(run_id, 445, peers, "SMB")
            created["firewall_group"] = firewall_group(run_id)
        elif action in ("firewall_coordinator", "firewall_discovery"):
            command = firewall_rule_command(
                run_id,
                spec["coordinator_port"],
                spec.get("coordinator_remote") or ["LocalSubnet"],
                "coordinator" if action == "firewall_coordinator" else "discovery",
                "TCP" if action == "firewall_coordinator" else "UDP",
            )
            created["firewall_group"] = firewall_group(run_id)
        if command:
            if dry_run:
                output("DRY RUN, would run: " + " ".join(command))
            else:
                host.run(command)
    return {"user": qualified, "password": password}


def cleanup_share_owner(
    host, state: dict, confirm, dry_run: bool, output=print
) -> None:
    """Remove what setup_share_owner() created: firewall rules, share, account.

    The folder and the backups in it are never removed.
    """
    created = state.setdefault("share", {}).setdefault("created", {})
    commands = []
    if created.get("firewall_group"):
        commands.append(
            (
                "firewall_group",
                _powershell(
                    f"Remove-NetFirewallRule -Group {_ps_quote(created['firewall_group'])}"
                ),
            )
        )
    if created.get("share") and confirm(
        f"Remove the share {created['share']}? The folder and backups are kept."
    ):
        commands.append(
            (
                "share",
                _powershell(
                    f"Remove-SmbShare -Name {_ps_quote(_check_share_name(created['share']))}"
                    " -Force"
                ),
            )
        )
    for key, command in commands:
        if dry_run:
            output("DRY RUN, would run: " + " ".join(command))
        else:
            host.run(command)
            created.pop(key)
    account = created.get("account")
    if account and SAFE_ACCOUNT_PATTERN.match(account):
        if dry_run:
            output(f"DRY RUN, would remove the local account {account}")
        else:
            host.delete_local_user(account)
            created.pop("account")
    if created.get("folder"):
        output(f"kept {created['folder']} and the backups in it")
        if not dry_run:
            created.pop("folder")


def _win_error_code(err: Exception) -> Optional[int]:
    code = getattr(err, "winerror", None)
    if isinstance(code, int):
        return code
    if err.args and isinstance(err.args[0], int):
        return err.args[0]
    return None


def _existing_connections(host, server: str) -> List[str]:
    output = host.run(["net.exe", "use"]) or ""
    prefix = f"\\\\{server}\\".lower()
    return [
        token
        for line in output.splitlines()
        for token in line.split()
        if token.lower().startswith(prefix)
    ]


def connect_replacing_stale(host, share_root: str, user: str, password: str) -> bool:
    """Connect to the share, replacing this computer's old connection to that same
    share, like one made with the password before the share owner restarted.

    Returns whether an old connection was replaced. Connections to other shares
    on that server are left alone, they may be the person's own.
    """
    try:
        host.connect_share(share_root, user, password)
        return False
    except Exception as err:  # pylint: disable=broad-exception-caught
        if _win_error_code(err) != 1219:
            raise
        server = share_root.lstrip("\\").split("\\", 1)[0]
        existing = [
            unc.rstrip("\\").lower() for unc in _existing_connections(host, server)
        ]
        if not existing or any(
            unc != share_root.rstrip("\\").lower() for unc in existing
        ):
            raise
        logging.info(
            "replacing the old connection to %s, from a previous password", share_root
        )
        host.disconnect_share(share_root)
        host.connect_share(share_root, user, password)
        return True


def diagnose_share_access(
    host, unc: str, user: Optional[str], password: Optional[str], sql_server=None
) -> List[dict]:
    """Troubleshoot using a share from this computer, step by step.

    Stops at the first check the rest depend on. A connection made here is
    removed again afterwards.
    """
    findings: List[dict] = []
    root = unc_share_root(unc)
    if not root:
        return [
            _finding("unc", False, f"{unc} is not a UNC path", r"use \\server\share")
        ]
    server, share = root[2:].split("\\", 1)
    domain = (user or "COMPUTERNAME\\user").split("\\")[0]

    error = host.tcp_connect(server, 445)
    findings.append(
        _finding(
            "tcp 445",
            error is None,
            f"{server} port 445 is {'reachable' if error is None else 'not reachable: ' + str(error)}",
            (
                None
                if error is None
                else "check the share owner's firewall allows TCP 445 from this computer"
                " (New-NetFirewallRule ... -LocalPort 445 -RemoteAddress <this IP>),"
                " and its network profile is not Public"
            ),
        )
    )
    if error is not None:
        return findings

    existing = _probe(_existing_connections, host, server)
    if isinstance(existing, list):
        findings.append(
            _finding(
                "existing connections",
                None,
                ", ".join(existing) if existing else f"none to {server}",
                (
                    (
                        f"connecting with other credentials fails with error 1219, remove"
                        f" them first: net use \\\\{server}\\{share} /delete"
                    )
                    if existing
                    else None
                ),
            )
        )

    connected = False
    if user:
        try:
            replaced = connect_replacing_stale(host, root, user, password or "")
            connected = True
            findings.append(
                _finding(
                    "connect",
                    True,
                    f"connected as {user}"
                    + (
                        ", replaced this computer's old connection to the share"
                        if replaced
                        else ""
                    ),
                )
            )
        except Exception as err:  # pylint: disable=broad-exception-caught
            code = _win_error_code(err)
            cause, fix = NET_ERRORS.get(
                code if code is not None else -1,
                (
                    f"Windows error {code}: {err}",
                    "search for the error code, and"
                    " check the share owner's Security event log (event 4625)",
                ),
            )
            names = {"server": server, "share": share, "domain": domain}
            findings.append(
                _finding(
                    "connect",
                    False,
                    f"error {code}: {cause.format(**names)}",
                    fix.format(**names),
                )
            )
            return findings
    else:
        findings.append(
            _finding("connect", None, "no user given, using this session's access")
        )

    try:
        try:
            host.write_probe(unc)
            findings.append(_finding("write", True, f"{unc} is writable"))
        except Exception as err:  # pylint: disable=broad-exception-caught
            # NOTE: carry on, SQL Server writes with its own account, not this one:
            findings.append(
                _finding(
                    "write",
                    False,
                    f"can't write to {unc}: {err}",
                    "on the share owner give the account Change on the share and"
                    " Modify in the folder's NTFS permissions",
                )
            )

        free = _probe(host.disk_free, unc)
        if isinstance(free, int):
            findings.append(
                _finding(
                    "free space", None, f"{free / 1024**3:.0f} GB free on the share"
                )
            )
        client = _probe(host.powershell_json, PS_SMB_CLIENT_CONFIG)
        if isinstance(client, dict) and "error" not in client:
            findings.append(
                _finding(
                    "smb client",
                    None,
                    ", ".join(f"{k} {v}" for k, v in client.items()),
                )
            )
        if sql_server:
            mode = choose_backup_mode(host, sql_server, unc)
            findings.append(
                _finding(
                    "sql server access",
                    True if mode == "direct" else None,
                    (
                        "SQL Server can write backups to the share directly"
                        if mode == "direct"
                        else "SQL Server's service account can't write to the share,"
                        " backups will be staged locally and copied (expected with"
                        " NETWORKSERVICE on a workgroup server)"
                    ),
                )
            )
    finally:
        if connected:
            with contextlib.suppress(Exception):
                host.disconnect_share(root)
    return findings


def summarize_findings(findings: List[dict]) -> dict:
    """The overall result of a list of findings."""
    return {
        "ok": all(finding["ok"] is not False for finding in findings),
        "findings": findings,
    }


def format_findings(name: str, result: dict) -> List[str]:
    """Lines to show for one node's result."""
    problems = [f for f in result["findings"] if f["ok"] is False]
    lines = [f"{name}: {'OK' if result['ok'] else f'{len(problems)} problem(s)'}"]
    for finding in result["findings"]:
        mark = {True: "ok", False: "FAIL", None: "info"}[finding["ok"]]
        lines.append(f"  [{mark}] {finding['check']}: {finding['detail']}")
        if finding["ok"] is False and finding.get("fix"):
            lines.append(f"         fix: {finding['fix']}")
    return lines


# ---------------------------------------------------------------- node channel
#
# Encrypted, mutually authenticated connections between share session nodes.
#
# Trust comes from a shared secret: a 6 digit pairing code the coordinator
# shows and the other nodes ask for, or BIGFIX_UPGRADE_PSK set on every node,
# or both. The masthead serial is mixed in, so nodes of different deployments
# never connect.
#
# That secret only authenticates a SPAKE2 exchange (a password authenticated
# Diffie-Hellman), which negotiates a fresh key for each connection:
# - an eavesdropper learns nothing, and can't test guesses of the code offline
# - an attacker gets one guess per connection, the coordinator stops after a
#   few wrong codes
# - recorded traffic stays safe even if the code or PSK leaks later
# Both sides then confirm the key with an HMAC over the whole handshake.
#
# Messages are JSON, encrypted with AES-GCM, with a key per direction and
# strictly increasing counters: no tampering, replay, reordering or reflection.
#
# NOTE: `cryptography` and `spake2` are imported only when used, so reports
# and the walkthrough work without them. spake2 does its group arithmetic in
# pure Python, so it isn't constant time, acceptable for a short LAN session.

PROTOCOL = "bigfix-upgrade-v2"
PSK_ENV_VAR = "BIGFIX_UPGRADE_PSK"
DEFAULT_PORT = 52390
PAIRING_CODE_DIGITS = 6

MASTHEAD_SERIAL_PATTERN = re.compile(
    rb"^X-Fixlet-Site-Serial-Number:\s*(\d+)\s*$", re.MULTILINE | re.IGNORECASE
)
MASTHEAD_GATHER_URL_PATTERN = re.compile(
    rb"^X-Fixlet-Site-Gather-URL:\s*(\S+)\s*$", re.MULTILINE | re.IGNORECASE
)
# the headers are at the start, the rest is certificates and a signature:
MASTHEAD_HEADER_BYTES = 64 * 1024

MAX_FRAME_BYTES = 16 * 1024 * 1024
HANDSHAKE_TIMEOUT = 15
FRAME_HEADER = struct.Struct(">I")
COUNTER = struct.Struct(">Q")


def _hkdf(material: bytes, salt: bytes, info: bytes) -> bytes:
    """HKDF-SHA256 to 32 bytes."""
    # NOTE: imported here, only share sessions need `cryptography`:
    # pylint: disable=import-outside-toplevel
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(
        material
    )


class HandshakeError(Exception):
    """The other node could not be authenticated."""


class DifferentDeployment(HandshakeError):
    """The other side is for another masthead serial, which it names."""

    def __init__(self, message: str, peer_serial: Optional[str] = None):
        super().__init__(message)
        self.peer_serial = peer_serial


class WrongCode(HandshakeError):
    """The other node has a different pairing code or PSK."""


class NotAllowed(HandshakeError):
    """The coordinator refuses this computer's address: not in its --allow."""


class ChannelError(Exception):
    """A frame was invalid: tampered with, replayed, or too large."""


# ---------------------------------------------------------------- secrets


def _masthead_headers(path: str) -> Optional[bytes]:
    try:
        with open(path, "rb") as masthead:
            return masthead.read(MASTHEAD_HEADER_BYTES)
    except OSError as err:
        logging.debug("can't read masthead %s: %s", path, err)
        return None


def read_masthead_serial(path: str) -> Optional[str]:
    """Read the site serial number from a masthead's headers, None if not found.

    Clients keep theirs in `<BES Client folder>\\ActionSite.afxm`.
    """
    match = MASTHEAD_SERIAL_PATTERN.search(_masthead_headers(path) or b"")
    return match.group(1).decode() if match else None


def read_masthead_gather_host(path: str) -> Optional[str]:
    """The root server's host name, from the masthead's gather URL."""
    match = MASTHEAD_GATHER_URL_PATTERN.search(_masthead_headers(path) or b"")
    if not match:
        return None
    return urllib.parse.urlsplit(match.group(1).decode()).hostname


def load_psk(
    environ: Mapping[str, str], psk_file: Optional[str] = None
) -> Tuple[Optional[bytes], str]:
    """Get the preshared key and where it came from: env, file, or none."""
    if environ.get(PSK_ENV_VAR):
        return environ[PSK_ENV_VAR].encode(), "env"
    if psk_file:
        with open(psk_file, encoding="utf-8") as key_file:
            return key_file.read().strip().encode(), "file"
    return None, "none"


def code_required(psk_source: str) -> bool:
    """With no PSK, the nodes trust each other through a pairing code."""
    return psk_source == "none"


def _normalise_pairing_code(code: str) -> bytes:
    return re.sub(r"[\s-]", "", code).upper().encode()


def derive_password(
    psk: Optional[bytes], serial: str, pairing_code: Optional[str] = None
) -> bytes:
    """The SPAKE2 password, from the PSK and/or pairing code, and the serial.

    Never used as a key: SPAKE2 negotiates the keys, this only authenticates it.
    """
    material = b""
    if psk:
        material += b"psk:" + psk
    if pairing_code:
        material += b"\x00code:" + _normalise_pairing_code(pairing_code)
    if not material:
        raise ValueError(f"a pairing code or {PSK_ENV_VAR} is needed")
    return _hkdf(
        material,
        salt=f"masthead-serial:{serial}".encode(),
        info=f"{PROTOCOL} password".encode(),
    )


def generate_pairing_code() -> str:
    """A random 6 digit code for one session, like `042917`."""
    return f"{secrets.randbelow(10**PAIRING_CODE_DIGITS):0{PAIRING_CODE_DIGITS}d}"


def peer_allowed(ip: str, allow: List[str]) -> bool:
    """Check a peer address against --allow addresses and networks, empty allows
    all.
    """
    if not allow:
        return True
    address = ipaddress.ip_address(ip)
    # NOTE: raises ValueError on a bad entry, a typo must not allow everyone:
    networks = [ipaddress.ip_network(entry, strict=False) for entry in allow]
    return any(address in network for network in networks)


# ---------------------------------------------------------------- framing


async def _read_frame(reader: asyncio.StreamReader) -> bytes:
    (length,) = FRAME_HEADER.unpack(await reader.readexactly(FRAME_HEADER.size))
    if length > MAX_FRAME_BYTES:
        raise ChannelError(f"frame of {length} bytes is too large")
    return await reader.readexactly(length)


def _frame(payload: bytes) -> bytes:
    if len(payload) > MAX_FRAME_BYTES:
        raise ChannelError(f"frame of {len(payload)} bytes is too large")
    return FRAME_HEADER.pack(len(payload)) + payload


class SecureChannel:
    """An authenticated, encrypted connection to one other node.

    `seal` and `open` do the cryptography on frames without the length header,
    `send` and `recv` add the socket.
    """

    def __init__(self, reader, writer, send_key, recv_key, send_label, recv_label):
        self.reader = reader
        self.writer = writer
        self.send_key = send_key
        self.recv_key = recv_key
        # pylint: disable=import-outside-toplevel
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        self._send_aead = AESGCM(send_key)
        self._recv_aead = AESGCM(recv_key)
        self.send_label = send_label.encode()
        self.recv_label = recv_label.encode()
        self._send_counter = 0
        self._recv_counter = 0
        self.peer_hello: dict = {}

    def seal(self, message: Any) -> bytes:
        """Encrypt one message: counter, then AES-GCM ciphertext."""
        counter = self._send_counter
        self._send_counter += 1
        nonce = b"\x00" * 4 + COUNTER.pack(counter)
        plaintext = json.dumps(message).encode()
        return COUNTER.pack(counter) + self._send_aead.encrypt(
            nonce, plaintext, self.send_label
        )

    def open(self, frame: bytes) -> Any:
        """Decrypt one message, rejecting anything out of sequence or altered."""
        if len(frame) < COUNTER.size:
            raise ChannelError("frame is too short")
        (counter,) = COUNTER.unpack(frame[: COUNTER.size])
        if counter != self._recv_counter:
            raise ChannelError(
                f"frame {counter} is replayed or out of order,"
                f" expected {self._recv_counter}"
            )
        nonce = b"\x00" * 4 + COUNTER.pack(counter)
        # pylint: disable=import-outside-toplevel
        from cryptography.exceptions import InvalidTag

        try:
            plaintext = self._recv_aead.decrypt(
                nonce, frame[COUNTER.size :], self.recv_label
            )
        except InvalidTag as err:
            raise ChannelError("frame was tampered with, or has the wrong key") from err
        self._recv_counter += 1
        return json.loads(plaintext)

    async def send(self, message: Any) -> None:
        """Send one message."""
        self.writer.write(_frame(self.seal(message)))
        await self.writer.drain()

    async def recv(self) -> Any:
        """Receive one message, raising asyncio.IncompleteReadError on disconnect."""
        return self.open(await _read_frame(self.reader))

    def close(self) -> None:
        """Close the connection."""
        if self.writer is not None:
            self.writer.close()


# ---------------------------------------------------------------- handshake


@functools.lru_cache(maxsize=None)
def script_fingerprint(path: Optional[str] = None) -> str:
    """A short SHA-256 of this script's code, the same whatever its line endings,
    so nodes can tell they run the same code without anyone bumping a version.
    """
    with open(path or os.path.abspath(__file__), "rb") as source:
        code = source.read().replace(b"\r\n", b"\n")
    return hashlib.sha256(code).hexdigest()[:12]


def peer_script(hello: dict) -> dict:
    """The script version and fingerprint the other side said it runs."""
    given = hello.get("script")
    script: dict = given if isinstance(given, dict) else {}
    return {
        "version": clean_log_text(script.get("version", "?"), 20),
        "fingerprint": clean_log_text(script.get("fingerprint", "?"), 12),
    }


def make_hello(
    node_id: str, roles: List[str], serial: str, resume_id: Optional[str] = None
) -> dict:
    """The first, unencrypted message from each side.

    The whole hello is bound into the key exchange, so it can't be altered. A
    node reconnecting after a reboot names its resume token by id, never the
    token's secret.
    """
    hello = {
        "protocol": PROTOCOL,
        "node_id": node_id,
        "roles": roles,
        "serial": serial,
        "nonce": secrets.token_hex(32),
        "script": {"version": __version__, "fingerprint": script_fingerprint()},
    }
    if resume_id:
        hello["resume_id"] = resume_id
    return hello


def derive_resume_password(secret: bytes, serial: str) -> bytes:
    """The SPAKE2 password for a node resuming with its token, in place of the
    pairing code.

    Like the code, it only authenticates the key exchange.
    """
    return _hkdf(
        b"resume:" + secret,
        salt=f"masthead-serial:{serial}".encode(),
        info=f"{PROTOCOL} resume password".encode(),
    )


def _confirmation(key: bytes, side: str, id_a: bytes, id_b: bytes) -> bytes:
    """Proves this side negotiated the same key, over the whole handshake."""
    return hmac.new(
        key, b"confirm|" + side.encode() + id_a + id_b, hashlib.sha256
    ).digest()


def _session_key(key: bytes, client_nonce: str, server_nonce: str, label: str) -> bytes:
    return _hkdf(
        key,
        salt=bytes.fromhex(client_nonce) + bytes.fromhex(server_nonce),
        info=f"{PROTOCOL} {label}".encode(),
    )


def _check_peer_hello(peer: dict, own: dict) -> None:
    if isinstance(peer, dict) and peer.get("type") == "refused":
        # only said before any key exchange, it changes nothing but the message:
        address = clean_log_text(peer.get("address", "this computer's address"), 64)
        raise NotAllowed(
            f"the coordinator refuses this computer's address {address}: on the"
            f" coordinator, type allow {address}"
        )
    if not isinstance(peer, dict) or peer.get("protocol") != PROTOCOL:
        protocol = peer.get("protocol") if isinstance(peer, dict) else peer
        raise HandshakeError(
            f"the other node speaks {protocol!r}, not {PROTOCOL}:"
            " use the same version of the script on both"
        )
    if not re.fullmatch(r"[0-9a-f]{64}", str(peer.get("nonce"))):
        raise HandshakeError("the other node sent an invalid hello")
    if str(peer.get("serial")) != str(own["serial"]):
        raise DifferentDeployment(
            "the other node is for a different BigFix deployment: masthead serial"
            f" {peer.get('serial')}, this node has {own['serial']}",
            str(peer.get("serial")) if peer.get("serial") else None,
        )


async def _read(reader) -> bytes:
    return await asyncio.wait_for(_read_frame(reader), HANDSHAKE_TIMEOUT)


PasswordSource = Any  # bytes, or a function of the other side's hello
HelloSource = Any  # a hello, or on the server a function of the client's hello


async def _handshake(
    reader, writer, password: PasswordSource, hello: HelloSource, side: str
) -> SecureChannel:
    """Exchange hellos, then SPAKE2 and key confirmation.

    The client's hello goes first, so the server can answer it, like accepting
    a resume token. Either side can pick its password from the other's hello.
    """
    # pylint: disable=too-many-locals
    try:
        if side == "client":
            own_bytes = json.dumps(hello).encode()
            writer.write(_frame(own_bytes))
            await writer.drain()
            peer_bytes = await _read(reader)
            peer = json.loads(peer_bytes)
        else:
            peer_bytes = await _read(reader)
            peer = json.loads(peer_bytes)
            if callable(hello):
                hello = hello(peer) if isinstance(peer, dict) else hello({})
            own_bytes = json.dumps(hello).encode()
            writer.write(_frame(own_bytes))
            await writer.drain()
        _check_peer_hello(peer, hello)
        if callable(password):
            password = password(peer)

        # both hellos are the SPAKE2 identities, so neither can be altered:
        client_bytes, server_bytes = (
            (own_bytes, peer_bytes) if side == "client" else (peer_bytes, own_bytes)
        )
        id_a = b"client:" + hashlib.sha256(client_bytes).digest()
        id_b = b"server:" + hashlib.sha256(server_bytes).digest()
        # pylint: disable=import-outside-toplevel
        import spake2  # type: ignore[import-untyped]

        pake_class = spake2.SPAKE2_A if side == "client" else spake2.SPAKE2_B
        pake = pake_class(password, idA=id_a, idB=id_b)
        writer.write(_frame(pake.start()))
        await writer.drain()
        peer_message = await _read(reader)
        try:
            shared = pake.finish(peer_message)
        except Exception as err:  # pylint: disable=broad-exception-caught
            raise HandshakeError(f"invalid key exchange message: {err}") from err

        other = "server" if side == "client" else "client"
        writer.write(_frame(_confirmation(shared, side, id_a, id_b)))
        await writer.drain()
        peer_confirmation = await _read(reader)
    except (asyncio.IncompleteReadError, ConnectionError) as err:
        raise HandshakeError(
            "the other node closed the connection during the handshake,"
            " it probably rejected this node's hello or code"
        ) from err
    except asyncio.TimeoutError as err:
        raise HandshakeError("the other node did not answer the handshake") from err
    except (ValueError, UnicodeDecodeError) as err:
        raise HandshakeError(
            f"the other node sent an invalid handshake: {err}"
        ) from err

    if not hmac.compare_digest(
        peer_confirmation, _confirmation(shared, other, id_a, id_b)
    ):
        raise WrongCode(
            "wrong pairing code: the other node has a different code (or"
            f" {PSK_ENV_VAR}), check they match"
        )

    client_hello = json.loads(client_bytes)
    server_hello = json.loads(server_bytes)
    nonces = (client_hello["nonce"], server_hello["nonce"])
    to_server = _session_key(shared, *nonces, "c2s")
    to_client = _session_key(shared, *nonces, "s2c")
    if side == "client":
        channel = SecureChannel(reader, writer, to_server, to_client, "c2s", "s2c")
    else:
        channel = SecureChannel(reader, writer, to_client, to_server, "s2c", "c2s")
    channel.peer_hello = peer
    return channel


async def open_channel(
    host: str, port: int, password: PasswordSource, hello: dict
) -> Tuple[SecureChannel, dict]:
    """Connect to the coordinator, and negotiate an authenticated key."""
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(host, port), HANDSHAKE_TIMEOUT
    )
    try:
        channel = await _handshake(reader, writer, password, hello, "client")
    except Exception:
        writer.close()
        raise
    return channel, channel.peer_hello


async def accept_channel(
    reader, writer, password: PasswordSource, hello: HelloSource
) -> Tuple[SecureChannel, dict]:
    """Negotiate an authenticated key with a node that connected."""
    try:
        channel = await _handshake(reader, writer, password, hello, "server")
    except Exception:
        writer.close()
        raise
    return channel, channel.peer_hello


# ---------------------------------------------------------------- discovery


class _DiscoveryResponder(asyncio.DatagramProtocol):
    """Answers nodes looking for the coordinator of this deployment."""

    def __init__(self, serial: str, tcp_port: int):
        self.serial = serial
        self.tcp_port = tcp_port
        self.transport = None

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        message = _parse_discovery(data)
        if message.get("type") != "discover" or message.get("serial") != self.serial:
            return
        reply = {
            "protocol": PROTOCOL,
            "type": "coordinator",
            "serial": self.serial,
            "port": self.tcp_port,
        }
        self.transport.sendto(json.dumps(reply).encode(), addr)


def _parse_discovery(data: bytes) -> dict:
    """A discovery datagram, or {} if it isn't one.

    Never trusted beyond an address.
    """
    if len(data) > 4096:
        return {}
    try:
        message = json.loads(data)
    except ValueError:
        return {}
    if not isinstance(message, dict) or message.get("protocol") != PROTOCOL:
        return {}
    message["serial"] = str(message.get("serial"))
    return message


async def serve_discovery(
    serial: str, tcp_port: int, host: str = "0.0.0.0", port: int = DEFAULT_PORT
):
    """Answer UDP discovery broadcasts, returning the transport to close."""
    transport, _protocol = await asyncio.get_running_loop().create_datagram_endpoint(
        lambda: _DiscoveryResponder(serial, tcp_port), local_addr=(host, port)
    )
    return transport


async def discover_coordinator(
    serial: str,
    port: int = DEFAULT_PORT,
    targets: Tuple[str, ...] = ("255.255.255.255",),
    timeout: float = 3,
) -> Optional[Tuple[str, int]]:
    """Find the coordinator for this masthead serial by UDP broadcast.

    The answer only gives an address: connecting still authenticates it.
    """
    loop = asyncio.get_running_loop()
    found: asyncio.Future = loop.create_future()

    class Listener(asyncio.DatagramProtocol):
        """Takes the first valid answer."""

        def datagram_received(self, data, addr):
            message = _parse_discovery(data)
            if (
                message.get("type") == "coordinator"
                and message.get("serial") == serial
                and not found.done()
            ):
                with contextlib.suppress(TypeError, ValueError):
                    found.set_result((addr[0], int(message["port"])))

    transport, _protocol = await loop.create_datagram_endpoint(
        Listener, local_addr=("0.0.0.0", 0), allow_broadcast=True
    )
    payload = json.dumps({"protocol": PROTOCOL, "type": "discover", "serial": serial})
    try:
        deadline = loop.time() + timeout
        while loop.time() < deadline:
            for target in targets:
                with contextlib.suppress(OSError):
                    transport.sendto(payload.encode(), (target, port))
            try:
                return await asyncio.wait_for(
                    asyncio.shield(found), min(0.5, max(0.01, deadline - loop.time()))
                )
            except asyncio.TimeoutError:
                continue
        return None
    finally:
        transport.close()


def default_node_id() -> str:
    """This node's name in messages: its hostname."""
    return os.environ.get("COMPUTERNAME") or os.uname().nodename


# ---------------------------------------------------------------- share session: discovery

PS_HYPERV_HOST = (
    "[bool](Get-Service vmms -ErrorAction SilentlyContinue) | ConvertTo-Json -Compress"
)
PS_HYPERV_VMS = (
    "@(Get-VM | ForEach-Object { $vm = $_; [pscustomobject]@{"
    ' Name = $vm.Name; Id = "$($vm.Id)"; State = "$($vm.State)";'
    " Generation = $vm.Generation; Version = $vm.Version;"
    ' CheckpointType = "$($vm.CheckpointType)";'
    " Checkpoints = @(Get-VMSnapshot -VM $vm | ForEach-Object { $_.Name });"
    ' Heartbeat = "$($vm.Heartbeat)"; Path = $vm.Path;'
    " IPAddresses = @($vm | Get-VMNetworkAdapter | ForEach-Object"
    " { $_.IPAddresses });"
    " SwitchNames = @($vm | Get-VMNetworkAdapter | ForEach-Object"
    " { $_.SwitchName });"
    # each disk with its chain of parents, a checkpoint's .avhdx up to the .vhdx:
    " Disks = @($vm | Get-VMHardDiskDrive | ForEach-Object { $p = $_.Path;"
    " $chain = @(); while ($p) { $chain += [pscustomobject]@{ Path = $p;"
    " Bytes = (Get-Item -LiteralPath $p -ErrorAction SilentlyContinue).Length };"
    " $p = (Get-VHD -Path $p -ErrorAction SilentlyContinue).ParentPath };"
    " [pscustomobject]@{ Path = $_.Path; Bytes = $chain[0].Bytes;"
    " Chain = $chain } }) } })"
    " | ConvertTo-Json -Compress -Depth 5"
)
PS_HYPERV_SWITCHES = (
    "@(Get-VMSwitch | Select-Object Name, SwitchType,"
    " NetAdapterInterfaceDescription) | ConvertTo-Json -Compress"
)
PS_LOCAL_SHARES = (
    "@(Get-SmbShare | Select-Object Name, Path, Special) | ConvertTo-Json -Compress"
)
PS_HOST_IPS = (
    "@(Get-NetIPAddress -AddressFamily IPv4 | Select-Object IPAddress,"
    " PrefixLength, InterfaceAlias) | ConvertTo-Json -Compress"
)
DEFAULT_SHARE_NAME = "bigfix_upgrade_backup"
# wrong pairing codes before the coordinator stops accepting nodes, each is
# one guess out of a million:
MAX_WRONG_CODES = 5
# a resume token lets a node that rebooted rejoin without the code, until the
# session ends or this long after it was issued:
RESUME_TOKEN_SECONDS = 24 * 60 * 60
SESSION_COMMANDS = (
    "status, retry, state <node>, diag <node> [check], report <node>,"
    " dryrun <node>, backup_bigfix, suggest <node> <command>, and typed at a"
    " node:"
    " walkthrough, localcmd <command>, send <file>,"
    " log <node> [lines],"
    " halt [reason], continue, answer <choice>, revoke <node>, end,"
    " and on the coordinator: allow <address>"
)


class NeedCode(HandshakeError):
    """The node has no code, or its resume token wasn't accepted."""


def _local_shares(host) -> List[dict]:
    """This computer's own shares, not the special ones like C$ or IPC$."""
    shares = _probe(host.powershell_json, PS_LOCAL_SHARES)
    return [
        share
        for share in (_as_list(shares) if not isinstance(shares, dict) else [])
        if isinstance(share, dict)
        and not share.get("Special")
        and not str(share.get("Name", "")).endswith("$")
    ]


def _default_share_folder(host, name: str) -> str:
    """A folder for a new share, on the fixed drive with the most free space."""
    disks = _probe(lambda: _as_list(host.powershell_json(PS_DISKS)))
    disks = [d for d in disks if isinstance(d, dict)] if isinstance(disks, list) else []
    drive = (
        max(disks, key=lambda d: d.get("FreeSpace") or 0)["DeviceID"] if disks else "C:"
    )
    return f"{drive}\\{name}"


def choose_backup_share(host, ask, output=print) -> dict:
    """Pick the backup share on this computer: an existing one, or a new one.

    Enter at each question takes the default.
    """
    shares = _local_shares(host)
    if len(shares) == 1:
        share = shares[0]
        if (
            ask(
                f"Use the share {share['Name']} ({share['Path']}) for the backups?",
                ["yes", "no"],
                "yes",
            )
            == "yes"
        ):
            return {"share_name": share["Name"], "folder": share["Path"]}
    elif shares:
        for number, share in enumerate(shares, start=1):
            output(f"  {number}) {share['Name']} ({share['Path']})")
        answer = ask(
            "Which share for the backups? A number, or new",
            [str(n) for n in range(1, len(shares) + 1)] + ["new"],
            "1",
        )
        if answer != "new":
            share = shares[int(answer) - 1]
            return {"share_name": share["Name"], "folder": share["Path"]}
    folder = _default_share_folder(host, DEFAULT_SHARE_NAME)
    if (
        ask(f"Create the share {DEFAULT_SHARE_NAME} at {folder}?", ["yes", "no"], "yes")
        != "yes"
    ):
        raise SystemExit("no backup share: give --share-unc, or --share-folder")
    return {"share_name": DEFAULT_SHARE_NAME, "folder": folder}


def choose_host_ip(host_ips: Any, target: Optional[str] = None) -> Optional[str]:
    """This computer's IPv4 address that others reach: the one facing `target`."""
    candidates = []
    for entry in _as_list(host_ips) if not isinstance(host_ips, dict) else []:
        with contextlib.suppress(ValueError, KeyError, TypeError):
            interface = ipaddress.ip_interface(
                f"{entry['IPAddress']}/{entry['PrefixLength']}"
            )
            if not (interface.ip.is_loopback or interface.ip.is_link_local):
                candidates.append(interface)
    if target:
        with contextlib.suppress(ValueError):
            address = ipaddress.ip_address(target)
            for interface in candidates:
                if address in interface.network:
                    return str(interface.ip)
    return str(candidates[0].ip) if candidates else None


def _resolve(name: str) -> Optional[str]:
    try:
        return socket.gethostbyname(name)
    except OSError:
        return None


def discover_root_ip(masthead_paths: List[str], resolver=_resolve) -> Optional[str]:
    """The root server's address, from the host in the local masthead gather URL."""
    for path in masthead_paths:
        name = read_masthead_gather_host(path)
        if name:
            with contextlib.suppress(ValueError):
                return str(ipaddress.ip_address(name))
            return resolver(name)
    return None


def plan_share(
    host,
    share_unc: Optional[str],
    root_ip: Optional[str],
    host_ips: Any,
    hostname: str,
    ask,
    share_folder: Optional[str] = None,
) -> dict:
    """Work out the backup share: its UNC path, and its folder if it is local.

    With no --share-unc, a share on this computer is picked or created, and
    its UNC path uses this computer's address facing the root server.
    """
    if share_unc:
        root = unc_share_root(share_unc)
        if not root:
            raise SystemExit(f"--share-unc {share_unc} is not a UNC path")
        server, name = root[2:].split("\\", 1)
        own = {hostname.lower(), "localhost", "."} | {
            str(e.get("IPAddress")) for e in _as_list(host_ips) if isinstance(e, dict)
        }
        if server.lower() not in own and server not in own:
            # on another server, only checked from here:
            return {"unc": share_unc, "share_name": name, "folder": None}
        existing = {s["Name"].lower(): s["Path"] for s in _local_shares(host)}
        folder = (
            share_folder
            or existing.get(name.lower())
            or _default_share_folder(host, name)
        )
        return {"unc": share_unc, "share_name": name, "folder": folder}

    if share_folder:
        choice = {"share_name": DEFAULT_SHARE_NAME, "folder": share_folder}
    else:
        choice = choose_backup_share(host, ask)
    address = choose_host_ip(host_ips, root_ip) or hostname
    return {
        "unc": f"\\\\{address}\\{choice['share_name']}",
        "share_name": choice["share_name"],
        "folder": choice["folder"],
    }


def decide_pairing_code(given: Optional[str], psk_source: str) -> Optional[str]:
    """The pairing code: the one given, or a new one when there's no PSK.

    Without BIGFIX_UPGRADE_PSK, the code is what the nodes trust each other by.
    """
    if given:
        return given
    return generate_pairing_code() if code_required(psk_source) else None


def slide_session_code(state: dict, now: Optional[float] = None) -> None:
    """Give the saved pairing code a fresh RESUME_TOKEN_SECONDS, on activity."""
    session = state.get("session")
    if isinstance(session, dict) and session.get("pairing_code"):
        session["expires"] = (
            time.time() if now is None else now
        ) + RESUME_TOKEN_SECONDS


def session_pairing_code(
    state: dict, given: Optional[str], psk_source: str, now: float
) -> Optional[str]:
    """The coordinator's pairing code, the same across its restarts until the
    session ends or RESUME_TOKEN_SECONDS pass.

    A given code isn't saved.
    """
    if given or not code_required(psk_source):
        return decide_pairing_code(given, psk_source)
    session = state.get("session") or {}
    if session.get("pairing_code") and now < float(session.get("expires", 0)):
        return str(session["pairing_code"])
    code = generate_pairing_code()
    state["session"] = {"pairing_code": code, "expires": now + RESUME_TOKEN_SECONDS}
    return code


def end_session_state(state: dict) -> None:
    """Drop a finished session's code and resume tokens from the state."""
    for key in [k for k in state if k == "session" or k.startswith("session_")]:
        del state[key]


async def find_coordinator(explicit, serial: str, discover) -> tuple:
    """The coordinator's address: --coordinator, or found by broadcast."""
    if explicit:
        return _parse_address(explicit, DEFAULT_PORT)
    found = await discover(serial)
    if found:
        return found
    raise SystemExit(
        "could not find the coordinator on this subnet, give --coordinator"
        " host:port (check it's running, and its firewall allows UDP discovery)"
    )


# ---------------------------------------------------------------- session logs

# a longer message from a node is cut, so no node can fill the disk quickly:
LOG_MESSAGE_MAX = 4000
# lines a node keeps to send once it's connected again, and a catch up's limit:
LOG_BUFFER_MAX = 5000
LOG_REPLAY_MAX = 2000
DEFAULT_LOG_DIR = "bigfix_upgrade_logs"
WINDOWS_RESERVED_NAMES = {"con", "prn", "aux", "nul"} | {
    f"{kind}{n}" for kind in ("com", "lpt") for n in range(1, 10)
}
_CONTROL_CHARACTERS = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def clean_log_text(text: Any, limit: int = LOG_MESSAGE_MAX) -> str:
    """Log text from another node, safe to print and keep: no control characters,
    like terminal escapes or new lines that could forge a log line, and cut.
    """
    text = re.sub(r"[\r\n\t]+", " ", str(text))
    return _CONTROL_CHARACTERS.sub("", text).strip()[:limit]


# a suggested command can be long, just under Windows' command line limit:
SUGGEST_MAX = 32000


def clean_suggestion(command: Any) -> str:
    """A suggested command as it will be shown: nothing hidden by control
    characters or new lines, and cut at SUGGEST_MAX.
    """
    return clean_log_text(command, SUGGEST_MAX)


def safe_node_filename(name: str) -> str:
    """A file name for a node's log, which can't leave the log folder."""
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", name).strip(".")[:64] or "node"
    if safe.lower().split(".")[0] in WINDOWS_RESERVED_NAMES:
        safe = "node_" + safe
    if safe != name:
        # different names that clean to the same text keep different files:
        safe += "-" + hashlib.sha256(name.encode()).hexdigest()[:8]
    return safe + ".log"


# a node's file, like its dry run output, is kept up to this size:
ARTIFACT_MAX = 8 * 1024 * 1024


def save_artifact(folder: str, node: str, kind: str, text: str) -> Optional[str]:
    """Keep a node's file next to its log, as `<node>_<kind>.txt` (.json for a
    report).

    None if the kind isn't a plain word, so a node can't pick the path.
    """
    kind = str(kind).lower()
    if not re.fullmatch(r"[a-z][a-z0-9_]{0,31}", kind):
        return None
    extension = ".json" if kind == "report" else ".txt"
    path = os.path.join(
        folder, safe_node_filename(node)[: -len(".log")] + f"_{kind}{extension}"
    )
    os.makedirs(folder, exist_ok=True)
    with open(path, "w", encoding="utf-8") as saved:
        saved.write(str(text)[:ARTIFACT_MAX])
    return path


class NodeLogStore:
    """Each node's log lines in their own file, `<folder>/<node>.log`, numbered.

    A line is `<seq> <time> <level> <message>`. The numbers continue after a
    restart, and a console keeps the coordinator's numbers, so it can ask for
    what it missed.
    """

    def __init__(self, folder: str):
        self.folder = folder
        self._last: Dict[str, int] = {}

    def _path(self, node: str) -> str:
        return os.path.join(self.folder, safe_node_filename(node))

    def _read(self, node: str) -> List[dict]:
        try:
            with open(self._path(node), encoding="utf-8") as log_file:
                lines = log_file.read().splitlines()
        except FileNotFoundError:
            return []
        entries = []
        for line in lines:
            parts = line.split(" ", 3)
            if len(parts) == 4 and parts[0].isdigit():
                seq, when, level, message = parts
                entries.append(
                    {"seq": int(seq), "time": when, "level": level, "message": message}
                )
        return entries

    def last_seq(self, node: str) -> int:
        """The newest line number kept for a node, 0 for none."""
        if node not in self._last:
            entries = self._read(node)
            self._last[node] = entries[-1]["seq"] if entries else 0
        return self._last[node]

    def last_seqs(self) -> Dict[str, int]:
        """The newest line number of every node written to since starting."""
        return {node: seq for node, seq in self._last.items() if seq}

    def record(
        self, node: str, entry: dict, seq: Optional[int] = None
    ) -> Optional[int]:
        """Keep one line, numbered next, or as `seq` if it's newer than the last.

        Returns its number, None if it was already kept.
        """
        last = self.last_seq(node)
        if seq is None:
            seq = last + 1
        elif seq <= last:
            return None
        when = re.sub(r"[^0-9A-Za-z:.+-]", "", str(entry.get("time", "")))[:40] or "-"
        level = (
            re.sub(r"[^A-Z]", "", str(entry.get("level", "")).upper())[:10] or "INFO"
        )
        message = clean_log_text(entry.get("message", ""))
        os.makedirs(self.folder, exist_ok=True)
        with open(self._path(node), "a", encoding="utf-8") as log_file:
            log_file.write(f"{seq:06d} {when} {level} {message}\n")
        self._last[node] = seq
        return seq

    def since(self, node: str, seq: int) -> List[dict]:
        """A node's lines after number `seq`."""
        return [entry for entry in self._read(node) if entry["seq"] > seq]

    def tail(self, node: str, count: int) -> List[dict]:
        """A node's last `count` lines."""
        return self._read(node)[-count:] if count > 0 else []

    def nodes(self) -> List[str]:
        """The nodes with a log here."""
        return sorted(self._last)


class ThreadLogTee(io.TextIOBase):
    """Stdout that also sends, as this node's log, what one thread prints.

    The walkthrough's thread claims it, so its step headers and notes reach the
    coordinator, while other threads' prints only show here.
    """

    def __init__(self, stream, node):
        super().__init__()
        self.stream = stream
        self.node = node
        self._threads: set = set()
        self._partial = ""

    def claim(self) -> None:
        """Forward what the calling thread prints from now on."""
        self._threads = {threading.get_ident()}

    def forwards(self, ident: int) -> bool:
        """Whether what thread `ident` prints is forwarded."""
        return ident in self._threads

    def adopt(self, parent: int) -> None:
        """Forward the calling thread's prints too, if `parent`'s are, as for
        the progress a walkthrough step starts.
        """
        if self.forwards(parent):
            self._threads = self._threads | {threading.get_ident()}

    def release(self) -> None:
        """Stop forwarding the calling thread's prints."""
        self._threads = self._threads - {threading.get_ident()}

    def write(self, text: str) -> int:  # type: ignore[override]
        self.stream.write(text)
        if self.forwards(threading.get_ident()):
            *lines, self._partial = (self._partial + text).split("\n")
            for line in lines:
                if line.strip():
                    self.node.log("INFO", line)
        return len(text)

    def flush(self) -> None:
        self.stream.flush()


class NodeLogHandler(logging.Handler):
    """Sends this node's logging records to the coordinator, as its log lines."""

    def __init__(self, node, level=logging.INFO):
        super().__init__(level)
        self.node = node

    def emit(self, record: logging.LogRecord) -> None:
        with contextlib.suppress(Exception):
            self.node.log(record.levelname, record.getMessage())


# ---------------------------------------------------------------- session checks

NODE_DIAGNOSTICS = ["disk", "reboot", "services", "ports", "sql", "compat", "vms"]
SQL_PING = "SET NOCOUNT ON; SELECT 1"


def run_node_diagnostics(
    host, check: str = "all", sql_server: Optional[str] = None
) -> dict:
    """Read-only checks of this node, run alongside the walkthrough.

    Nothing here changes the computer, so it's safe at any time.
    """
    check = (check or "all").lower()
    if check != "all" and check not in NODE_DIAGNOSTICS:
        return {
            "error": f"unknown check {check}, one of all, {', '.join(NODE_DIAGNOSTICS)}"
        }

    def services():
        found = _probe(host.powershell_json, PS_SERVICES)
        return [
            {key: service.get(key) for key in ("Name", "State", "StartMode")}
            for service in _dicts(found)
            if _is_bigfix_service(service)
        ]

    def vms():
        return [
            {key: vm.get(key) for key in ("Name", "State", "Heartbeat")}
            for vm in _dicts(host.powershell_json(PS_HYPERV_VMS))
        ]

    checks: Dict[str, Callable[[], Any]] = {
        "disk": lambda: _dicts(host.powershell_json(PS_DISKS)),
        "reboot": lambda: pending_reboot(host),
        "services": services,
        "ports": lambda: {str(port): host.port_open(port) for port in [52311]},
    }
    if sql_server:
        checks["sql"] = lambda: bool(host.sqlcmd(sql_server, SQL_PING))
        checks["compat"] = lambda: compat_levels(host, sql_server)
    if _probe(host.powershell_json, PS_HYPERV_HOST) is True:
        checks["vms"] = vms
    if check != "all":
        if check not in checks:
            return {check: {"error": f"{check} doesn't apply on this node"}}
        checks = {check: checks[check]}
    return {name: _probe(func) for name, func in checks.items()}


def run_node_action(
    host, roles: List[str], action: str, params: dict, share_folder=None
) -> dict:
    """An action another node asked this one for, like a Hyper-V checkpoint.

    Checkpoints are only ever made, never deleted, by this script.
    """
    try:
        if action == "checkpoint" and "hyperv" in roles:
            vm = str(params.get("vm", ""))
            name = f"bigfix-upgrade {params.get('name', '')}".strip()
            for ip in [] if vm else params.get("ips") or []:
                # the VM of the node that asked, by its address:
                info = collect_hyperv_info(host, str(ip))
                if info.get("bigfix_vms_matched_by") == "address":
                    vm = info["bigfix_vms"][0]
                    break
            if not vm:
                raise ValueError("no VM has the asking node's address, give --vm-name")
            script = (
                f"Checkpoint-VM -Name {_ps_quote(vm)} -SnapshotName {_ps_quote(name)}"
            )
            if params.get("dry_run"):
                return {
                    "ok": True,
                    "vm": vm,
                    "checkpoint": name,
                    "dry_run": True,
                    "would_run": script,
                }
            host.run(_powershell(script))
            return {"ok": True, "vm": vm, "checkpoint": name}
        if action == "verify_backup" and "share_owner" in roles and share_folder:
            return share_host_backup_check(share_folder, params)
        if action == "host_version" and "hyperv" in roles:
            windows = windows_server_version(_get(_windows_info(host), "ProductName"))
            return {"ok": bool(windows), "windows": windows}
        return {"ok": False, "error": f"{action} isn't an action this node does"}
    except Exception as err:  # pylint: disable=broad-exception-caught
        return {"ok": False, "error": f"{type(err).__name__}: {err}"}


# a one-shot leaves once its reply comes, or after this long, a report takes ~12s:
DEFAULT_ONESHOT_WAIT = 15


async def run_oneshot_command(
    host: str,
    port: int,
    command: str,
    wait: float = DEFAULT_ONESHOT_WAIT,
    name: str = "oneshot",
    **options,
) -> dict:
    """Connect as a one-shot console, run one command, and return what came back.

    For an AI or a script to check on the session: the result is plain data.
    The session isn't ended, and a resume token in `options` is kept.
    """
    lines: List[str] = []
    node = ShareSessionNode(
        name,
        ["console", "oneshot"],
        None,
        output=lines.append,
        commands=[command],
        oneshot_wait=wait,
        **options,
    )
    await node.run(host, port)
    questions = [m for m in node.received if m.get("type") == "question"]
    welcome = next((m for m in node.received if m.get("type") == "welcome"), {})
    return {
        "command": command,
        "replies": [m for m in node.received if m.get("type") in ("reply", "status")],
        "question": questions[-1] if questions else None,
        "halted": welcome.get("halted"),
        "lines": [clean_log_text(line) for line in lines],
    }


class WalkthroughBridge:
    """Lets a walkthrough, in its own thread, work through the session.

    Its questions can be answered from any terminal, it pauses while the session
    is halted, its state can be pulled, and it can ask other nodes for actions.
    """

    def __init__(self, node):
        self.node = node
        self._lock = threading.Lock()
        self._question: Optional[dict] = None
        self._answer: Optional[str] = None
        self._answered = threading.Event()
        self._running = threading.Event()
        self._running.set()
        self.state: dict = {}
        self._actions: Dict[str, dict] = {}

    def ask(
        self, prompt: str, choices: List[str], default: Optional[str] = None
    ) -> str:
        """Ask everyone in the session, the first valid answer wins."""
        question = {
            "id": secrets.token_hex(4),
            "prompt": prompt,
            "choices": list(choices),
            "default": default,
        }
        with self._lock:
            self._question = question
            self._answer = None
            self._answered.clear()
        self.node._print(  # pylint: disable=protected-access
            f"QUESTION: {prompt} [{'/'.join(choices)}], answer here or from any"
            " terminal in the session"
        )
        self.node.send_threadsafe({"type": "question", **question})
        self._answered.wait()
        if not self._running.is_set():
            # answered, but held: say so, so this terminal doesn't look stuck
            self.node._print(  # pylint: disable=protected-access
                f"answered {self._answer}, waiting: the session is halted, it goes on"
                " after continue"
            )
        self.wait_if_halted()
        return str(self._answer)

    def pending_question(self) -> Optional[dict]:
        """The question waiting for an answer, to ask again after a reconnect."""
        with self._lock:
            return dict(self._question) if self._question else None

    def on_answer(self, message: dict) -> None:
        """An answer from the coordinator, only for the question still waiting."""
        with self._lock:
            question = self._question
            choice = str(message.get("choice", ""))
            if (
                question
                and message.get("id") == question["id"]
                and choice in question["choices"]
            ):
                self._answer = choice
                self._question = None
                self._answered.set()

    def set_halted(self, halted: bool) -> None:
        """Halt or continue, from the coordinator."""
        self._session_halted = halted
        self._update_running()

    def set_hold(self, hold: bool) -> None:
        """Hold here, whatever the coordinator says, like for other code there."""
        self._held = hold
        self._update_running()

    def _update_running(self) -> None:
        if getattr(self, "_session_halted", False) or getattr(self, "_held", False):
            self._running.clear()
        else:
            self._running.set()

    def wait_if_halted(self) -> None:
        """Wait here while the session is halted."""
        self._running.wait()

    def send_artifact(self, kind: str, text: str) -> None:
        """Send a file, like the dry run output, for the coordinator and consoles
        to keep.
        """
        self.node.send_threadsafe(
            {"type": "artifact", "kind": kind, "text": text}, keep=True
        )

    def share_credentials(self) -> dict:
        """The backup share and account the coordinator handed this node."""
        return dict(self.node.share or {})

    def set_state(self, state: dict) -> None:
        """What `state <node>` shows, secrets removed."""
        self.state = redact(state)

    def remote_action(
        self, role: str, action: str, params: dict, timeout: float = 600
    ) -> dict:
        """Ask the node with `role` for an action, and wait for its result."""
        request_id = secrets.token_hex(8)
        event = threading.Event()
        request: Dict[str, Any] = {"event": event, "result": None}
        self._actions[request_id] = request
        self.node.send_threadsafe(
            {
                "type": "action_request",
                "id": request_id,
                "role": role,
                "action": action,
                "params": params,
            }
        )
        if not event.wait(timeout):
            self._actions.pop(request_id, None)
            return {"ok": False, "error": f"no answer from the {role} node"}
        return request["result"] or {"ok": False, "error": "no result"}

    def on_action_result(self, message: dict) -> None:
        """A result for one of this walkthrough's action requests."""
        request = self._actions.pop(str(message.get("id")), None)
        if request:
            request["result"] = {
                k: v for k, v in message.items() if k not in ("type", "id")
            }
            request["event"].set()


# ---------------------------------------------------------------- share session: nodes


def require_session_packages() -> None:
    """Exit with an install hint unless `cryptography` and `spake2` are installed.

    Share sessions need them, reports and the walkthrough don't.
    """
    missing = [
        name
        for name in ("cryptography", "spake2")
        if importlib.util.find_spec(name) is None
    ]
    if missing:
        raise SystemExit(
            f"share sessions need {' and '.join(missing)}:"
            f" pip install {' '.join(missing)}"
        )


CLIENT_MASTHEAD_PATHS = [
    r"C:\Program Files (x86)\BigFix Enterprise\BES Client\ActionSite.afxm",
    "/Library/Application Support/BigFix/BES Agent/actionsite.afxm",
    "/etc/opt/BESClient/actionsite.afxm",
]


def resolve_masthead_serial(override, bes_conn, masthead_paths: List[str]) -> str:
    """The masthead serial of the deployment being upgraded.

    From --masthead-serial, then the REST connection, then the local client's
    masthead. REST wins over the client, since this computer's client might
    belong to another deployment.
    """
    if override:
        return str(override)
    rest_serial = None
    if bes_conn is not None:
        masthead = _probe(_masthead, bes_conn)
        if "serial" in masthead:
            rest_serial = str(masthead["serial"])
    local_serial = next(
        (s for s in (read_masthead_serial(p) for p in masthead_paths) if s),
        None,
    )
    if rest_serial and local_serial and rest_serial != local_serial:
        logging.warning(
            "this computer's BigFix client is for a different BigFix deployment"
            " (masthead serial %s), using %s from the REST connection",
            local_serial,
            rest_serial,
        )
    serial = rest_serial or local_serial
    if not serial:
        raise SystemExit(
            "no masthead serial found: give --masthead-serial, or a REST connection"
        )
    return serial


async def _refuse(reader, writer, peer_ip: str) -> None:
    """Tell a node its address isn't allowed, then close.

    Its hello is read first so the notice isn't lost to a reset. Nothing is
    exchanged beyond this notice, so it reveals no more than the refusal.
    """
    try:
        with contextlib.suppress(Exception):
            await asyncio.wait_for(_read_frame(reader), HANDSHAKE_TIMEOUT)
        notice = {
            "protocol": PROTOCOL,
            "type": "refused",
            "reason": "not_allowed",
            "address": peer_ip,
        }
        with contextlib.suppress(Exception):
            writer.write(_frame(json.dumps(notice).encode()))
            await writer.drain()
    finally:
        writer.close()


class ShareSessionCoordinator:
    """The share owner's side: hands out the share and collects each node's checks.

    Commands (`status`, `retry`, `done`) can come from its own console or from
    any connected node.
    """

    def __init__(
        self,
        share,
        output,
        password,
        serial,
        share_unc,
        allow,
        max_failures=MAX_WRONG_CODES,
        tokens=None,
        on_tokens=None,
        now=time.time,
        log_store=None,
        halted=None,
        on_halt=None,
        share_folder=None,
        on_allow=None,
        on_activity=None,
    ):
        # pylint: disable=too-many-arguments
        self.share = share
        # a node connecting or leaving, to slide the saved pairing code's window:
        self.on_activity = on_activity
        # saves the allowed addresses after `allow`, and updates the firewall:
        self.on_allow = on_allow
        # the share's folder, when it is on this computer's own disk:
        self.share_folder = share_folder
        self._print = output
        # each node's log lines, and this coordinator's own as `coordinator`:
        self.log_store = log_store
        # per node, the newest (boot, seq) of its lines kept, so none is kept twice:
        self.log_acks: Dict[str, dict] = {}
        self._background: set = set()
        # the walkthrough question waiting for an answer, and a halt, if any:
        # waiting questions, one per node, several nodes can ask at once:
        self.questions: Dict[str, dict] = {}
        # a halt is saved as it changes, so a restart never continues a halt:
        self.halted: Optional[dict] = halted
        self.on_halt = on_halt
        # who asked, by request id, for state, diag and action replies:
        self.requests: Dict[str, str] = {}
        # authenticates the key exchange with each node, never used as a key:
        self.password = password
        self.serial = serial
        self.max_failures = max_failures
        self.failures = 0
        self.locked = False
        self.share_unc = share_unc
        self.allow = allow
        self.nodes: Dict[str, dict] = {}
        self.results: Dict[str, List[dict]] = {}
        self.pending: Dict[str, int] = {}
        # made on first use, in the event loop: before 3.10, asyncio.Event()
        # needs a current loop when it's created, and this is built without one
        self._done: Optional[asyncio.Event] = None
        self._changed_event: Optional[asyncio.Event] = None
        # resume tokens by id: {"node", "secret", "issued", "expires"}, the
        # caller keeps the dict in its state file:
        self.tokens: Dict[str, dict] = tokens if tokens is not None else {}
        self.on_tokens = on_tokens
        self.now = now

    @property
    def question(self) -> Optional[dict]:
        """The latest waiting question, None when none is waiting."""
        return list(self.questions.values())[-1] if self.questions else None

    def output(self, line: str) -> None:
        """Show a line here, keep it in coordinator.log, and send it to consoles."""
        self._print(line)
        self._keep_log("coordinator", {"level": "INFO", "message": line})

    def _keep_log(self, node: str, entry: dict) -> None:
        entry = {
            "time": entry.get("time") or utc_now().isoformat(),
            "level": entry.get("level") or "INFO",
            "message": clean_log_text(entry.get("message", "")),
        }
        seq = self.log_store.record(node, entry) if self.log_store else None
        message = {"type": "log", "node": node, "seq": seq, **entry}
        with contextlib.suppress(RuntimeError):
            task = asyncio.get_running_loop().create_task(
                self._broadcast_consoles(message)
            )
            self._background.add(task)
            task.add_done_callback(self._background.discard)

    async def _catch_up(self, name: str, since: Any) -> None:
        """Send a console the log lines it hasn't got yet, per node, then its
        live lines.

        A console with no log of its own only gets live lines.
        """
        if self.log_store and since is not None:
            sent = dict(since) if isinstance(since, dict) else {}
            while True:
                # again until nothing new, lines can be kept while this sends:
                more = False
                for node in sorted(set(self.log_store.nodes()) | set(sent)):
                    try:
                        after = int(sent.get(node, 0))
                    except (TypeError, ValueError):
                        after = 0
                    for entry in self.log_store.since(node, after)[-LOG_REPLAY_MAX:]:
                        await self._send(name, {"type": "log", "node": node, **entry})
                        sent[node] = entry["seq"]
                        more = True
                if not more:
                    break
        # NOTE: no await since the last pass, so no line is missed or doubled:
        if name in self.nodes:
            self.nodes[name]["caught_up"] = True

    def _token(self, resume_id: Any) -> Optional[dict]:
        token = self.tokens.get(str(resume_id)) if resume_id else None
        if token and self.now() < float(token.get("expires", 0)):
            return token
        return None

    @property
    def done(self) -> asyncio.Event:
        """Set when the session is finished."""
        if self._done is None:
            self._done = asyncio.Event()
        return self._done

    @property
    def _changed(self) -> asyncio.Event:
        if self._changed_event is None:
            self._changed_event = asyncio.Event()
        return self._changed_event

    def _tokens_changed(self) -> None:
        if self.on_tokens:
            self.on_tokens(self.tokens)

    def _slide_token(self, token: Optional[dict]) -> None:
        """A fresh RESUME_TOKEN_SECONDS for a live token, as it's used."""
        if token and self.now() < float(token.get("expires", 0)):
            token["expires"] = self.now() + RESUME_TOKEN_SECONDS
            self._tokens_changed()
        if self.on_activity:
            self.on_activity()

    def _node_tokens(self, name: str) -> List[dict]:
        return [t for t in self.tokens.values() if t.get("node") == name]

    def slide_all(self) -> None:
        """When the coordinator stops: a fresh window for every live token, so
        the nodes rejoin without the code when it's back.
        """
        for token in self.tokens.values():
            if self.now() < float(token.get("expires", 0)):
                token["expires"] = self.now() + RESUME_TOKEN_SECONDS
        self._tokens_changed()
        if self.on_activity:
            self.on_activity()

    def _issue_token(self, name: str) -> dict:
        # one token per node, a new one replaces the old:
        for resume_id in [i for i, t in self.tokens.items() if t["node"] == name]:
            del self.tokens[resume_id]
        issued = self.now()
        resume_id = secrets.token_hex(16)
        self.tokens[resume_id] = {
            "node": name,
            "secret": secrets.token_hex(32),
            "issued": issued,
            "expires": issued + RESUME_TOKEN_SECONDS,
        }
        self._tokens_changed()
        return {"id": resume_id, **self.tokens[resume_id]}

    def _password_for(self, peer: dict) -> bytes:
        token = self._token(peer.get("resume_id"))
        if token:
            return derive_resume_password(bytes.fromhex(token["secret"]), self.serial)
        return self.password

    def _hello_for(self, peer: dict) -> dict:
        hello = make_hello("coordinator", ["coordinator"], self.serial)
        if peer.get("resume_id"):
            hello["resume"] = (
                "accepted" if self._token(peer["resume_id"]) else "unknown"
            )
        return hello

    async def start(self, host: str, port: int):
        """Listen for nodes, returning the asyncio server."""
        return await asyncio.start_server(self._on_connect, host, port)

    def _share_for(self, roles: List[str]) -> dict:
        share = {"unc": self.share_unc, "user": self.share.get("user")}
        # only over the negotiated key, and never to consoles:
        if "console" not in roles:
            share["password"] = self.share.get("password")
        return share

    async def _send(self, name: str, message: dict) -> None:
        node = self.nodes.get(name)
        if node:
            with contextlib.suppress(ConnectionError):
                await node["channel"].send(message)

    async def _broadcast_consoles(self, message: dict) -> None:
        for name, node in list(self.nodes.items()):
            if "console" not in node["roles"]:
                continue
            if message.get("type") == "log" and not node.get("caught_up"):
                # after its catch up, so its lines arrive in order:
                continue
            await self._send(name, message)

    async def _diagnose(self, name: str) -> None:
        self.pending[name] = self.pending.get(name, 0) + 1
        await self._send(name, {"type": "diagnose"})

    async def _on_connect(self, reader, writer) -> None:
        peer_ip = str(writer.get_extra_info("peername")[0])
        if self.locked:
            self.output(f"refused {peer_ip}: locked after too many wrong codes")
            writer.close()
            return
        try:
            if not peer_allowed(peer_ip, self.allow):
                self.output(
                    f"refused {peer_ip}: not in --allow, type allow {peer_ip} here to"
                    " let it in"
                )
                await _refuse(reader, writer, peer_ip)
                return
            channel, peer = await accept_channel(
                reader, writer, self._password_for, self._hello_for
            )
        except WrongCode as err:
            # each wrong code is one online guess, so only allow a few:
            self.failures += 1
            self.output(
                f"refused {peer_ip}: {err} ({self.failures}/{self.max_failures})"
            )
            if self.failures >= self.max_failures:
                self.locked = True
                self.output(
                    "too many wrong pairing codes, no more nodes are accepted:"
                    " restart the coordinator for a new code"
                )
            return
        except Exception as err:  # pylint: disable=broad-exception-caught
            self.output(f"refused {peer_ip}: {err}")
            return
        token = self._token(peer.get("resume_id"))
        roles = [str(role) for role in peer.get("roles") or []]
        if token and "oneshot" not in roles:
            # the same name as before its reboot, replacing a stale connection:
            name = token["node"]
            stale = self.nodes.pop(name, None)
            if stale:
                stale["channel"].close()
        else:
            # names must be unique, a peer and a console can run on one computer.
            # A one-shot with another node's token gets its own name, and never
            # replaces that node:
            base_name = name = (
                f"{token['node']}-oneshot" if token else str(peer.get("node_id"))
            )
            suffix = 2
            while name in self.nodes:
                name = f"{base_name}-{suffix}"
                suffix += 1
        script = peer_script(peer)
        self.nodes[name] = {
            "channel": channel,
            "roles": roles,
            "ip": peer_ip,
            "script": script,
        }
        if script["fingerprint"] != script_fingerprint():
            self.output(
                f"WARNING: {name} runs script {script['version']}"
                f" ({script['fingerprint']}), this coordinator runs {__version__}"
                f" ({script_fingerprint()}): update it so they run the same code"
            )
            if not self.halted:
                # any mismatch waits for a person, who can continue anyway:
                mismatch = {
                    "by": "version check",
                    "reason": f"version mismatch: {name} runs"
                    f" {script['version']} ({script['fingerprint']}),"
                    f" coordinator runs {__version__} ({script_fingerprint()})."
                    " Update it, or a person types continue",
                }
                await self._set_halt(mismatch)
                self.output(f"halted by version check: {mismatch['reason']}")
        self.output(
            f"{name} ({', '.join(roles)}) {'resumed' if token else 'connected'}"
            f" from {peer_ip}"
        )
        await channel.send(
            {
                "type": "welcome",
                "name": name,
                "share": self._share_for(roles),
                "log_ack": self.log_acks.get(name) or {},
                "halted": self.halted,
            }
        )
        if not token:
            await channel.send({"type": "resume", **self._issue_token(name)})
        else:
            self._slide_token(token)
            await channel.send(
                {
                    "type": "resume_expires",
                    "id": peer.get("resume_id"),
                    "expires": token["expires"],
                }
            )
        if "console" in roles:
            # a console that joins late still sees what's waiting:
            for waiting in list(self.questions.values()):
                await channel.send({"type": "question", **waiting})
        self._changed.set()
        if "console" not in roles and "share_owner" not in roles and self.share_unc:
            await self._diagnose(name)
        try:
            while True:
                message = await channel.recv()
                await self._on_message(name, message)
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        except Exception as err:  # pylint: disable=broad-exception-caught
            self.output(f"{name}: dropped, {err}")
        finally:
            if self.nodes.get(name, {}).get("channel") is channel:
                self.nodes.pop(name, None)
                self.pending.pop(name, None)
            self._changed.set()
            channel.close()
            # leaving counts as use too, the window starts again from now:
            for left in [token] if token else self._node_tokens(name):
                self._slide_token(left)
            self.output(f"{name} disconnected")

    async def _on_message(self, name: str, message: dict) -> None:
        if message.get("type") == "share_result":
            result = {
                "ok": bool(message.get("ok")),
                "findings": message.get("findings", []),
            }
            self.results.setdefault(name, []).append(result)
            for line in format_findings(name, result):
                self.output(line)
            await self._broadcast_consoles(
                {"type": "result", "node": name, "result": result}
            )
            self.pending[name] = max(0, self.pending.get(name, 1) - 1)
            self._changed.set()
        elif message.get("type") == "command":
            await self.handle_command(str(message.get("command")), source=name)
        elif message.get("type") == "log":
            self._on_log(name, message)
        elif message.get("type") == "question":
            await self._on_question(name, message)
        elif message.get("type") == "share_offer":
            await self._on_share_offer(name, message)
        elif message.get("type") == "artifact":
            await self._on_artifact(name, message)
        elif message.get("type") == "question_cleared":
            cleared = self.questions.pop(name, None)
            if cleared:
                self.output(
                    f"{cleared['prompt']} was answered on {name} while the"
                    " coordinator was away"
                )
        elif message.get("type") in (
            "state_reply",
            "diag_reply",
            "report_reply",
            "dryrun_reply",
            "backup_reply",
        ):
            await self._relay_reply(name, message)
        elif message.get("type") == "action_request":
            await self._on_action_request(name, message)
        elif message.get("type") == "action_result":
            requester = self.requests.pop(str(message.get("id")), None)
            if requester:
                await self._send(requester, message)
        elif message.get("type") == "catch_up":
            await self._catch_up(name, message.get("since"))

    async def _on_share_offer(self, name: str, message: dict) -> None:
        """The Hyper-V host set up the share: use it, and hand it to the peers.

        Only the node with the share_owner role can offer the share.
        """
        node = self.nodes.get(name)
        if not node or "share_owner" not in node["roles"]:
            self.output(f"refused a share offer from {name}, it isn't the share owner")
            return
        unc = str(message.get("unc") or "")
        if not unc_share_root(unc):
            self.output(f"refused a share offer from {name}: {unc!r} isn't a UNC path")
            return
        self.share_unc = unc
        self.share = {"user": message.get("user"), "password": message.get("password")}
        self.output(f"{name} set up the share {unc}")
        for other, entry in list(self.nodes.items()):
            if other != name and "console" not in entry["roles"]:
                await self._send(
                    other, {"type": "share", "share": self._share_for(entry["roles"])}
                )
                await self._diagnose(other)
        await self._broadcast_consoles(
            {"type": "share", "share": self._share_for(["console"])}
        )

    async def _on_question(self, name: str, message: dict) -> None:
        choices = [clean_log_text(c, 40) for c in message.get("choices") or []]
        question = {
            "id": clean_log_text(message.get("id", ""), 16),
            "node": name,
            "prompt": clean_log_text(message.get("prompt", "")),
            "choices": choices,
        }
        self.questions.pop(name, None)
        self.questions[name] = question
        self.output(
            f"QUESTION from {name}: {question['prompt']}"
            f" [{'/'.join(choices)}], answer with: answer <choice>"
            + (f" or answer {name} <choice>" if len(self.questions) > 1 else "")
        )
        await self._broadcast_consoles({"type": "question", **question})

    async def _relay_reply(self, name: str, message: dict) -> None:
        requester = self.requests.pop(str(message.get("id")), None)
        reply = {
            "type": "reply",
            "kind": str(message.get("type", "")).replace("_reply", ""),
            "node": name,
            "data": redact(message.get("data")),
        }
        if reply["kind"] == "report":
            reply["data"] = await self._save_report(name, reply["data"])
        if reply["kind"] == "dryrun":
            data = reply["data"] if isinstance(reply["data"], dict) else {}
            self.output(
                f"dry run started on {name}, its file comes here when it's done"
                if data.get("started")
                else f"no dry run on {name}: {data.get('error')}"
            )
        if reply["kind"] == "backup":
            data = reply["data"] if isinstance(reply["data"], dict) else {}
            self.output(
                f"backup started on {name}, answer its question if BigFix is running"
                if data.get("started")
                else f"no backup on {name}: {data.get('error')}"
            )
        if requester == "coordinator":
            self.output(f"{reply['kind']} {name}: {json.dumps(reply['data'])}")
        elif requester:
            await self._send(requester, reply)

    async def _on_artifact(self, name: str, message: dict) -> Optional[str]:
        """Keep a node's file, and send it to the consoles to keep too."""
        folder = self.log_store.folder if self.log_store else "."
        kind, text = str(message.get("kind", "")), str(message.get("text", ""))
        path = save_artifact(folder, name, kind, text)
        if not path:
            self.output(f"refused a file from {name}: {kind!r} isn't a plain word")
            return None
        self.output(f"{name}'s {kind} saved to {os.path.abspath(path)}")
        await self._broadcast_consoles(
            {"type": "artifact", "node": name, "kind": kind, "text": text}
        )
        return path

    async def _save_report(self, name: str, report: Any) -> dict:
        """Keep a node's report next to its log, and summarise it."""
        if not isinstance(report, dict) or "error" in report:
            return report if isinstance(report, dict) else {"error": "no report"}
        path = await self._on_artifact(
            name,
            {"kind": "report", "text": json.dumps(report, indent=2, default=str)},
        )
        assessment = report.get("upgrade_assessment") or {}
        summary = {
            "saved": os.path.abspath(path or ""),
            "warnings": assessment.get("warnings", []),
            "reachable": _get(assessment, "compatibility", "reachable"),
            "hyperv": assessment.get("hyperv"),
        }
        return summary

    async def _on_action_request(self, name: str, message: dict) -> None:
        role = str(message.get("role", ""))
        if role == "share_host":
            if self.share_folder:
                # the share is on this disk: checked here, not through SMB
                self.output(
                    f"{name} asked this coordinator for {message.get('action')}"
                )
                await self._send(
                    name,
                    {
                        "type": "action_result",
                        "id": message.get("id"),
                        **await self._share_host_action(message),
                    },
                )
                return
            role = "share_owner"
        target = next(
            (n for n, node in self.nodes.items() if role in node["roles"]), None
        )
        if not target:
            await self._send(
                name,
                {
                    "type": "action_result",
                    "id": message.get("id"),
                    "ok": False,
                    "error": f"no {role} node is connected",
                },
            )
            return
        self.requests[str(message.get("id"))] = name
        self.output(f"{name} asked {target} for {message.get('action')}")
        await self._send(
            target,
            {
                "type": "action",
                "id": message.get("id"),
                "action": message.get("action"),
                "params": message.get("params") or {},
                "from": name,
            },
        )

    async def _share_host_action(self, message: dict) -> dict:
        if message.get("action") != "verify_backup":
            return {
                "ok": False,
                "error": f"{message.get('action')} isn't a share action",
            }
        return await asyncio.get_running_loop().run_in_executor(
            None,
            share_host_backup_check,
            self.share_folder,
            message.get("params") or {},
        )

    async def _allow(self, entry: str, source: str) -> None:
        """`allow <address or network>`, typed on the coordinator itself only:
        it widens who may connect, so no node can do it.
        """
        if source != "coordinator":
            self.output(
                f"allow from {source} refused: it only works typed on the"
                " coordinator itself"
            )
            return
        entry = entry.strip()
        try:
            if not re.fullmatch(r"[0-9A-Fa-f:./]+", entry):
                raise ValueError(entry)
            allowed = (
                str(ipaddress.ip_network(entry, strict=False))
                if "/" in entry
                else str(ipaddress.ip_address(entry))
            )
        except ValueError:
            self.output(f"allow {entry!r}: not an address or network, like 192.168.5.7")
            return
        if allowed in self.allow:
            self.output(f"{allowed} is already allowed")
            return
        self.allow.append(allowed)
        self.output(f"allowed {allowed}, it can connect now")
        if self.on_allow:
            message = await asyncio.get_running_loop().run_in_executor(
                None, self.on_allow, list(self.allow)
            )
            if message:
                self.output(str(message))

    def _interactive(self, source: str) -> bool:
        """A person typing: here, or a console that isn't a one-shot command."""
        if source == "coordinator":
            return True
        node = self.nodes.get(source)
        return node is not None and "oneshot" not in node["roles"]

    async def _answer(self, words: List[str], source: str) -> None:
        """`answer <choice>`, `answer <node> <choice>` or `answer <id> <choice>`."""
        if not self.questions:
            self.output("no question is waiting for an answer")
            return
        if len(words) == 2:
            which, choice = words
            node = self._node_name(which)
            question = self.questions.get(node) or next(
                (q for q in self.questions.values() if q["id"] == which), None
            )
            if not question:
                self.output(
                    f"stale answer from {source}, that question was answered"
                    if re.fullmatch(r"[0-9a-f]{8}", which)
                    else f"no question is waiting from {which}"
                )
                return
        elif len(words) == 1:
            choice = words[0]
            if len(self.questions) > 1:
                self.output(
                    "several questions are waiting, from "
                    + ", ".join(self.questions)
                    + ": use answer <node> <choice>"
                )
                return
            question = self.question
        else:
            self.output("use: answer <choice>, or answer <node> <choice>")
            return
        if question is None:
            self.output("no question is waiting for an answer")
            return
        if choice not in question["choices"]:
            self.output(f"{choice!r} is not one of {'/'.join(question['choices'])}")
            return
        self.questions.pop(question["node"], None)
        self.output(
            f"{source} answered {choice} to {question['node']}"
            + (
                ", it goes on after continue, the session is halted by"
                f" {self.halted.get('by')}"
                if self.halted
                else ""
            )
        )
        await self._send(
            question["node"],
            {"type": "answer", "id": question["id"], "choice": choice, "by": source},
        )

    async def _suggest(self, text: str, source: str) -> None:
        """`suggest <node> <command>`: show a command on that node for the person
        there to run with localcmd, if they choose.

        Nothing runs from this.
        """
        parts = text.split(None, 2)
        if len(parts) < 3:
            self.output("use: suggest <node> <command>")
            return
        node, command = self._node_name(parts[1]), clean_suggestion(parts[2])
        if node not in self.nodes or "console" in self.nodes[node]["roles"]:
            self.output(f"{parts[1]} isn't connected, see status")
            return
        self.output(f"{source} suggested for {node}: {command}")
        await self._send(node, {"type": "suggestion", "by": source, "command": command})

    def _node_name(self, typed: str) -> str:
        """The node named, whatever case was typed: BIGFIX or bigfix."""
        known = list(self.nodes) + (self.log_store.nodes() if self.log_store else [])
        if typed in known:
            return typed
        return next((name for name in known if name.lower() == typed.lower()), typed)

    async def _request(self, kind: str, words: List[str], source: str) -> None:
        """`state <node>` or `diag <node> [check]`, relayed to that node."""
        node = self._node_name(words[0]) if words else ""
        if node not in self.nodes:
            self.output(f"{node or '?'} isn't connected, see status")
            return
        request_id = secrets.token_hex(8)
        self.requests[request_id] = source
        message = {"type": f"{kind}_request", "id": request_id}
        if kind == "diag":
            message["check"] = words[1] if len(words) > 1 else "all"
        await self._send(node, message)

    async def _backup_bigfix(self, source: str) -> None:
        """`backup_bigfix` from any terminal: sent to the root server's node,
        found by its role, which asks before stopping BigFix.
        """
        root = next(
            (name for name, node in self.nodes.items() if "root" in node["roles"]),
            None,
        )
        if not root:
            self.output("backup_bigfix: no root server node is connected, see status")
            return
        request_id = secrets.token_hex(8)
        self.requests[request_id] = source
        self.output(f"{source} asked {root} for a BigFix backup")
        await self._send(root, {"type": "backup_request", "id": request_id})

    async def _set_halt(self, halted: Optional[dict]) -> None:
        self.halted = halted
        if self.on_halt:
            self.on_halt(halted)
        for name, node in list(self.nodes.items()):
            if "console" not in node["roles"]:
                await self._send(
                    name, {"type": "halt" if halted else "continue", **(halted or {})}
                )

    def _on_log(self, name: str, message: dict) -> None:
        """Keep a node's log line once, even when it's sent again after a
        reconnect.
        """
        boot, seq = str(message.get("boot", "")), message.get("seq")
        if not isinstance(seq, int):
            return
        ack = self.log_acks.get(name) or {}
        if ack.get("boot") == boot and seq <= int(ack.get("seq", 0)):
            return
        self.log_acks[name] = {"boot": boot, "seq": seq}
        self._keep_log(name, message)

    async def _show_log(self, words: List[str], source: str) -> None:
        """`log <node> [lines]`: that node's last lines, to who asked."""
        node = self._node_name(words[0]) if words else ""
        count = int(words[1]) if len(words) > 1 and words[1].isdigit() else 20
        entries = (
            self.log_store.tail(node, min(count, LOG_REPLAY_MAX))
            if (self.log_store and node)
            else []
        )
        lines = [
            f"{node} {e['seq']:06d} {e['time']} {e['level']} {e['message']}"
            for e in entries
        ] or [f"no log lines for {node!r}"]
        for line in lines:
            self._print(line)
        if source in self.nodes:
            await self._send(source, {"type": "status", "lines": lines})

    def status_lines(self) -> List[str]:
        """The current state of every node."""
        lines = [
            f"share {self.share_unc or 'not set up yet, waiting for the Hyper-V host'},"
            f" {len(self.nodes)} node(s) connected, coordinator script {__version__}"
            f" {script_fingerprint()}"
        ]
        if self.halted:
            lines.append(
                f"HALTED by {self.halted.get('by')}: {self.halted.get('reason')},"
                " type continue to resume"
            )
        for waiting in self.questions.values():
            lines.append(
                f"QUESTION from {waiting['node']}: {waiting['prompt']}"
                f" [{'/'.join(waiting['choices'])}]"
            )
        for name, node in self.nodes.items():
            history = self.results.get(name)
            last = history[-1] if history else None
            state = (
                "console"
                if "console" in node["roles"]
                else (
                    "share owner"
                    if "share_owner" in node["roles"]
                    else (
                        "checking"
                        if self.pending.get(name)
                        else (
                            "OK"
                            if last and last["ok"]
                            else "problems" if last else "waiting"
                        )
                    )
                )
            )
            script = node.get("script") or {}
            same = script.get("fingerprint") == script_fingerprint()
            lines.append(
                f"  {name} ({node['ip']}): {state}, script {script.get('version')}"
                f" {script.get('fingerprint')}{'' if same else ', differs'}"
            )
        return lines

    async def handle_command(self, command: str, source: str) -> None:
        """Run one command, from this console or a node."""
        text = command.strip()
        command = text.lower()
        words = command.split()
        self.output(f"{source}: {text}")
        if not words:
            return
        if words[0] == "answer":
            await self._answer(words[1:], source)
        elif words[0] == "allow":
            await self._allow(text.split(None, 1)[1] if len(words) > 1 else "", source)
        elif len(words) == 1 and any(
            words[0] in q["choices"] for q in self.questions.values()
        ):
            # a bare choice, like done, answers the question waiting:
            await self._answer(words, source)
        elif words[0] == "halt":
            reason = text.split(None, 1)[1] if len(words) > 1 else "no reason given"
            await self._set_halt({"by": source, "reason": clean_log_text(reason)})
            self.output(
                f"halted by {source}: {clean_log_text(reason)}. Nodes finish their"
                " current action, then wait for continue"
            )
        elif words[0] == "continue":
            if not self.halted:
                self.output("nothing is halted")
            elif source == self.halted["by"] or self._interactive(source):
                await self._set_halt(None)
                self.output(f"continued by {source}")
            else:
                self.output(
                    f"halted by {self.halted['by']}: only {self.halted['by']} or a"
                    " person at a terminal can continue"
                )
        elif words[0] == "suggest":
            await self._suggest(text, source)
        elif words[0] == "walkthrough":
            self.output(
                "walkthrough only starts typed at the node it runs on, a real run"
                " never starts over the session: use dryrun <node> from here"
            )
        elif words[0] in ("localcmd", "send"):
            self.output(
                f"{words[0]} only works typed at the node it's for: it never runs"
                " over the session"
            )
        elif words[0] in ("state", "diag", "report", "dryrun"):
            await self._request(words[0], words[1:], source)
        elif words[0] == "backup_bigfix":
            await self._backup_bigfix(source)
        elif command == "status":
            lines = self.status_lines()
            for line in lines:
                self.output(line)
            if source in self.nodes:
                await self._send(source, {"type": "status", "lines": lines})
        elif command == "retry":
            for name, node in list(self.nodes.items()):
                if "console" not in node["roles"]:
                    await self._diagnose(name)
        elif command.startswith("log "):
            await self._show_log(command.split()[1:], source)
        elif command.startswith("revoke "):
            target = command.split(None, 1)[1]
            revoked = [i for i, t in self.tokens.items() if t["node"].lower() == target]
            for resume_id in revoked:
                del self.tokens[resume_id]
            self._tokens_changed()
            self.output(
                f"revoked {target}'s resume token, it needs the code to rejoin"
                if revoked
                else f"{target} has no resume token"
            )
        elif command in ("done", "next"):
            # not an answer to any waiting question, and never ends the session:
            waiting = "; ".join(
                f"{q['node']}: {'/'.join(q['choices'])}"
                for q in self.questions.values()
            )
            self.output(
                f"{command} doesn't answer anything waiting"
                + (f" ({waiting})" if waiting else "")
                + ". To finish the whole session, type end"
            )
        elif command == "end":
            await self._wait(lambda: not any(self.pending.values()), timeout=120)
            for name in list(self.nodes):
                await self._send(name, {"type": "bye"})
            # the session is over, so no token outlives it:
            self.tokens.clear()
            self._tokens_changed()
            self.done.set()
        else:
            self.output(f"unknown command {command!r}, use: {SESSION_COMMANDS}")

    async def _wait(self, condition, timeout: float) -> None:
        async def waiter():
            while not condition():
                self._changed.clear()
                await self._changed.wait()

        await asyncio.wait_for(waiter(), timeout)

    async def wait_for_nodes(self, count: int, timeout: float) -> None:
        """Wait until this many nodes are connected."""
        await self._wait(lambda: len(self.nodes) >= count, timeout)


def reach_error_text(err: BaseException) -> str:
    """Why a connection failed, never blank: a timeout's own text is empty."""
    if isinstance(err, asyncio.TimeoutError):
        return "timed out"
    return str(err) or type(err).__name__


class ShareSessionNode:
    """A node connecting to the coordinator: checks the share and reports back.

    A `console` node only shows results and sends commands.
    """

    # pylint: disable=too-many-instance-attributes
    def __init__(
        self,
        name,
        roles,
        host,
        output,
        password,
        serial,
        commands=None,
        prompt_password=None,
        sql_server=None,
        read_stdin=False,
        resume=None,
        on_resume=None,
        prompt_code=None,
        log_store=None,
        walkthrough=None,
        oneshot_wait=None,
        share_offer=None,
        report_fn=None,
        dry_run_fn=None,
        backup_fn=None,
        localcmd_timeout=300,
        share_setup_fn=None,
        serial_confirmed=True,
        password_for=None,
        on_serial=None,
        walkthrough_fn=None,
    ):
        # pylint: disable=too-many-arguments,too-many-locals
        self.name = name
        self.read_stdin = read_stdin
        self.roles = roles
        self.host = host
        self._print = output
        # a console keeps every node's lines, numbered as the coordinator did:
        self.log_store = log_store
        # this node's own lines, numbered per run, kept until they're sent:
        self.log_boot = secrets.token_hex(8)
        self.log_seq = 0
        self.log_buffer: collections.deque = collections.deque(maxlen=LOG_BUFFER_MAX)
        self._log_sent = 0
        self._log_wakeup: Optional[asyncio.Event] = None
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._stdin_started = False
        self._channel = None
        # files to send once connected, like a dry run's output:
        self._outbox: collections.deque = collections.deque(maxlen=20)
        # a walkthrough run in its own thread, through the session:
        self.walkthrough = walkthrough
        # a dry run of this node's walkthrough, started by `dryrun <node>`:
        self.dry_run_fn = dry_run_fn
        # a BigFix backup now, started by `backup_bigfix` from any terminal:
        self.backup_fn = backup_fn
        # a serial only guessed from this computer's client masthead is replaced
        # by the coordinator's, with the password for it:
        self.serial_confirmed = serial_confirmed
        self.password_for = password_for
        self.on_serial = on_serial
        # the share owner's setup, run once connected, asking through the session:
        self.share_setup_fn = share_setup_fn
        self._share_setup_started = False
        # the real walkthrough, started by `walkthrough` typed here:
        self.walkthrough_fn = walkthrough_fn or walkthrough
        self.bridge = (
            WalkthroughBridge(self)
            if walkthrough or dry_run_fn or share_setup_fn or walkthrough_fn
            else None
        )
        self._walk_running = threading.Event()
        # `localcmd` typed here: how long it may run, and a count for its files
        self.localcmd_timeout = localcmd_timeout
        self._localcmd_count = 0
        self._walkthrough_started = False
        # the coordinator ended the session, so don't reconnect:
        self.finished = False
        # held for a version mismatch until a person continues:
        self._version_hold = False
        # a one-shot console leaves after this many seconds, or soon after a reply,
        # keeping what it got for --json:
        self.oneshot_wait = oneshot_wait
        self.received: List[dict] = []
        # on the Hyper-V host with another coordinator: the share it set up
        self.share_offer = share_offer
        # builds this node's --report, for `report <node>`:
        self.report_fn = report_fn
        self.password = password
        self.serial = serial
        self.commands = commands
        self.prompt_password = prompt_password
        self.sql_server = sql_server
        self.share: dict = {}
        # made on first use, in the event loop: before 3.10, asyncio.Queue()
        # needs a current loop when it's created, and a node is built without one
        self._command_queue: Optional[asyncio.Queue] = None
        # a token from the coordinator, to rejoin after a reboot without the code:
        self.resume = resume
        self.on_resume = on_resume
        # returns the SPAKE2 password from a code the operator types:
        self.prompt_code = prompt_code

    def build_node_report(self) -> dict:
        """This node's report, secrets removed, for `report <node>`."""
        if not self.report_fn:
            return {"error": f"{self.name} doesn't make a report"}
        try:
            return redact(self.report_fn())
        except Exception as err:  # pylint: disable=broad-exception-caught
            logging.exception("report failed")
            return {"error": f"{type(err).__name__}: {err}"}

    def on_typed_local(self, line: str) -> bool:
        """`continue` typed here, by a person, releases a version mismatch hold."""
        if line.strip().lower() == "continue" and self._version_hold and self.bridge:
            self._version_hold = False
            self.bridge.set_hold(False)
            self._print("continued here despite the version mismatch")
            self.log("INFO", "a person continued here despite the version mismatch")
            return True
        return False

    def _start_local_walkthrough(self) -> None:
        """`walkthrough` typed here: start this node's real walkthrough, resuming
        from its state file. Never started by a message from the session.
        """
        if not self.walkthrough_fn:
            self._print("this node has no walkthrough, only the root and Hyper-V host")
        elif self._walk_running.is_set():
            self._print("a walkthrough is already running here")
        else:
            self._print(
                "starting the walkthrough here, its questions go to the session"
            )
            self.log("INFO", "walkthrough started here")
            self._start_walkthrough(self.walkthrough_fn)

    def _local_command(self, command: str) -> None:
        """`localcmd <command>` typed here: run it on this computer only, as the
        person who typed it, and share its output and exit code.

        Never started by a message from the session, only from this terminal.
        """
        if not command:
            self._print("use: localcmd <command>")
            return
        if not self.host:
            self._print(
                "localcmd needs a node that checks this computer, not a console"
            )
            return
        self._localcmd_count += 1
        kind = f"localcmd_{utc_now():%H%M%S}_{self._localcmd_count}"
        cmd = (
            _powershell(command)
            if self.host.is_windows()
            else ["/bin/sh", "-c", command]
        )
        self._print(f"running here: {command}")

        def run():
            if hasattr(self.host, "run_stream"):

                def on_line(line: str) -> None:
                    # each line to the session as it comes:
                    self._print(f"  {line}")
                    self.log("INFO", f"[localcmd] {line}")

                code, output = self.host.run_stream(cmd, on_line, self.localcmd_timeout)
            else:
                code, output = self.host.run_capture(cmd, self.localcmd_timeout)
            self.log("INFO", f"localcmd exit {code}: {command}")
            self._print(f"localcmd exit code {code}, its output is sent as {kind}")
            self.send_threadsafe(
                {
                    "type": "artifact",
                    "kind": kind,
                    "text": f"command: {command}\nran: {utc_now().isoformat()}\n"
                    f"exit code: {code}\n\n{output}",
                },
                keep=True,
            )

        threading.Thread(target=run, daemon=True).start()

    def _send_file(self, path: str) -> None:
        """`send <file>` typed here: share a file from this computer."""
        try:
            with open(path, encoding="utf-8", errors="replace") as source:
                text = source.read(ARTIFACT_MAX)
        except OSError as err:
            self._print(f"can't read {path}: {err}")
            return
        name = re.sub(r"[^a-z0-9_]", "_", os.path.basename(path).lower())[:26]
        self.send_threadsafe(
            {"type": "artifact", "kind": f"sent_{name}", "text": text}, keep=True
        )
        self.log("INFO", f"sent {path}")
        self._print(f"sent {path}")

    def on_typed(self, line: str) -> None:
        """A line typed on this node.

        While connected it's a session command. While the coordinator is away
        it answers the waiting question, so the walkthrough isn't stuck.
        """
        text = line.strip()
        word = text.split(None, 1)[0].lower() if text else ""
        if word == "localcmd":
            self._local_command(text[len(word) :].strip())
            return
        if word == "send":
            self._send_file(text[len(word) :].strip().strip('"'))
            return
        if word == "walkthrough":
            self._start_local_walkthrough()
            return
        self.on_typed_local(line)
        if self._channel is not None:
            self.command_queue.put_nowait(line)
            return
        question = self.bridge.pending_question() if self.bridge else None
        if not question:
            self._print(
                "the coordinator isn't connected, commands work again once it's back"
            )
            return
        words = line.split()
        choice = words[1] if len(words) == 2 and words[0].lower() == "answer" else line
        choice = choice.strip().lower()
        if choice not in question["choices"]:
            self._print(f"{choice!r} is not one of {'/'.join(question['choices'])}")
            return
        self.bridge.on_answer({"id": question["id"], "choice": choice})  # type: ignore[union-attr]
        self._print(f"{choice} answered here, the coordinator isn't connected")
        self.log("INFO", f"answered {choice} here while the coordinator was away")

    def _leave_after(self, channel, seconds: float) -> None:
        async def leave():
            await asyncio.sleep(seconds)
            channel.close()

        task = asyncio.get_running_loop().create_task(leave())
        self._leaving = task

    def send_threadsafe(self, message: dict, keep: bool = False) -> None:
        """Send to the coordinator from another thread.

        Dropped if disconnected, unless `keep`, then sent once connected again.
        """
        loop, channel = self._loop, self._channel
        if loop and channel:
            asyncio.run_coroutine_threadsafe(self._send_quietly(channel, message), loop)
        elif keep:
            self._outbox.append(message)

    @staticmethod
    async def _send_quietly(channel, message: dict) -> None:
        with contextlib.suppress(ConnectionError, OSError):
            await channel.send(message)

    def _start_share_setup(self) -> None:
        """Set up the share once connected, its questions answered anywhere, then
        offer it to the coordinator.
        """
        self._share_setup_started = True

        def run():
            try:
                offer = self.share_setup_fn(self.bridge.ask)  # type: ignore[misc,union-attr]
            except Exception as err:  # pylint: disable=broad-exception-caught
                logging.exception("share setup failed")
                self.output(f"share setup failed: {err}")
                return
            self.share_offer = offer
            self.send_threadsafe({"type": "share_offer", **offer}, keep=True)

        threading.Thread(target=run, daemon=True).start()

    def _start_walkthrough(self, walk=None) -> None:
        """Run the walkthrough, or `walk` like a dry run, in its own thread."""
        walk = walk or self.walkthrough

        def run():
            try:
                walk(self.bridge)
            except Exception as err:  # pylint: disable=broad-exception-caught
                logging.exception("walkthrough failed")
                self.output(f"walkthrough failed: {err}")
            finally:
                self._walk_running.clear()
            self.send_threadsafe({"type": "walkthrough_finished"})

        if walk is self.walkthrough:
            self._walkthrough_started = True
        self._walk_running.set()
        threading.Thread(target=run, daemon=True).start()

    async def _handle_session_message(self, channel, message: dict) -> None:
        """Questions, halts, state, diagnostics and actions."""
        kind = message.get("type")
        loop = asyncio.get_running_loop()
        if kind == "answer" and self.bridge:
            self.bridge.on_answer(message)
        elif kind in ("halt", "continue") and self.bridge:
            self.bridge.set_halted(kind == "halt")
            if kind == "continue" and self._version_hold:
                # a person continued on the coordinator:
                self._version_hold = False
                self.bridge.set_hold(False)
            if kind == "halt":
                self.output(f"halted by {message.get('by')}: {message.get('reason')}")
        elif kind == "question":
            self._print(
                f"QUESTION from {clean_log_text(message.get('node', ''), 80)}:"
                f" {clean_log_text(message.get('prompt', ''))}"
                f" [{'/'.join(clean_log_text(c, 40) for c in message.get('choices') or [])}]"
            )
        elif kind == "state_request":
            state = {
                "node": self.name,
                "roles": self.roles,
                "walkthrough": (self.bridge.state if self.bridge else None),
                "question": (self.bridge.pending_question() if self.bridge else None),
            }
            await channel.send(
                {"type": "state_reply", "id": message.get("id"), "data": redact(state)}
            )
        elif kind == "suggestion":
            # only shown: it runs if the person here types it with localcmd
            command = clean_suggestion(message.get("command", ""))
            by = clean_log_text(message.get("by", ""), 80)
            self._print(f"SUGGESTED by {by}: {command}")
            self._print(f"to run it, type: localcmd {command}")
            self.log("INFO", f"{by} suggested: {command}")
        elif kind == "backup_request":
            backup: dict
            if not self.backup_fn:
                backup = {"error": f"{self.name} isn't the root server"}
            elif self._walk_running.is_set():
                backup = {
                    "error": f"a walkthrough is running on {self.name}, use its"
                    " backup step, or quit it first"
                }
            else:
                self._start_walkthrough(self.backup_fn)
                backup = {"started": True}
            await channel.send(
                {"type": "backup_reply", "id": message.get("id"), "data": backup}
            )
        elif kind == "dryrun_request":
            if not self.dry_run_fn:
                data: dict = {"error": f"{self.name} has no walkthrough to dry run"}
            elif self._walk_running.is_set():
                data = {"error": f"a walkthrough is already running on {self.name}"}
            else:
                self._start_walkthrough(self.dry_run_fn)
                data = {"started": True}
            await channel.send(
                {"type": "dryrun_reply", "id": message.get("id"), "data": data}
            )
        elif kind == "report_request":
            data = await loop.run_in_executor(None, self.build_node_report)
            await channel.send(
                {"type": "report_reply", "id": message.get("id"), "data": data}
            )
        elif kind == "diag_request":
            data = (
                await loop.run_in_executor(
                    None,
                    functools.partial(
                        run_node_diagnostics,
                        self.host,
                        str(message.get("check") or "all"),
                        self.sql_server,
                    ),
                )
                if self.host
                else {"error": "this node has nothing to check"}
            )
            await channel.send(
                {"type": "diag_reply", "id": message.get("id"), "data": data}
            )
        elif kind == "action":
            result = await loop.run_in_executor(
                None,
                run_node_action,
                self.host,
                self.roles,
                str(message.get("action", "")),
                message.get("params") or {},
                (self.share_offer or {}).get("folder"),
            )
            self.output(f"{message.get('action')} for {message.get('from')}: {result}")
            await channel.send(
                {"type": "action_result", "id": message.get("id"), **result}
            )
        elif kind == "action_result" and self.bridge:
            self.bridge.on_action_result(message)
        elif kind == "reply":
            self._print(
                f"{clean_log_text(message.get('kind', ''), 20)}"
                f" {clean_log_text(message.get('node', ''), 80)}:"
                f" {clean_log_text(json.dumps(message.get('data')))}"
            )

    def output(self, line: str) -> None:
        """Show a line here, and on a peer also send it to the coordinator."""
        self._print(line)
        if "console" not in self.roles:
            self.log("INFO", line)

    def log(self, level: str, message: str) -> None:
        """Send one log line to the coordinator, now or once connected again.

        Safe to call from any thread, like a logging handler.
        """
        self.log_seq += 1
        self.log_buffer.append(
            {
                "type": "log",
                "boot": self.log_boot,
                "seq": self.log_seq,
                "time": utc_now().isoformat(),
                "level": level,
                "message": clean_log_text(message),
            }
        )
        if self._loop and self._log_wakeup:
            with contextlib.suppress(RuntimeError):
                self._loop.call_soon_threadsafe(self._log_wakeup.set)

    async def _send_logs(self, channel) -> None:
        while True:
            for entry in list(self.log_buffer):
                if entry["seq"] > self._log_sent:
                    await channel.send(entry)
                    self._log_sent = entry["seq"]
            self._log_wakeup.clear()  # type: ignore[union-attr]
            if not any(e["seq"] > self._log_sent for e in list(self.log_buffer)):
                await self._log_wakeup.wait()  # type: ignore[union-attr]

    def _show_remote_log(self, message: dict) -> None:
        node = clean_log_text(message.get("node", ""), 80)
        entry = {
            "time": message.get("time"),
            "level": message.get("level"),
            "message": message.get("message", ""),
        }
        seq = message.get("seq")
        if self.log_store and isinstance(seq, int):
            if self.log_store.record(node, entry, seq=seq) is None:
                return  # already kept, from an earlier connection
        self._print(f"[{node}] {clean_log_text(entry['message'])}")

    def _take_coordinator_serial(self, err: "DifferentDeployment") -> bool:
        """Use the coordinator's serial when this node's was only a guess."""
        if self.serial_confirmed or not err.peer_serial:
            return False
        self.output(
            f"using the coordinator's masthead serial {err.peer_serial}, this"
            f" computer's BigFix client is for another deployment ({self.serial})"
        )
        self.serial = err.peer_serial
        self.serial_confirmed = True
        if self.password_for:
            self.password = self.password_for(self.serial)
        if self.on_serial:
            self.on_serial(self.serial)
        return True

    def _set_resume(self, token: Optional[dict]) -> None:
        self.resume = token
        if self.on_resume:
            self.on_resume(token)

    def _on_resume_expires(self, message: dict) -> None:
        """The coordinator slid this node's token: keep the same expiry."""
        if self.resume and message.get("id") == self.resume.get("id"):
            self._set_resume(dict(self.resume, expires=message.get("expires")))

    def _slide_resume(self) -> None:
        """On leaving, like the coordinator: a fresh window from now."""
        if self._resume_token():
            self._set_resume(
                dict(self.resume, expires=time.time() + RESUME_TOKEN_SECONDS)
            )

    def _resume_token(self) -> Optional[dict]:
        token = self.resume
        if token and time.time() < float(token.get("expires", 0)):
            return token
        return None

    def _password_for(self, peer: dict) -> bytes:
        token = self._resume_token()
        if token and peer.get("resume") == "accepted":
            return derive_resume_password(bytes.fromhex(token["secret"]), self.serial)
        if token:
            # unknown to the coordinator, or expired there: the code is needed
            self._set_resume(None)
        if self.password is None:
            raise NeedCode("this node needs the pairing code")
        return self.password

    async def _open(self, host: str, port: int):
        token = self._resume_token()
        hello = make_hello(
            self.name, self.roles, self.serial, token["id"] if token else None
        )
        try:
            channel, peer = await open_channel(host, port, self._password_for, hello)
        except WrongCode:
            if token:
                # a token the coordinator refused, never retried:
                self._set_resume(None)
            raise
        script = peer_script(peer)
        if script["fingerprint"] != script_fingerprint():
            self.output(
                f"WARNING: the coordinator runs script {script['version']}"
                f" ({script['fingerprint']}), this node runs {__version__}"
                f" ({script_fingerprint()}): update them so they run the same code"
            )
            if self.bridge and not self._version_hold:
                self._version_hold = True
                self.bridge.set_hold(True)
                self.output(
                    "paused for the version mismatch: type continue here, or a"
                    " person types continue on the coordinator, to go on anyway"
                )
        return channel

    async def connect(self, host: str, port: int, attempts: int = 1, delay: float = 5):
        """Connect and authenticate, retrying while the coordinator isn't up yet.

        With a resume token no code is needed; without one, or if the
        coordinator doesn't accept it, the code is asked for once.
        """
        if self.password is None and not self._resume_token() and self.prompt_code:
            # nothing to connect with yet, so ask now, not after a failed try:
            self.password = self.prompt_code()
        for attempt in range(1, attempts + 1):
            try:
                try:
                    try:
                        return await self._open(host, port)
                    except DifferentDeployment as err:
                        if not self._take_coordinator_serial(err):
                            raise
                        return await self._open(host, port)
                except NeedCode:
                    if not self.prompt_code:
                        raise
                    self.password = self.prompt_code()
                    return await self._open(host, port)
            except NotAllowed as err:
                if attempt == attempts:
                    raise
                self.output(f"{err}, retrying in {delay}s")
                await asyncio.sleep(delay)
            except (OSError, asyncio.TimeoutError) as err:
                if attempt == attempts:
                    raise
                self.output(
                    f"coordinator not reachable ({reach_error_text(err)}),"
                    f" retrying in {delay}s"
                )
                await asyncio.sleep(delay)
        raise ConnectionError(f"coordinator {host}:{port} not reachable")

    @property
    def command_queue(self) -> asyncio.Queue:
        """Commands typed here, for the coordinator."""
        if self._command_queue is None:
            self._command_queue = asyncio.Queue()
        return self._command_queue

    async def run(self, host: str, port: int, attempts: int = 1) -> None:
        """Serve the coordinator until it says bye."""
        self.command_queue  # pylint: disable=pointless-statement
        channel = await self.connect(host, port, attempts)
        sender = asyncio.create_task(self._send_commands(channel))
        self._loop = asyncio.get_running_loop()
        self._log_wakeup = asyncio.Event()
        self._channel = channel
        log_sender: Optional[asyncio.Task] = None
        try:
            while True:
                message = await channel.recv()
                kind = message.get("type")
                if kind == "welcome":
                    self.share = message.get("share") or {}
                    self.name = message.get("name") or self.name
                    # resend what the coordinator didn't keep, from this run:
                    ack = message.get("log_ack") or {}
                    self._log_sent = (
                        int(ack.get("seq", 0))
                        if ack.get("boot") == self.log_boot
                        else 0
                    )
                    if log_sender is None:
                        log_sender = asyncio.create_task(self._send_logs(channel))
                    if "console" in self.roles:
                        # live lines follow once the missed ones are sent:
                        await channel.send(
                            {
                                "type": "catch_up",
                                "since": (
                                    self.log_store.last_seqs()
                                    if self.log_store is not None
                                    else None
                                ),
                            }
                        )
                    if self.share_offer:
                        await channel.send({"type": "share_offer", **self.share_offer})
                    elif self.share_setup_fn and not self._share_setup_started:
                        self._start_share_setup()
                    while self._outbox:
                        await channel.send(self._outbox.popleft())
                    if self.oneshot_wait is not None:
                        self.received.append(
                            {"type": "welcome", "halted": message.get("halted")}
                        )
                        self._leave_after(channel, self.oneshot_wait)
                    if self.bridge:
                        self.bridge.set_halted(bool(message.get("halted")))
                        question = self.bridge.pending_question()
                        if question:
                            # asked before a reconnect, ask again:
                            await channel.send({"type": "question", **question})
                        else:
                            # any question it had was answered here meanwhile:
                            await channel.send({"type": "question_cleared"})
                        # only with --walkthrough, a node that only dry runs
                        # waits for `dryrun <node>`:
                        if self.walkthrough and not self._walkthrough_started:
                            self._start_walkthrough()
                    self.output(
                        f"connected as {self.name}, share {self.share.get('unc')}"
                    )
                    self._ask_missing_password()
                    if self.read_stdin and not self._stdin_started:
                        self._stdin_started = True
                        # NOTE: only after any prompts, so they don't compete for input:
                        threading.Thread(
                            target=_read_stdin_commands,
                            args=(self.on_typed, asyncio.get_running_loop()),
                            daemon=True,
                        ).start()
                        self.output(f"commands: {SESSION_COMMANDS}")
                    for command in self.commands or []:
                        await self.command_queue.put(command)
                elif kind == "resume_expires":
                    self._on_resume_expires(message)
                elif kind == "resume":
                    self._set_resume(
                        {
                            "id": message.get("id"),
                            "secret": message.get("secret"),
                            "expires": message.get("expires"),
                        }
                    )
                elif kind == "diagnose" and "console" not in self.roles:
                    await self._diagnose(channel)
                elif kind == "result":
                    for line in format_findings(message["node"], message["result"]):
                        self.output(line)
                elif kind == "status":
                    for line in message.get("lines", []):
                        self._print(clean_log_text(line))
                elif kind == "log":
                    self._show_remote_log(message)
                elif kind == "artifact" and self.log_store is not None:
                    node = clean_log_text(message.get("node", ""), 80)
                    path = save_artifact(
                        self.log_store.folder,
                        node,
                        str(message.get("kind", "")),
                        str(message.get("text", "")),
                    )
                    if path:
                        self._print(f"{node}'s {message.get('kind')} saved to {path}")
                elif kind == "share":
                    self.share = message.get("share") or {}
                    self.output(f"share is now {self.share.get('unc')}")
                    self._ask_missing_password()
                if self.oneshot_wait is not None and kind in (
                    "reply",
                    "status",
                    "question",
                ):
                    self.received.append(redact(message))
                    if kind in ("reply", "status"):
                        self._leave_after(channel, 0.3)
                if kind in (
                    "answer",
                    "halt",
                    "continue",
                    "question",
                    "state_request",
                    "diag_request",
                    "report_request",
                    "dryrun_request",
                    "backup_request",
                    "suggestion",
                    "action",
                    "action_result",
                    "reply",
                ):
                    await self._handle_session_message(channel, message)
                elif kind == "bye":
                    self.finished = True
                    self.output("coordinator finished the session")
                    self._set_resume(None)
                    return
        except (asyncio.IncompleteReadError, ConnectionError):
            self.output("coordinator disconnected")
            self._slide_resume()
        finally:
            self._channel = None
            sender.cancel()
            if log_sender:
                log_sender.cancel()
            channel.close()

    async def _send_commands(self, channel) -> None:
        while True:
            command = await self.command_queue.get()
            await channel.send({"type": "command", "command": command})

    def _ask_missing_password(self) -> None:
        """Ask for the share password once, if the coordinator didn't send one."""
        user = self.share.get("user")
        if (
            "console" not in self.roles
            and user
            and self.share.get("password") is None
            and self.prompt_password
        ):
            self.share["password"] = self.prompt_password(user)

    async def _diagnose(self, channel) -> None:
        user = self.share.get("user")
        password = self.share.get("password")
        findings = await asyncio.get_running_loop().run_in_executor(
            None,
            diagnose_share_access,
            self.host,
            str(self.share.get("unc") or ""),
            user,
            password,
            self.sql_server,
        )
        result = summarize_findings(findings)
        for line in format_findings(self.name, result):
            self.output(line)
        await channel.send({"type": "share_result", **result})


def save_session_results(state: dict, results: dict) -> None:
    """Keep each node's share check results in the state file."""
    state.setdefault("share", {})["results"] = results


def _read_stdin_commands(handle, loop) -> None:
    """Feed typed commands into the event loop, from a thread."""
    while True:
        try:
            line = input()
        except EOFError:
            return
        if line.strip():
            loop.call_soon_threadsafe(handle, line.strip())


def _parse_address(value: str, default_port: int) -> tuple:
    host, _, port = value.rpartition(":")
    if not host:
        return value, default_port
    return host, int(port)


def run_share_session(args, bes_conn, host) -> int:
    """The --share-session mode: as coordinator, peer or console, auto detected.

    Everything has a default: the role, the share, the addresses and the
    pairing code, so on most nodes `--share-session` is all that's needed.
    """
    require_session_packages()
    saved_path = session_state_path(args.state_file)
    saved = load_state(saved_path)
    serial, serial_confirmed = session_masthead_serial(
        args.masthead_serial, bes_conn, CLIENT_MASTHEAD_PATHS, saved
    )
    save_state(saved_path, saved)
    psk, psk_source = load_psk(os.environ, args.psk_file)
    given_code = args.pairing_code
    node = args.node or (
        "coordinator" if args.listen else "console" if args.command else None
    )
    share_offer = None
    if node is None:
        # the Hyper-V host joins a running coordinator, else coordinates:
        node, found = asyncio.run(
            choose_session_node(host, serial, discover_coordinator, args.coordinator)
        )
        if found and not args.coordinator:
            args.coordinator = f"{found[0]}:{found[1]}"
    print(
        f"share session as {node}, masthead serial {serial}, script {__version__}"
        f" {script_fingerprint()}"
    )
    explain_rest(bes_conn)
    if node == "coordinator":
        return _run_coordinator(
            args, bes_conn, host, serial, psk, psk_source, given_code
        )
    share_setup = None
    if node == "share_owner":

        def setup_owned_share(ask) -> dict:
            # after connecting, so its questions can be answered anywhere:
            state = load_state(args.state_file)
            state.setdefault("run_id", utc_now().strftime("%Y%m%d%H%M%SZ"))
            root_ip = _root_ip_from_rest(bes_conn) or discover_root_ip(
                CLIENT_MASTHEAD_PATHS
            )
            plan, share = _prepare_share(args, host, state, root_ip, None, ask=ask)
            save_state(args.state_file, state)
            return {
                "unc": plan["unc"] if plan else args.share_unc,
                # kept here to check backups locally, the coordinator ignores it:
                "folder": plan["folder"] if plan else None,
                **share,
            }

        share_setup = setup_owned_share

    return _run_node(
        args,
        bes_conn,
        host,
        node,
        serial,
        psk,
        given_code,
        share_offer=share_offer,
        share_setup=share_setup,
        serial_confirmed=serial_confirmed,
    )


async def choose_session_node(
    host, serial: str, discover, explicit: Optional[str] = None
) -> tuple:
    """This computer's part in the session, and a coordinator to join if any.

    The Hyper-V host joins a coordinator that's already running, given by
    --coordinator or found by broadcast, as the share owner. It only
    coordinates itself when none is given or answers.
    """
    if not host.is_windows():
        return "console", None
    if _probe(host.powershell_json, PS_HYPERV_HOST) is True:
        if explicit:
            return "share_owner", _parse_address(explicit, DEFAULT_PORT)
        found = await discover(serial)
        return ("share_owner", found) if found else ("coordinator", None)
    return "peer", None


MACOS_FIREWALL = "/usr/libexec/ApplicationFirewall/socketfilterfw"


def macos_firewall_enabled(run) -> Optional[bool]:
    """Whether the macOS application firewall is on, None if it can't be told."""
    try:
        output = str(run([MACOS_FIREWALL, "--getglobalstate"])).lower()
    except Exception:  # pylint: disable=broad-exception-caught
        return None
    if "enabled" in output:
        return True
    if "disabled" in output:
        return False
    return None


def oneshot_resume(state: dict) -> Optional[dict]:
    """The token a one-shot command connects with: this computer's console's, if
    it has one, else its own.

    The coordinator gives it its own name either way.
    """
    return state.get("session_resume_console") or state.get("session_resume_oneshot")


def save_oneshot_token(state: dict, token: Optional[dict]) -> None:
    """Keep a token issued to a one-shot apart, never changing the console's."""
    if token:
        state["session_resume_oneshot"] = token
    else:
        state.pop("session_resume_oneshot", None)


class QuietConnectionErrors(logging.Filter):
    """Besapi's connection failures as a one line warning, not a traceback: the
    root server being down or rebooting is expected during an upgrade.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        from_plugin_utilities = record.name == "besapi.plugin_utilities" or (
            record.pathname.replace("\\", "/").endswith("besapi/plugin_utilities.py")
        )
        if from_plugin_utilities and record.levelno >= logging.ERROR:
            if record.exc_info and record.exc_info[1] is not None:
                record.msg = f"{record.getMessage()} ({record.exc_info[1]})"
                record.args = None
            record.exc_info = None
            record.exc_text = None
            record.levelno = logging.WARNING
            record.levelname = "WARNING"
        return True


def install_quiet_connection_errors() -> None:
    """Quiet besapi's connection failures, see QuietConnectionErrors.

    NOTE: on besapi.plugin_utilities' own logger, which it logs through since
    besapi 4.4.13: a filter on the root logger never sees records that only
    propagate to root's handlers from a named logger.
    """
    logging.getLogger("besapi.plugin_utilities").addFilter(QuietConnectionErrors())


def make_connection_safe() -> None:
    """Make besapi's connection attempts return None instead of raising, like on
    a timeout while the root server is down, so the session joins anyway.
    """
    utilities = besapi.plugin_utilities
    original = utilities.get_besapi_connection
    if getattr(original, "upgrade_safe", False):
        return

    def safe_connection(args=None):
        try:
            return original(args)
        except Exception as err:  # pylint: disable=broad-exception-caught
            logging.warning("BigFix REST connection failed: %s", err)
            return None

    safe_connection.upgrade_safe = True  # type: ignore[attr-defined]
    utilities.get_besapi_connection = safe_connection


def session_masthead_serial(
    override, bes_conn, masthead_paths: List[str], state: dict
) -> Tuple[str, bool]:
    """The masthead serial, and whether it's confirmed.

    From --masthead-serial, REST, or one saved before, which are confirmed. Else
    this computer's client masthead, only a guess: its client can be for another
    deployment, so the coordinator's serial is taken if it differs.
    """
    if override:
        return str(override), True
    rest_serial: Optional[str] = None
    if bes_conn is not None:
        with contextlib.suppress(SystemExit):
            rest_serial = resolve_masthead_serial(None, bes_conn, [])
    if rest_serial:
        state["masthead_serial"] = rest_serial
        return rest_serial, True
    if state.get("masthead_serial"):
        # from REST or the coordinator before, this computer's client can be for
        # another deployment:
        return str(state["masthead_serial"]), True
    local = next(
        (found for found in (read_masthead_serial(p) for p in masthead_paths) if found),
        None,
    )
    if local:
        # only a guess, the coordinator's serial is taken if it differs:
        return local, False
    raise SystemExit(
        "no masthead serial found: give --masthead-serial, or a REST connection"
    )


def ask_pairing_code() -> str:
    """The pairing code, typed by the person here."""
    try:
        return input("Pairing code shown on the coordinator: ").strip()
    except EOFError as err:
        raise SystemExit(
            "no pairing code given: type the code the coordinator shows, or set"
            f" {PSK_ENV_VAR} on every node"
        ) from err


def explain_rest(bes_conn) -> None:
    """Say plainly when the session starts without BigFix REST."""
    if bes_conn is None:
        print(
            "BigFix REST isn't reachable now (is the root server up?), joining the"
            " session anyway, REST checks retry later"
        )


class RestConnection:
    """The BigFix REST connection, tried again when it's needed and missing, no
    more often than every `retry` seconds, and kept once it works.
    """

    def __init__(self, args, conn=None, connect=None, now=time.monotonic, retry=30):
        # pylint: disable=too-many-arguments
        self.args = args
        self.conn = conn
        self.connect = connect or besapi.plugin_utilities.get_besapi_connection
        self.now = now
        self.retry = retry
        self._last_try: Optional[float] = None

    def get(self):
        """The connection, or None while the root server can't be reached."""
        if self.conn is None and (
            self._last_try is None or self.now() - self._last_try >= self.retry
        ):
            self._last_try = self.now()
            self.conn = self.connect(self.args)
            if self.conn is not None:
                logging.info("BigFix REST is reachable again")
        return self.conn


def session_state_path(state_file: str) -> str:
    """Where a node keeps its session token, apart from the walkthrough's state."""
    for suffix in (".state.json", ".json"):
        if state_file.endswith(suffix):
            return state_file[: -len(suffix)] + ".session.json"
    return state_file + ".session.json"


def session_roles(host, node: str, oneshot: bool = False) -> List[str]:
    """This node's roles in the session: root, hyperv, peer or console."""
    if node == "console":
        return ["console", "oneshot"] if oneshot else ["console"]
    if node == "share_owner":
        return ["hyperv", "share_owner"]
    if is_local_root_server(host):
        return ["root"]
    if _probe(host.powershell_json, PS_HYPERV_HOST) is True:
        return ["hyperv"]
    return ["peer"]


def _root_ip_from_rest(bes_conn) -> Optional[str]:
    if bes_conn is None:
        return None
    addresses = _get(_probe(_root_server, bes_conn), "properties", "IP Address")
    return str(addresses[0]) if addresses else None


def local_subnets(host_ips: Any) -> List[str]:
    """This computer's own IPv4 subnets, without loopback or link-local."""
    subnets = []
    for network in _host_networks(host_ips):
        if network.is_loopback or network.is_link_local:
            continue
        subnets.append(str(network))
    return list(dict.fromkeys(subnets))


def coordinator_allow(
    given: List[str], host_ips: Any, root_ip: Optional[str], saved: List[str]
) -> List[str]:
    """Who may connect: --allow if given, else this computer's own subnets and
    the root server, plus what `allow` added.

    The pairing code still guards
    joining, this only narrows who can try.
    """
    if given:
        base = list(given)
    else:
        base = local_subnets(host_ips) + ([root_ip] if root_ip else [])
    return list(dict.fromkeys(base + list(saved or [])))


def share_firewall_peers(root_ip: Optional[str], allow: List[str]) -> List[str]:
    """Who the share's SMB firewall rule opens to: the root server and every
    allowed address or network.
    """
    return list(dict.fromkeys(([root_ip] if root_ip else []) + list(allow)))


def share_setup_confirm(args, ask=None):
    """How the share's setup steps are agreed: done without asking, each said
    as it's done, unless --share-confirm asks for them one by one.
    """
    if getattr(args, "share_confirm", False):
        return lambda prompt: (ask or _ask)(prompt, ["yes", "no"], "yes") == "yes"

    def go_ahead(prompt: str) -> bool:
        print(f"{prompt} yes (give --share-confirm to be asked)")
        return True

    return go_ahead


def _prepare_share(args, host, state: dict, root_ip, listen_port, ask=None) -> tuple:
    """Plan the backup share, and set it up if it's on this computer.

    Returns the plan (None when another node will offer the share) and the
    credentials to hand to the nodes.
    """
    # pylint: disable=too-many-arguments
    host_ips = _probe(host.powershell_json, PS_HOST_IPS) if host.is_windows() else []
    if not host.is_windows() and not args.share_unc:
        print(
            "backup share: not set up yet, the Hyper-V host sets it up and offers it"
            " when it joins (or give --share-unc)"
        )
        return None, {"user": None, "password": None}
    plan = plan_share(
        host,
        args.share_unc,
        root_ip,
        host_ips,
        socket.gethostname(),
        ask or _ask,
        args.share_folder,
    )
    print(
        f"backup share: {plan['unc']}"
        + (f" ({plan['folder']})" if plan["folder"] else "")
    )

    peers = share_firewall_peers(root_ip, args.allow or [])
    share: Dict[str, Optional[str]] = {"user": None, "password": None}
    if plan["folder"]:
        if not host.is_admin():
            raise SystemExit("setting up the share needs an elevated prompt")
        spec = {
            "share_name": plan["share_name"],
            "folder": plan["folder"],
            "account": args.share_account,
            "peers": peers,
            # None on a share owner, whose coordinator is on another computer:
            "coordinator_port": listen_port,
            "coordinator_remote": ["LocalSubnet"] + list(args.allow or []),
        }
        share = setup_share_owner(
            host,
            spec,
            state,
            state["run_id"],
            share_setup_confirm(args, ask),
            args.dry_run,
            socket.gethostname(),
        )
        save_state(args.state_file, state)
    elif args.backup_share_user:
        share = {
            "user": args.backup_share_user,
            "password": getpass.getpass(
                f"Password for {args.backup_share_user}, to give to the nodes: "
            ),
        }

    return plan, share


def _explain_reachability(root_ip: Optional[str], listen_port: int) -> None:
    """On a Mac or Linux coordinator, how the nodes reach it, and what can stop
    them.
    """
    address = None
    with contextlib.suppress(OSError):
        # no packet is sent, this only picks the address facing the root server:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect((root_ip or "192.0.2.1", 9))
            address = probe.getsockname()[0]
    print(
        f"nodes connect to {address or socket.gethostname()}:{listen_port}, or"
        " find it by broadcast on the same subnet"
    )
    if sys.platform == "darwin" and macos_firewall_enabled(
        lambda cmd: subprocess.run(  # nosec B603
            cmd, capture_output=True, text=True, check=False, timeout=10
        ).stdout
    ):
        print(
            "WARNING: the macOS application firewall is on: allow incoming"
            " connections for Python when macOS asks, or in System Settings,"
            " Network, Firewall. If nodes still can't connect, stop here and run"
            " --share-session on the Hyper-V host, which then coordinates"
        )


def _run_coordinator(args, bes_conn, host, serial, psk, psk_source, given_code) -> int:
    # pylint: disable=too-many-arguments,too-many-locals
    state = load_state(args.state_file)
    state.setdefault("run_id", utc_now().strftime("%Y%m%d%H%M%SZ"))
    listen_host, listen_port = _parse_address(
        args.listen or f"0.0.0.0:{DEFAULT_PORT}", DEFAULT_PORT
    )
    root_ip = _root_ip_from_rest(bes_conn) or discover_root_ip(CLIENT_MASTHEAD_PATHS)
    print(f"root server: {root_ip or 'not found, give --allow with its address'}")
    host_ips = _probe(host.powershell_json, PS_HOST_IPS) if host.is_windows() else []
    given_allow = list(args.allow or [])
    args.allow = coordinator_allow(
        given_allow, host_ips, root_ip, state.get("session_allow", [])
    )
    if args.allow:
        print(
            "nodes may connect from: "
            + ", ".join(args.allow)
            + ("" if given_allow else " (this computer's subnets, --allow narrows it)")
            + ". Add more while running with: allow <address or network>"
        )
    else:
        print(
            "nodes may connect from anywhere: this computer's subnets couldn't be"
            " read. The pairing code still guards joining, --allow narrows it"
        )
    plan, share = _prepare_share(args, host, state, root_ip, listen_port)
    if not host.is_windows():
        _explain_reachability(root_ip, listen_port)

    pairing_code = session_pairing_code(state, given_code, psk_source, time.time())
    tokens = state.setdefault("session_tokens", {})
    save_state(args.state_file, state)
    if pairing_code and pairing_code != given_code:
        print(
            f"\n    pairing code: {pairing_code}\n    the other nodes ask for it once,"
            " and rejoin after a reboot without it\n"
        )
    password = derive_password(psk, serial, pairing_code)

    def save_halt(halted: Optional[dict]) -> None:
        if halted:
            state["session_halted"] = halted
        else:
            state.pop("session_halted", None)
        save_state(args.state_file, state)

    if state.get("session_halted"):
        print(
            f"still halted by {state['session_halted'].get('by')}:"
            f" {state['session_halted'].get('reason')}, use continue to resume"
        )

    def save_allow(entries: List[str]) -> Optional[str]:
        # kept, so a restart still lets them in:
        state["session_allow"] = list(entries)
        save_state(args.state_file, state)
        if not (plan and plan.get("folder") and host.is_windows()) or args.dry_run:
            return None
        smb = share_firewall_peers(root_ip, entries)
        try:
            host.run(firewall_allow_update_command(state["run_id"], 445, smb, "SMB"))
            host.run(
                firewall_allow_update_command(
                    state["run_id"],
                    listen_port,
                    ["LocalSubnet"] + entries,
                    "coordinator",
                )
            )
        except Exception as err:  # pylint: disable=broad-exception-caught
            return f"WARNING: the firewall rules weren't updated: {err}"
        return "firewall rules updated for SMB 445 and the coordinator's port"

    async def serve():
        coordinator = ShareSessionCoordinator(
            share=share,
            output=print,
            password=password,
            serial=serial,
            share_unc=plan["unc"] if plan else None,
            # worked out above, with what `allow` added before a restart:
            allow=list(args.allow or []),
            tokens=tokens,
            on_tokens=lambda _tokens: save_state(args.state_file, state),
            log_store=NodeLogStore(args.log_dir),
            halted=state.get("session_halted"),
            on_halt=save_halt,
            share_folder=plan["folder"] if plan else None,
            on_allow=save_allow,
            on_activity=lambda: (
                slide_session_code(state),
                save_state(args.state_file, state),
            ),
        )
        server = await coordinator.start(listen_host, listen_port)
        discovery = None
        try:
            discovery = await serve_discovery(
                serial, listen_port, listen_host, listen_port
            )
        except OSError as err:
            print(f"discovery is off ({err}), nodes need --coordinator")
        print(f"node logs: {os.path.abspath(args.log_dir)}, a file per node")
        print(
            f"listening on {listen_host}:{listen_port}. On the other computers run:"
            f" {os.path.basename(__file__)} --share-session"
        )
        print(f"commands: {SESSION_COMMANDS}")
        queue: asyncio.Queue = asyncio.Queue()
        loop = asyncio.get_running_loop()
        threading.Thread(
            target=_read_stdin_commands, args=(queue.put_nowait, loop), daemon=True
        ).start()
        try:
            while not coordinator.done.is_set():
                getter = asyncio.create_task(queue.get())
                finished = asyncio.create_task(coordinator.done.wait())
                done, _ = await asyncio.wait(
                    {getter, finished}, return_when=asyncio.FIRST_COMPLETED
                )
                if getter in done:
                    await coordinator.handle_command(getter.result(), "coordinator")
                else:
                    getter.cancel()
        finally:
            if not coordinator.done.is_set():
                # stopped, not ended: the nodes rejoin without the code later
                coordinator.slide_all()
        server.close()
        if discovery:
            discovery.close()
        save_session_results(state, coordinator.results)
        end_session_state(state)
        save_state(args.state_file, state)

    asyncio.run(serve())
    print("after the upgrade, remove what was set up with --share-cleanup here")
    return 0


def _run_node(
    args,
    bes_conn,
    host,
    node,
    serial,
    psk,
    given_code,
    share_offer=None,
    share_setup=None,
    serial_confirmed=True,
) -> int:
    # pylint: disable=too-many-arguments,too-many-locals,too-many-statements
    if node == "peer" and not host.is_windows():
        raise SystemExit(
            "a peer checks the share with Windows SMB, on this computer use"
            " --node console to watch and send commands"
        )
    roles = session_roles(host, node, oneshot=bool(getattr(args, "command", None)))
    sql_server = None
    if "root" in roles and host.is_admin():
        dsns = _probe(_bigfix_dsns, host)
        sql_server = _bigfix_sql_server(dsns) if "error" not in dsns else None
    session_path = session_state_path(args.state_file)
    state = load_state(session_path)
    resume_key = f"session_resume_{node}"

    def on_resume(token: Optional[dict]) -> None:
        # kept as is, it's only good for this one short session:
        if token:
            state[resume_key] = token
        else:
            state.pop(resume_key, None)
        save_state(session_path, state)

    rest = RestConnection(args, bes_conn)

    def node_report() -> dict:
        return build_report(
            rest.get(),
            host,
            load_compat(args.compat_file),
            _target_from_args(args),
            args.sql_instance,
            args.redact_hosts,
            args.vm_name,
        )

    walkthrough = None
    real_walkthrough = None
    if "root" in roles or "hyperv" in roles:

        def session_walkthrough(bridge) -> None:
            tee.claim()
            run_walkthrough(
                args, rest.get(), host, load_compat(args.compat_file), session=bridge
            )

        real_walkthrough = session_walkthrough
        if args.walkthrough:
            walkthrough = session_walkthrough

    dry_run_fn = None
    if "root" in roles or "hyperv" in roles:

        def session_dry_run(bridge) -> None:
            # `dryrun <node>` from any terminal, changing nothing here:
            tee.claim()
            dry_args = types.SimpleNamespace(**dict(vars(args), dry_run=True))
            run_walkthrough(
                dry_args,
                rest.get(),
                host,
                load_compat(args.compat_file),
                session=bridge,
            )

        dry_run_fn = session_dry_run

    backup_fn = None
    if "root" in roles:

        def session_backup(bridge) -> None:
            tee.claim()
            run_backup_now(args, rest.get(), host, bridge)

        backup_fn = session_backup

    codes = {"code": given_code, "serial": serial}

    def password_for(for_serial: str) -> Optional[bytes]:
        if not psk and not codes["code"]:
            return None
        return derive_password(psk, for_serial, codes["code"])

    def prompt_code() -> bytes:
        codes["code"] = ask_pairing_code()
        return password_for(codes["serial"])  # type: ignore[return-value]

    def on_serial(new_serial: str) -> None:
        # from the coordinator, confirmed, kept for when REST is down:
        codes["serial"] = new_serial
        state["masthead_serial"] = new_serial
        save_state(session_path, state)

    password = password_for(serial)

    def save_oneshot(token: Optional[dict]) -> None:
        # its own token, the console's is never changed by a one-shot:
        save_oneshot_token(state, token)
        save_state(session_path, state)

    async def oneshot() -> dict:
        coord_host, coord_port = await find_coordinator(
            args.coordinator, serial, discover_coordinator
        )
        return await run_oneshot_command(
            coord_host,
            coord_port,
            args.command,
            wait=args.wait,
            name=args.oneshot_name or f"{default_node_id()}-oneshot",
            password=password,
            serial=serial,
            serial_confirmed=serial_confirmed,
            password_for=password_for,
            on_serial=on_serial,
            resume=oneshot_resume(state),
            on_resume=save_oneshot,
            prompt_code=prompt_code,
        )

    async def serve_node():
        coord_host, coord_port = await find_coordinator(
            args.coordinator, serial, discover_coordinator
        )
        print(f"coordinator: {coord_host}:{coord_port}")
        node_obj = ShareSessionNode(
            default_node_id(),
            roles,
            None if node == "console" else host,
            output=print,
            prompt_password=lambda user: getpass.getpass(
                f"Password for {user} on the share: "
            ),
            sql_server=sql_server,
            read_stdin=True,
            password=password,
            serial=serial,
            serial_confirmed=serial_confirmed,
            password_for=password_for,
            on_serial=on_serial,
            resume=state.get(resume_key),
            on_resume=on_resume,
            prompt_code=prompt_code,
            log_store=NodeLogStore(args.log_dir) if node == "console" else None,
            walkthrough=walkthrough,
            share_offer=share_offer,
            share_setup_fn=share_setup,
            report_fn=None if node == "console" else node_report,
            dry_run_fn=dry_run_fn,
            backup_fn=backup_fn,
            walkthrough_fn=real_walkthrough,
            localcmd_timeout=args.localcmd_timeout,
        )
        if node == "console":
            print(f"node logs: {os.path.abspath(args.log_dir)}, a file per node")
        else:
            logging.getLogger().addHandler(NodeLogHandler(node_obj))
            tee.node = node_obj
        # a coordinator that restarts is rejoined, until it ends the session:
        while True:
            await node_obj.run(coord_host, coord_port, attempts=120)
            if node_obj.finished:
                return
            await asyncio.sleep(5)

    if args.command:
        try:
            result = asyncio.run(oneshot())
        except HandshakeError as err:
            raise SystemExit(f"could not join the session: {err}") from err
        if args.json:
            # the real stdout, main sends everything else to stderr for --json:
            (sys.__stdout__ or sys.stdout).write(
                json.dumps(result, indent=2, default=str) + "\n"
            )
        else:
            for line in result["lines"]:
                print(line)
        return 0

    tee = ThreadLogTee(sys.stdout, None)
    try:
        with contextlib.redirect_stdout(cast(TextIO, tee)):
            asyncio.run(serve_node())
    except HandshakeError as err:
        raise SystemExit(f"could not join the session: {err}") from err
    except OSError as err:
        raise SystemExit(f"could not reach the coordinator: {err}") from err
    return 0


# ---------------------------------------------------------------- main


def _target_from_args(args) -> dict:
    return {
        "windows": args.target_os,
        "mssql": args.target_sql,
        "bigfix": args.target_bigfix,
    }


def build_parser():
    """The plugin args plus this script's own."""
    parser = besapi.plugin_utilities.setup_plugin_argparse(
        description="Assess or walk through a BigFix root server in-place upgrade."
    )
    parser.add_argument(
        "--walkthrough",
        action="store_true",
        help="run the upgrade walkthrough, on the root server as admin",
    )
    parser.add_argument(
        "--report-file", help="write the JSON report here instead of stdout"
    )
    parser.add_argument(
        "--redact-hosts",
        action="store_true",
        help="also mask host names and IP addresses in the report",
    )
    parser.add_argument("--target-os", help="target Windows Server version, like 2022")
    parser.add_argument("--target-sql", help="target SQL Server version, like 2022")
    parser.add_argument(
        "--target-bigfix", help="minimum target BigFix version, like 11.0.6"
    )
    parser.add_argument(
        "--compat-file",
        help=f"compatibility data, default {COMPAT_FILE_NAME} next to this script",
    )
    parser.add_argument(
        "--command",
        help="with --share-session: connect as a one-shot console, run this one"
        " command, like 'state root' or 'halt <reason>', print what came back and"
        " leave",
    )
    parser.add_argument(
        "--wait",
        type=float,
        default=15,
        help="with --command, seconds to wait for the reply before leaving, default"
        " 15, it leaves sooner once the reply comes",
    )
    parser.add_argument(
        "--oneshot-name",
        help="with --command, the name this one-shot console has in the session,"
        " like claude, it can continue its own halt",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="with --command, print the result as JSON only, for a script or AI",
    )
    parser.add_argument(
        "--localcmd-timeout",
        type=float,
        default=300,
        help="in a session, seconds a command typed as `localcmd <command>` on a"
        " node may run, default 300",
    )
    parser.add_argument(
        "--rest-wait",
        type=float,
        default=600,
        help="in a real walkthrough, seconds validate waits for BigFix REST to"
        " answer after the services start, default 600",
    )
    parser.add_argument(
        "--heartbeat-wait",
        type=int,
        default=DEFAULT_HEARTBEAT_WAIT,
        help="on the Hyper-V host, seconds to wait for started VMs' heartbeats,"
        f" default {DEFAULT_HEARTBEAT_WAIT}",
    )
    parser.add_argument(
        "--db-compat-level",
        type=int,
        help="the compatibility level to raise BFEnterprise and BESReporting to,"
        " default the one BigFix needs",
    )
    parser.add_argument(
        "--log-dir",
        default=DEFAULT_LOG_DIR,
        help="on the coordinator and consoles, the folder for a log file per node,"
        f" default {DEFAULT_LOG_DIR}",
    )
    parser.add_argument(
        "--vm-name",
        action="append",
        help="on the Hyper-V host, a BigFix VM, if finding it by the root"
        " server's address doesn't work, can be given more than once",
    )
    parser.add_argument(
        "--sql-instance", help="SQL server BigFix uses, only if discovery gets it wrong"
    )
    parser.add_argument(
        "--state-file",
        default="bigfix_root_server_upgrade_win.state.json",
        help="walkthrough progress file",
    )
    parser.add_argument(
        "--backup-dir",
        help="walkthrough backups: a local folder or a UNC share path",
    )
    parser.add_argument(
        "--backup-download-cache",
        action="store_true",
        help="also back up wwwrootbes/bfmirror/downloads, the download cache"
        " BigFix can fetch again, left out by default",
    )
    parser.add_argument(
        "--backup-share-user",
        help="user to connect to a --backup-dir share as, the password is prompted",
    )
    parser.add_argument(
        "--staging-dir",
        help="local folder for SQL backups when SQL Server can't write to"
        " --backup-dir, default the instance's Backup folder",
    )
    parser.add_argument(
        "--step", help="walkthrough step id to start from, redoing it and later steps"
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="walkthrough prints commands instead of running them, asks nothing,"
        " and saves its output to --dry-run-file",
    )
    parser.add_argument(
        "--dry-run-file",
        default=DEFAULT_DRY_RUN_FILE,
        help="where a dry run saves its output",
    )
    session = parser.add_argument_group(
        "share session", "check and troubleshoot the backup share across nodes"
    )
    session.add_argument(
        "--share-session",
        action="store_true",
        help="run a share session as --node coordinator, peer or console",
    )
    session.add_argument(
        "--share-cleanup",
        action="store_true",
        help="on the share owner: remove the firewall rules, temporary account"
        " and share this tool created, never the folder",
    )
    session.add_argument(
        "--node",
        choices=["coordinator", "share_owner", "peer", "console"],
        help="default: coordinator with --listen, console with --command, else"
        " found: the Hyper-V host joins a running coordinator as share_owner or"
        " coordinates, other Windows computers are peers, others consoles",
    )
    session.add_argument("--listen", help="coordinator: address:port to listen on")
    session.add_argument(
        "--coordinator", help="peer or console: the coordinator's address:port"
    )
    session.add_argument(
        "--allow",
        action="append",
        help="coordinator: narrow who may connect to these addresses or networks,"
        " repeatable, also used for the firewall rules. Default: this computer's"
        " own subnets and the root server, the pairing code still guards joining",
    )
    session.add_argument(
        "--share-unc", help=r"coordinator: the backup share, like \\server\share"
    )
    session.add_argument(
        "--share-folder",
        help="coordinator: the local folder of the share, when it is on this host,"
        " to check and set it up",
    )
    session.add_argument(
        "--share-confirm",
        action="store_true",
        help="coordinator or share owner: ask before each share setup step, like"
        " the temporary account's new random password, instead of going ahead",
    )
    session.add_argument(
        "--share-account",
        default=SHARE_ACCOUNT,
        help="coordinator: the temporary local account for the share",
    )
    session.add_argument(
        "--pairing-code",
        help="the pairing code to use, instead of one the coordinator makes up"
        " when BIGFIX_UPGRADE_PSK isn't set",
    )
    session.add_argument("--psk-file", help="file with the preshared key")
    session.add_argument(
        "--masthead-serial", help="the deployment's masthead serial, if not found"
    )
    return parser


def interrupt_message(args) -> str:
    """What to say after Ctrl+C, for the mode that was running."""
    if args.share_session:
        return (
            "stopped. The session is kept: run the same command again to rejoin"
            " without the code, until the session is ended or 24 hours pass."
            " Use end on the coordinator to finish it."
        )
    if args.walkthrough:
        return (
            "stopped. The walkthrough's progress is saved, run the same command"
            " again to continue where it left off."
        )
    return "stopped."


def main():
    """Execution starts here."""
    parser = build_parser()
    args, _unknown = parser.parse_known_args()
    try:
        return _main(parser, args, LocalHost())
    except KeyboardInterrupt:
        # nothing is cleared, a session or walkthrough resumes from its state:
        print(f"\n{interrupt_message(args)}", file=sys.stderr)
        return 130


def _main(parser, args, host):
    # the root server can be down during an upgrade, so no connection tracebacks:
    install_quiet_connection_errors()
    make_connection_safe()
    if args.walkthrough and not args.share_session:
        with besapi.plugin_utilities.init_plugin(
            __version__, parser, require_connection=False
        ) as (args, bes_conn):
            compat = load_compat(args.compat_file)
            return run_walkthrough(args, bes_conn, host, compat)

    if args.share_cleanup:
        with besapi.plugin_utilities.init_plugin(
            __version__, parser, require_connection=False
        ) as (args, _bes_conn):
            if not host.is_admin():
                raise SystemExit("--share-cleanup needs an elevated prompt")
            state = load_state(args.state_file)
            cleanup_share_owner(
                host,
                state,
                confirm=lambda prompt: _ask(prompt, ["yes", "no"]) == "yes",
                dry_run=args.dry_run,
            )
            save_state(args.state_file, state)
            return 0

    if args.share_session:
        # with --json, stdout is only the result, besapi and progress go to stderr:
        quiet = (
            contextlib.redirect_stdout(sys.stderr)
            if args.json
            else (contextlib.nullcontext())
        )
        with quiet:
            with besapi.plugin_utilities.init_plugin(
                __version__, parser, require_connection=False
            ) as (args, bes_conn):
                return run_share_session(args, bes_conn, host)

    # keep stdout for the JSON report only, besapi prints connection messages:
    with contextlib.redirect_stdout(sys.stderr):
        with besapi.plugin_utilities.init_plugin(
            __version__, parser, require_connection=False
        ) as (args, bes_conn):
            compat = load_compat(args.compat_file)
            report = build_report(
                bes_conn,
                host,
                compat,
                _target_from_args(args),
                args.sql_instance,
                args.redact_hosts,
                args.vm_name,
            )

    output = json.dumps(report, indent=2, default=str)
    if args.report_file:
        with open(args.report_file, "w", encoding="utf-8") as report_file:
            report_file.write(output + "\n")
        print(f"report written to {args.report_file}", file=sys.stderr)
    else:
        print(output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
