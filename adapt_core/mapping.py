"""Map native log records to canonical event types (docs/data-contracts.md §3).

The tables are plain data; the small parsers below cover the log formats our decoys produce:
Windows (Security / Sysmon / PowerShell / System / WinRM), Samba AD (JSON auth audit + vfs full_audit),
OpenSSH ``sshd``, web access logs (combined format) and PostgreSQL / MySQL logs.

Honeytoken detection is a separate step (``flag_honeytokens``): it keeps the original event type and
sets ``is_honeytoken=True``, so e.g. a Kerberos ticket for a honey SPN is still a ``kerberos_service_ticket``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Optional

from .enums import EventType, Outcome
from .events import CanonicalEvent

E = EventType


@dataclass(frozen=True)
class MappedEvent:
    """Result of mapping one native record. Fields other than the type are optional extras."""

    event_type: EventType
    outcome: Outcome = Outcome.UNKNOWN
    native_event_id: Optional[str] = None
    account: Optional[str] = None
    src_ip: Optional[str] = None
    resource: Optional[str] = None
    command: Optional[str] = None


# --------------------------------------------------------------------------- Windows

WINDOWS_SECURITY_MAP: dict[int, EventType] = {
    4624: E.AUTH_SUCCESS,
    4625: E.AUTH_FAILURE,
    4771: E.AUTH_FAILURE,
    4768: E.KERBEROS_TGT_REQUEST,
    4769: E.KERBEROS_SERVICE_TICKET,
    4776: E.NTLM_AUTH,
    4672: E.PRIVILEGE_ASSIGNED,
    4798: E.ACCOUNT_ENUMERATION,
    4799: E.GROUP_ENUMERATION,
    4661: E.ACCOUNT_ENUMERATION,  # refined by object type below
    4688: E.PROCESS_START,
    5140: E.SHARE_ACCESS,
    5145: E.SHARE_ACCESS,
    4663: E.FILE_ACCESS,  # refined by access mask below
    4660: E.FILE_MODIFY,
    4697: E.SERVICE_INSTALL,
    7045: E.SERVICE_INSTALL,  # System channel
    4698: E.SCHEDULED_TASK,
    5156: E.NETWORK_CONNECTION,
}
SYSMON_MAP: dict[int, EventType] = {1: E.PROCESS_START, 3: E.NETWORK_CONNECTION, 11: E.FILE_ACCESS}
POWERSHELL_MAP: dict[int, EventType] = {4103: E.SCRIPT_EXEC, 4104: E.SCRIPT_EXEC}
WINRM_MAP: dict[int, EventType] = {91: E.REMOTE_SESSION}

_WINDOWS_FAILURE_IDS = {4625, 4771}
_WRITE_DELETE_MASKS = {"0x2", "0x4", "0x6", "0x10000", "0x40000"}  # WriteData, AppendData, DELETE, WRITE_DAC
_WRITE_WORDS = ("WriteData", "AppendData", "DELETE", "WRITE_DAC")


def map_windows_event(
    event_id: int, channel: Optional[str] = None, fields: Optional[Mapping[str, Any]] = None
) -> MappedEvent:
    """Map a Windows event (``EventID`` + ``Channel``) to a canonical type."""
    fields = fields or {}
    ch = (channel or "").lower()
    if "sysmon" in ch:
        table = SYSMON_MAP
    elif "powershell" in ch:
        table = POWERSHELL_MAP
    elif "winrm" in ch:
        table = WINRM_MAP
    else:
        table = WINDOWS_SECURITY_MAP
    etype = table.get(int(event_id), E.OTHER)

    if table is WINDOWS_SECURITY_MAP:
        if event_id == 4624 and str(fields.get("LogonType", "")) == "10":
            etype = E.REMOTE_SESSION
        elif event_id == 4661 and "group" in str(fields.get("ObjectType", "")).lower():
            etype = E.GROUP_ENUMERATION
        elif event_id == 4663:
            mask = str(fields.get("AccessMask", "")).lower()
            access = str(fields.get("AccessList", "")) + str(fields.get("Accesses", ""))
            if mask in _WRITE_DELETE_MASKS or any(w in access for w in _WRITE_WORDS):
                etype = E.FILE_MODIFY

    outcome = (
        Outcome.FAILURE if (table is WINDOWS_SECURITY_MAP and event_id in _WINDOWS_FAILURE_IDS) else Outcome.SUCCESS
    )
    if etype is E.OTHER:
        outcome = Outcome.UNKNOWN
    return MappedEvent(etype, outcome, native_event_id=str(event_id))


# --------------------------------------------------------------------------- Samba AD

_SAMBA_OK = "NT_STATUS_OK"
SAMBA_FULL_AUDIT_MAP: dict[str, EventType] = {
    "connect": E.SHARE_ACCESS,
    "openat": E.FILE_ACCESS,
    "pread": E.FILE_ACCESS,
    "pwrite": E.FILE_MODIFY,
    "unlinkat": E.FILE_MODIFY,
    "renameat": E.FILE_MODIFY,
    "mkdirat": E.FILE_MODIFY,
}


def map_samba_auth(record: Mapping[str, Any]) -> MappedEvent:
    """Map one Samba JSON audit record (``"type": "Authentication"`` or ``"dsdbChange"``-style)."""
    rtype = record.get("type")
    if rtype == "Authentication":
        auth = record.get("Authentication", {}) or {}
        ok = auth.get("status") == _SAMBA_OK
        outcome = Outcome.SUCCESS if ok else Outcome.FAILURE
        service = str(auth.get("serviceDescription", ""))
        desc = f"{auth.get('authDescription', '')} {auth.get('passwordType', '')}"
        if "kerberos" in service.lower():
            etype = E.KERBEROS_TGT_REQUEST
        elif "ntlm" in desc.lower():
            etype = E.NTLM_AUTH
        else:
            etype = E.AUTH_SUCCESS if ok else E.AUTH_FAILURE
        account = auth.get("clientAccount") or auth.get("becameAccount")
        remote = str(auth.get("remoteAddress", ""))
        ip = _samba_ip(remote)
        return MappedEvent(etype, outcome, native_event_id="samba:auth", account=account, src_ip=ip)
    if rtype in ("dsdbSearch", "ldapSearch"):
        q = str((record.get(rtype) or {}).get("filter", "")).lower()
        etype = E.GROUP_ENUMERATION if "group" in q else E.ACCOUNT_ENUMERATION
        return MappedEvent(etype, Outcome.SUCCESS, native_event_id=f"samba:{rtype}")
    return MappedEvent(E.OTHER, Outcome.UNKNOWN, native_event_id=f"samba:{rtype}")


def _samba_ip(remote: str) -> Optional[str]:
    # "ipv4:10.0.0.5:51234" or "ipv6:fe80::1:51234"
    m = re.match(r"^ipv4:([\d.]+):\d+$", remote)
    if m:
        return m.group(1)
    m = re.match(r"^ipv6:(.+):\d+$", remote)
    return m.group(1) if m else None


_FULL_AUDIT_RE = re.compile(
    r"smbd_audit:\s*(?P<user>[^|]*)\|(?P<ip>[^|]*)\|(?P<share>[^|]*)\|(?P<op>[a-z_]+)\|(?P<res>ok|fail)\|?(?P<path>.*)$"
)


def map_samba_full_audit(line: str) -> Optional[MappedEvent]:
    """Map a Samba ``vfs_full_audit`` line: ``smbd_audit: user|ip|share|op|ok|path``."""
    m = _FULL_AUDIT_RE.search(line)
    if not m:
        return None
    etype = SAMBA_FULL_AUDIT_MAP.get(m["op"], E.OTHER)
    outcome = Outcome.SUCCESS if m["res"] == "ok" else Outcome.FAILURE
    # openat lines carry an access mode first ("r|file" / "w|file"): keep only the path.
    resource = m["path"].strip("|").split("|")[-1].strip() or m["share"]
    return MappedEvent(
        etype,
        outcome,
        native_event_id=f"samba:{m['op']}",
        account=m["user"] or None,
        src_ip=m["ip"] or None,
        resource=resource or None,
    )


# --------------------------------------------------------------------------- SSH

_SSH_RULES: list[tuple[re.Pattern[str], EventType, Outcome, str]] = [
    (re.compile(r"Accepted \S+ for (?P<user>\S+) from (?P<ip>\S+)"), E.AUTH_SUCCESS, Outcome.SUCCESS, "sshd:accepted"),
    (
        re.compile(r"Failed \S+ for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)"),
        E.AUTH_FAILURE,
        Outcome.FAILURE,
        "sshd:failed_password",
    ),
    (re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>\S+)"), E.AUTH_FAILURE, Outcome.FAILURE, "sshd:invalid_user"),
    (re.compile(r"sudo:.*COMMAND=(?P<cmd>.+)$"), E.PROCESS_START, Outcome.SUCCESS, "sudo:command"),
    (
        re.compile(r"sudo:.*session opened for user (?P<user>\S+)"),
        E.PRIVILEGE_ASSIGNED,
        Outcome.SUCCESS,
        "sudo:session_opened",
    ),
    (
        re.compile(r"sshd\[\d+\]:.*session opened for user (?P<user>\S+)"),
        E.REMOTE_SESSION,
        Outcome.SUCCESS,
        "sshd:session_opened",
    ),
    (re.compile(r"(?:direct-tcpip|port forwarding)"), E.NETWORK_CONNECTION, Outcome.SUCCESS, "sshd:forwarding"),
    (
        re.compile(r"crontab\[\d+\]: \((?P<user>\S+)\) (?:REPLACE|BEGIN EDIT|END EDIT)"),
        E.SCHEDULED_TASK,
        Outcome.SUCCESS,
        "crontab:change",
    ),
]


def map_ssh_line(line: str) -> Optional[MappedEvent]:
    """Map one auth.log / journal line from sshd, sudo or crontab. Returns None if not recognised."""
    for pattern, etype, outcome, native in _SSH_RULES:
        m = pattern.search(line)
        if m:
            g = m.groupdict()
            user = g.get("user")
            if user:
                user = user.split("(")[0]  # "root(uid=0)" -> "root"
            return MappedEvent(
                etype,
                outcome,
                native_event_id=native,
                account=user,
                src_ip=g.get("ip"),
                command=(g.get("cmd") or "").strip() or None,
            )
    return None


# --------------------------------------------------------------------------- Web

_COMBINED_RE = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[[^\]]+\] "(?P<method>[A-Z]+) (?P<path>\S+)[^"]*" (?P<status>\d{3})'
)
DEFAULT_LOGIN_PATHS: tuple[str, ...] = ("/login", "/signin", "/wp-login.php", "/admin/login", "/user/login")
DOCUMENT_EXTENSIONS: tuple[str, ...] = (
    ".pdf",
    ".doc",
    ".docx",
    ".xls",
    ".xlsx",
    ".csv",
    ".txt",
    ".zip",
    ".bak",
    ".sql",
    ".config",
    ".env",
)


def map_web_request(
    method: str, path: str, status: int, login_paths: Iterable[str] = DEFAULT_LOGIN_PATHS
) -> MappedEvent:
    method = method.upper()
    bare = path.split("?", 1)[0].lower()
    outcome = Outcome.SUCCESS if status < 400 else Outcome.FAILURE
    if method == "POST" and any(bare.rstrip("/") == p.rstrip("/") for p in login_paths):
        if status < 400:
            etype = E.AUTH_SUCCESS
        elif status in (401, 403):
            etype = E.AUTH_FAILURE
        else:
            etype = E.WEB_REQUEST
    elif method in ("PUT", "DELETE"):
        etype = E.FILE_MODIFY
    elif method == "GET" and bare.endswith(DOCUMENT_EXTENSIONS):
        etype = E.FILE_ACCESS
    else:
        etype = E.WEB_REQUEST
    return MappedEvent(etype, outcome, native_event_id=f"http:{status}", resource=path, command=f"{method} {path}")


def map_web_access_line(line: str, login_paths: Iterable[str] = DEFAULT_LOGIN_PATHS) -> Optional[MappedEvent]:
    """Map one nginx/Apache access log line (common or combined format)."""
    m = _COMBINED_RE.match(line)
    if not m:
        return None
    mapped = map_web_request(m["method"], m["path"], int(m["status"]), login_paths)
    user = None if m["user"] == "-" else m["user"]
    return MappedEvent(
        mapped.event_type,
        mapped.outcome,
        mapped.native_event_id,
        account=user,
        src_ip=m["ip"],
        resource=mapped.resource,
        command=mapped.command,
    )


# --------------------------------------------------------------------------- Database

_DB_RULES: list[tuple[re.Pattern[str], EventType, Outcome, str]] = [
    (
        re.compile(r"connection authorized: user=(?P<user>\S+)"),
        E.AUTH_SUCCESS,
        Outcome.SUCCESS,
        "postgres:connection_authorized",
    ),
    (
        re.compile(r'password authentication failed for user "(?P<user>[^"]+)"'),
        E.AUTH_FAILURE,
        Outcome.FAILURE,
        "postgres:auth_failed",
    ),
    (
        re.compile(r"Access denied for user '(?P<user>[^']+)'@'(?P<ip>[^']+)'"),
        E.AUTH_FAILURE,
        Outcome.FAILURE,
        "mysql:access_denied",
    ),
    (re.compile(r"\sConnect\s+(?P<user>[^@\s]+)@(?P<ip>\S+) on"), E.AUTH_SUCCESS, Outcome.SUCCESS, "mysql:connect"),
    (re.compile(r"(?:statement: |\sQuery\s+)(?P<cmd>.+)$"), E.DB_QUERY, Outcome.SUCCESS, "db:statement"),
]


def map_db_line(line: str) -> Optional[MappedEvent]:
    """Map one PostgreSQL or MySQL (general/error log) line. ``GRANT`` statements become privilege_assigned."""
    for pattern, etype, outcome, native in _DB_RULES:
        m = pattern.search(line)
        if m:
            g = m.groupdict()
            cmd = (g.get("cmd") or "").strip() or None
            if etype is E.DB_QUERY and cmd and cmd.upper().startswith("GRANT"):
                etype = E.PRIVILEGE_ASSIGNED
            return MappedEvent(
                etype, outcome, native_event_id=native, account=g.get("user"), src_ip=g.get("ip"), command=cmd
            )
    return None


# --------------------------------------------------------------------------- Honeytokens


def flag_honeytokens(
    event: CanonicalEvent, accounts: Iterable[str] = (), resources: Iterable[str] = ()
) -> CanonicalEvent:
    """Return the event with ``is_honeytoken=True`` if its account or resource is a seeded honeytoken.

    Account match is case-insensitive and ignores a ``DOMAIN\\`` prefix; resource match is a
    case-insensitive substring match (e.g. a honey document name inside a share path).
    """
    if event.is_honeytoken:
        return event
    acct_set = {a.lower().split("\\")[-1] for a in accounts}
    hit = bool(event.account) and event.account.lower().split("\\")[-1] in acct_set
    if not hit and event.resource:
        res = event.resource.lower()
        hit = any(r.lower() in res for r in resources if r)
    if not hit:
        return event
    return CanonicalEvent.model_validate({**event.model_dump(), "is_honeytoken": True})
