"""Fixed value sets shared by all ADAPT modules.

``str``-based enums so values serialise as plain strings in JSON and YAML.
(``enum.StrEnum`` needs Python 3.11; the PPO environment runs 3.10.)
"""

from __future__ import annotations

from enum import Enum


class LogSource(str, Enum):
    WINDOWS_SECURITY = "windows_security"
    SYSMON = "sysmon"
    POWERSHELL = "powershell"
    SAMBA_AD = "samba_ad"
    SSH = "ssh"
    WEB = "web"
    DATABASE = "database"
    SMB = "smb"
    HONEYTOKEN = "honeytoken"
    SIMULATOR = "simulator"


class EventType(str, Enum):
    """Canonical event vocabulary (docs/data-contracts.md §3)."""

    AUTH_SUCCESS = "auth_success"
    AUTH_FAILURE = "auth_failure"
    KERBEROS_TGT_REQUEST = "kerberos_tgt_request"
    KERBEROS_SERVICE_TICKET = "kerberos_service_ticket"
    NTLM_AUTH = "ntlm_auth"
    PRIVILEGE_ASSIGNED = "privilege_assigned"
    ACCOUNT_ENUMERATION = "account_enumeration"
    GROUP_ENUMERATION = "group_enumeration"
    PROCESS_START = "process_start"
    SCRIPT_EXEC = "script_exec"
    REMOTE_SESSION = "remote_session"
    SHARE_ACCESS = "share_access"
    FILE_ACCESS = "file_access"
    FILE_MODIFY = "file_modify"
    SERVICE_INSTALL = "service_install"
    SCHEDULED_TASK = "scheduled_task"
    NETWORK_CONNECTION = "network_connection"
    WEB_REQUEST = "web_request"
    DB_QUERY = "db_query"
    HONEYTOKEN_USE = "honeytoken_use"
    OTHER = "other"


class Outcome(str, Enum):
    SUCCESS = "success"
    FAILURE = "failure"
    UNKNOWN = "unknown"


class AttackPhase(str, Enum):
    """LightGBM phases. The first five are the trained ``adapt5`` scheme (D-08, M2,
    schema 1.1: privilege escalation incl. persistence); ``benign`` and ``unknown`` are reserved."""

    DISCOVERY = "discovery"
    CREDENTIAL_ACCESS = "credential_access"
    LATERAL_MOVEMENT = "lateral_movement"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    POST_EXPLOITATION = "post_exploitation"
    BENIGN = "benign"
    UNKNOWN = "unknown"


class RiskLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class SessionStatus(str, Enum):
    ACTIVE = "active"
    CLOSED = "closed"


class DeceptionAction(str, Enum):
    """PPO actions. Order and ids match PPO_Module/environment/actions.py."""

    MAINTAIN_DECEPTION = "maintain_deception"
    EXPOSE_NEW_DECOY = "expose_new_decoy"
    ROTATE_FAKE_CREDENTIALS = "rotate_fake_credentials"
    UPDATE_FAKE_DOCUMENTS = "update_fake_documents"
    CHANGE_DECOY_SERVICE = "change_decoy_service"
    INCREASE_MONITORING = "increase_monitoring"

    @property
    def action_id(self) -> int:
        return _ACTION_ORDER.index(self)

    @classmethod
    def from_id(cls, action_id: int) -> "DeceptionAction":
        if not 0 <= action_id < len(_ACTION_ORDER):
            raise ValueError(f"action_id must be 0-{len(_ACTION_ORDER) - 1}, got {action_id}")
        return _ACTION_ORDER[action_id]


_ACTION_ORDER: list[DeceptionAction] = list(DeceptionAction)


class DecisionStatus(str, Enum):
    PENDING = "pending"
    APPLIED = "applied"
    FAILED = "failed"


class ArtefactKind(str, Enum):
    DOCUMENT = "document"
    CREDENTIAL = "credential"
    DB_RECORDS = "db_records"
    CONFIG_FILE = "config_file"
    EMAIL = "email"


class AlertType(str, Enum):
    HONEYTOKEN_USED = "honeytoken_used"
    HIGH_RISK = "high_risk"
    PHASE_CHANGE = "phase_change"
    DECOY_INTERACTION = "decoy_interaction"
    ACTION_APPLIED = "action_applied"
    SYSTEM = "system"


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AssetType(str, Enum):
    DOMAIN_CONTROLLER = "domain_controller"
    FILE_SERVER = "file_server"
    DATABASE = "database"
    WEB_SERVER = "web_server"
    SSH_SERVER = "ssh_server"
    WORKSTATION = "workstation"
