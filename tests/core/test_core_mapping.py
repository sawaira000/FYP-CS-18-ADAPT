"""Log mapping: sample lines in each source's real format map to the expected canonical type."""

from __future__ import annotations

import pytest

from adapt_core import CanonicalEvent, Outcome
from adapt_core import EventType as E
from adapt_core.mapping import (
    flag_honeytokens,
    map_db_line,
    map_samba_auth,
    map_samba_full_audit,
    map_ssh_line,
    map_web_access_line,
    map_web_request,
    map_windows_event,
)

# ----------------------------------------------------------------- Windows


@pytest.mark.parametrize(
    "eid,channel,fields,expected,outcome",
    [
        (4624, "Security", {"LogonType": 3}, E.AUTH_SUCCESS, Outcome.SUCCESS),
        (4624, "Security", {"LogonType": "10"}, E.REMOTE_SESSION, Outcome.SUCCESS),
        (4625, "Security", None, E.AUTH_FAILURE, Outcome.FAILURE),
        (4771, "Security", None, E.AUTH_FAILURE, Outcome.FAILURE),
        (4768, "Security", None, E.KERBEROS_TGT_REQUEST, Outcome.SUCCESS),
        (4769, "Security", None, E.KERBEROS_SERVICE_TICKET, Outcome.SUCCESS),
        (4776, "Security", None, E.NTLM_AUTH, Outcome.SUCCESS),
        (4672, "Security", None, E.PRIVILEGE_ASSIGNED, Outcome.SUCCESS),
        (4798, "Security", None, E.ACCOUNT_ENUMERATION, Outcome.SUCCESS),
        (4799, "Security", None, E.GROUP_ENUMERATION, Outcome.SUCCESS),
        (4661, "Security", {"ObjectType": "SAM_USER"}, E.ACCOUNT_ENUMERATION, Outcome.SUCCESS),
        (4661, "Security", {"ObjectType": "SAM_GROUP"}, E.GROUP_ENUMERATION, Outcome.SUCCESS),
        (4688, "Security", None, E.PROCESS_START, Outcome.SUCCESS),
        (5140, "Security", None, E.SHARE_ACCESS, Outcome.SUCCESS),
        (5145, "Security", None, E.SHARE_ACCESS, Outcome.SUCCESS),
        (4663, "Security", {"AccessMask": "0x1"}, E.FILE_ACCESS, Outcome.SUCCESS),
        (4663, "Security", {"AccessMask": "0x2"}, E.FILE_MODIFY, Outcome.SUCCESS),
        (4663, "Security", {"AccessList": "%%1537 DELETE"}, E.FILE_MODIFY, Outcome.SUCCESS),
        (4660, "Security", None, E.FILE_MODIFY, Outcome.SUCCESS),
        (7045, "System", None, E.SERVICE_INSTALL, Outcome.SUCCESS),
        (4697, "Security", None, E.SERVICE_INSTALL, Outcome.SUCCESS),
        (4698, "Security", None, E.SCHEDULED_TASK, Outcome.SUCCESS),
        (5156, "Security", None, E.NETWORK_CONNECTION, Outcome.SUCCESS),
        (1, "Microsoft-Windows-Sysmon/Operational", None, E.PROCESS_START, Outcome.SUCCESS),
        (3, "Microsoft-Windows-Sysmon/Operational", None, E.NETWORK_CONNECTION, Outcome.SUCCESS),
        (11, "Microsoft-Windows-Sysmon/Operational", None, E.FILE_ACCESS, Outcome.SUCCESS),
        (4104, "Microsoft-Windows-PowerShell/Operational", None, E.SCRIPT_EXEC, Outcome.SUCCESS),
        (4103, "Microsoft-Windows-PowerShell/Operational", None, E.SCRIPT_EXEC, Outcome.SUCCESS),
        (91, "Microsoft-Windows-WinRM/Operational", None, E.REMOTE_SESSION, Outcome.SUCCESS),
        (1102, "Security", None, E.OTHER, Outcome.UNKNOWN),
        (1, "Security", None, E.OTHER, Outcome.UNKNOWN),  # Sysmon id on the wrong channel
    ],
)
def test_windows(eid, channel, fields, expected, outcome):
    m = map_windows_event(eid, channel, fields)
    assert m.event_type is expected and m.outcome is outcome and m.native_event_id == str(eid)


# ----------------------------------------------------------------- Samba AD


def test_samba_auth_kerberos_ok():
    rec = {
        "type": "Authentication",
        "Authentication": {
            "status": "NT_STATUS_OK",
            "serviceDescription": "Kerberos KDC",
            "authDescription": "ENC-TS Pre-authentication",
            "clientAccount": "j.khan",
            "remoteAddress": "ipv4:10.10.0.50:51544",
        },
    }
    m = map_samba_auth(rec)
    assert (m.event_type, m.outcome, m.account, m.src_ip) == (
        E.KERBEROS_TGT_REQUEST,
        Outcome.SUCCESS,
        "j.khan",
        "10.10.0.50",
    )


def test_samba_auth_ntlm_and_failure():
    ntlm = {
        "type": "Authentication",
        "Authentication": {
            "status": "NT_STATUS_OK",
            "serviceDescription": "SMB2",
            "authDescription": "",
            "passwordType": "NTLMv2",
        },
    }
    assert map_samba_auth(ntlm).event_type is E.NTLM_AUTH
    bad = {
        "type": "Authentication",
        "Authentication": {
            "status": "NT_STATUS_WRONG_PASSWORD",
            "serviceDescription": "LDAP",
            "authDescription": "simple bind",
            "remoteAddress": "ipv6:fe80::5:4433",
        },
    }
    m = map_samba_auth(bad)
    assert (m.event_type, m.outcome, m.src_ip) == (E.AUTH_FAILURE, Outcome.FAILURE, "fe80::5")


def test_samba_ldap_search_and_unknown():
    assert (
        map_samba_auth({"type": "dsdbSearch", "dsdbSearch": {"filter": "(objectClass=group)"}}).event_type
        is E.GROUP_ENUMERATION
    )
    assert (
        map_samba_auth({"type": "dsdbSearch", "dsdbSearch": {"filter": "(objectClass=user)"}}).event_type
        is E.ACCOUNT_ENUMERATION
    )
    assert map_samba_auth({"type": "passwordChange"}).event_type is E.OTHER


@pytest.mark.parametrize(
    "line,expected,outcome,resource",
    [
        (
            "Dec  1 10:00:20 fs01 smbd_audit: svc_sql_backup|10.10.0.50|Finance$|connect|ok|Finance$",
            E.SHARE_ACCESS,
            Outcome.SUCCESS,
            "Finance$",
        ),
        (
            "smbd_audit: j.khan|10.10.0.50|Finance$|openat|ok|r|Q4_budget.xlsx",
            E.FILE_ACCESS,
            Outcome.SUCCESS,
            "Q4_budget.xlsx",
        ),
        ("smbd_audit: j.khan|10.10.0.50|Finance$|unlinkat|fail|old.txt", E.FILE_MODIFY, Outcome.FAILURE, "old.txt"),
    ],
)
def test_samba_full_audit(line, expected, outcome, resource):
    m = map_samba_full_audit(line)
    assert (m.event_type, m.outcome, m.resource) == (expected, outcome, resource)
    assert m.src_ip == "10.10.0.50"


def test_samba_full_audit_unrecognised():
    assert map_samba_full_audit("smbd[123]: some other message") is None


# ----------------------------------------------------------------- SSH


@pytest.mark.parametrize(
    "line,expected,outcome,user,ip",
    [
        (
            "Dec  1 10:00:01 ops-ssh-01 sshd[811]: Accepted password for deploy from 10.10.0.50 port 51022 ssh2",
            E.AUTH_SUCCESS,
            Outcome.SUCCESS,
            "deploy",
            "10.10.0.50",
        ),
        (
            "Dec  1 10:00:01 ops-ssh-01 sshd[811]: Accepted publickey for root from 10.10.0.50 port 51022 ssh2: RSA SHA256:x",
            E.AUTH_SUCCESS,
            Outcome.SUCCESS,
            "root",
            "10.10.0.50",
        ),
        (
            "sshd[812]: Failed password for invalid user admin from 10.10.0.51 port 40000 ssh2",
            E.AUTH_FAILURE,
            Outcome.FAILURE,
            "admin",
            "10.10.0.51",
        ),
        (
            "sshd[812]: Failed password for deploy from 10.10.0.51 port 40000 ssh2",
            E.AUTH_FAILURE,
            Outcome.FAILURE,
            "deploy",
            "10.10.0.51",
        ),
        (
            "sshd[813]: Invalid user oracle from 10.10.0.52 port 40001",
            E.AUTH_FAILURE,
            Outcome.FAILURE,
            "oracle",
            "10.10.0.52",
        ),
        (
            "sshd[814]: pam_unix(sshd:session): session opened for user deploy(uid=1000) by (uid=0)",
            E.REMOTE_SESSION,
            Outcome.SUCCESS,
            "deploy",
            None,
        ),
        (
            "sudo: pam_unix(sudo:session): session opened for user root(uid=0) by deploy(uid=1000)",
            E.PRIVILEGE_ASSIGNED,
            Outcome.SUCCESS,
            "root",
            None,
        ),
        ("crontab[900]: (deploy) REPLACE (deploy)", E.SCHEDULED_TASK, Outcome.SUCCESS, "deploy", None),
    ],
)
def test_ssh(line, expected, outcome, user, ip):
    m = map_ssh_line(line)
    assert (m.event_type, m.outcome, m.account, m.src_ip) == (expected, outcome, user, ip)


def test_ssh_sudo_command():
    m = map_ssh_line("sudo:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow")
    assert m.event_type is E.PROCESS_START and m.command == "/usr/bin/cat /etc/shadow"


def test_ssh_unrecognised():
    assert map_ssh_line("systemd[1]: Started Session 4 of user deploy.") is None


# ----------------------------------------------------------------- Web


@pytest.mark.parametrize(
    "line,expected,outcome",
    [
        (
            '10.10.0.50 - - [01/Dec/2026:10:00:05 +0000] "POST /login HTTP/1.1" 302 0 "-" "curl/8.0"',
            E.AUTH_SUCCESS,
            Outcome.SUCCESS,
        ),
        (
            '10.10.0.50 - - [01/Dec/2026:10:00:05 +0000] "POST /wp-login.php HTTP/1.1" 401 12 "-" "hydra"',
            E.AUTH_FAILURE,
            Outcome.FAILURE,
        ),
        (
            '10.10.0.50 - - [01/Dec/2026:10:00:06 +0000] "GET /files/Q4_budget.xlsx HTTP/1.1" 200 5120',
            E.FILE_ACCESS,
            Outcome.SUCCESS,
        ),
        (
            '10.10.0.50 - alice [01/Dec/2026:10:00:07 +0000] "DELETE /files/a.txt HTTP/1.1" 204 0',
            E.FILE_MODIFY,
            Outcome.SUCCESS,
        ),
        (
            '10.10.0.50 - - [01/Dec/2026:10:00:08 +0000] "GET /index.html?id=1 HTTP/1.1" 404 0',
            E.WEB_REQUEST,
            Outcome.FAILURE,
        ),
    ],
)
def test_web(line, expected, outcome):
    m = map_web_access_line(line)
    assert (m.event_type, m.outcome, m.src_ip) == (expected, outcome, "10.10.0.50")


def test_web_user_and_custom_login_path():
    m = map_web_access_line('10.0.0.9 - alice [01/Dec/2026:10:00:07 +0000] "DELETE /files/a.txt HTTP/1.1" 204 0')
    assert m.account == "alice"
    assert map_web_request("POST", "/portal/auth", 200, login_paths=["/portal/auth"]).event_type is E.AUTH_SUCCESS
    assert map_web_request("POST", "/login", 500).event_type is E.WEB_REQUEST


def test_web_unrecognised():
    assert map_web_access_line("garbage line") is None


# ----------------------------------------------------------------- Database


@pytest.mark.parametrize(
    "line,expected,outcome,user",
    [
        (
            "2026-12-01 10:00:00 UTC [42] LOG:  connection authorized: user=finance_app database=finance",
            E.AUTH_SUCCESS,
            Outcome.SUCCESS,
            "finance_app",
        ),
        (
            '2026-12-01 10:00:00 UTC [43] FATAL:  password authentication failed for user "postgres"',
            E.AUTH_FAILURE,
            Outcome.FAILURE,
            "postgres",
        ),
        (
            "2026-12-01T10:00:00Z 12 [Note] Access denied for user 'root'@'10.10.0.50' (using password: YES)",
            E.AUTH_FAILURE,
            Outcome.FAILURE,
            "root",
        ),
        ("2026-12-01 10:00:01 UTC [42] LOG:  statement: SELECT * FROM employees", E.DB_QUERY, Outcome.SUCCESS, None),
        (
            "2026-12-01 10:00:02 UTC [42] LOG:  statement: GRANT ALL ON payroll TO intruder",
            E.PRIVILEGE_ASSIGNED,
            Outcome.SUCCESS,
            None,
        ),
        (
            "2026-12-01T10:00:03.000000Z\t   12 Query\tSELECT user, password FROM accounts",
            E.DB_QUERY,
            Outcome.SUCCESS,
            None,
        ),
        (
            "2026-12-01T10:00:03.000000Z\t   12 Connect\troot@10.10.0.50 on finance using TCP/IP",
            E.AUTH_SUCCESS,
            Outcome.SUCCESS,
            "root",
        ),
    ],
)
def test_db(line, expected, outcome, user):
    m = map_db_line(line)
    assert (m.event_type, m.outcome, m.account) == (expected, outcome, user)


def test_db_query_text():
    assert map_db_line("LOG:  statement: SELECT 1").command == "SELECT 1"
    assert map_db_line("LOG:  checkpoint starting: time") is None


# ----------------------------------------------------------------- Honeytokens


def test_flag_honeytokens_by_account(event_data):
    ev = CanonicalEvent(**event_data)  # account CORP\j.khan
    flagged = flag_honeytokens(ev, accounts=["J.KHAN"])
    assert flagged.is_honeytoken and flagged.event_type is ev.event_type and flagged.event_id == ev.event_id
    assert not ev.is_honeytoken  # original untouched


def test_flag_honeytokens_by_resource_and_no_match(event_data):
    ev = CanonicalEvent(**{**event_data, "resource": "\\\\FS-DECOY-01\\Finance$\\Passwords_2026.xlsx"})
    assert flag_honeytokens(ev, resources=["passwords_2026.xlsx"]).is_honeytoken
    assert flag_honeytokens(ev, accounts=["someone"], resources=["other.docx"]) is ev
