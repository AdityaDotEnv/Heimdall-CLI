"""Wazuh alert ingestion.

The Wazuh 4.x manager REST API (port 55000) does NOT expose alert data —
it only covers agent/rule/cluster management. Alerts are queryable via the
Wazuh indexer's OpenSearch API (port 9200), which this project doesn't run
due to hardware constraints (see DESIGN.md).

Instead, `AlertFileReader` reads alerts directly from the manager's
`alerts.json` file on disk, which is written regardless of whether an
indexer is attached. `WazuhClient` is retained for authenticated manager
API calls that DO work this way (agent status, manager info, etc.) — it
does not fetch alerts.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

import requests

from src.models import Alert, Severity

# Wazuh numeric rule levels (0-15) mapped into our normalised Severity buckets.
_LEVEL_TO_SEVERITY = [
    (12, Severity.CRITICAL),
    (9, Severity.HIGH),
    (6, Severity.MEDIUM),
    (3, Severity.LOW),
    (0, Severity.INFO),
]


def _severity_from_level(level: Optional[int]) -> Severity:
    if level is None:
        return Severity.INFO
    for threshold, sev in _LEVEL_TO_SEVERITY:
        if level >= threshold:
            return sev
    return Severity.INFO


def _parse_wazuh_timestamp(value: str) -> datetime:
    # Wazuh timestamps are typically ISO 8601, e.g. "2026-06-30T10:15:00.123+0000".
    normalized = value.replace("Z", "+00:00")
    try:
        return datetime.fromisoformat(normalized)
    except ValueError:
        # Fallback for the "+0000" (no colon) offset format.
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%f%z")


class WazuhAuthError(RuntimeError):
    """Raised when authentication with the Wazuh API fails."""


class WazuhClient:
    """Thin client around the Wazuh manager REST API.

    Covers authenticated calls the manager API actually supports (agent
    status, manager info, etc.). Does NOT fetch alerts — see
    `AlertFileReader` for that.
    """

    def __init__(
        self,
        base_url: str,
        username: str,
        password: str,
        verify_tls: bool = False,
        timeout: float = 10.0,
        session: Optional[requests.Session] = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.username = username
        self.password = password
        self.verify_tls = verify_tls
        self.timeout = timeout
        self.session = session or requests.Session()
        self._token: Optional[str] = None

    def _authenticate(self) -> str:
        resp = self.session.post(
            f"{self.base_url}/security/user/authenticate",
            auth=(self.username, self.password),
            verify=self.verify_tls,
            timeout=self.timeout,
        )
        if resp.status_code != 200:
            raise WazuhAuthError(f"Wazuh authentication failed: {resp.status_code} {resp.text}")
        token = resp.json().get("data", {}).get("token")
        if not token:
            raise WazuhAuthError("Wazuh authentication response did not contain a token")
        self._token = token
        return token

    def _auth_headers(self) -> dict[str, str]:
        if self._token is None:
            self._authenticate()
        return {"Authorization": f"Bearer {self._token}"}

    def get_manager_info(self) -> dict[str, Any]:
        """Example of a real, working manager API call — confirms auth and
        connectivity without touching alerts."""
        resp = self.session.get(
            f"{self.base_url}/",
            headers=self._auth_headers(),
            verify=self.verify_tls,
            timeout=self.timeout,
        )
        if resp.status_code == 401:
            self._authenticate()
            resp = self.session.get(
                f"{self.base_url}/",
                headers=self._auth_headers(),
                verify=self.verify_tls,
                timeout=self.timeout,
            )
        resp.raise_for_status()
        return resp.json()

    def resolve_agent_id(self, hostname: str) -> Optional[str]:
        """The agent id the manager knows `hostname` by, or None.

        Active response is addressed to agent ids, while a containment target
        is a hostname from an alert. A target the manager does not know must
        return None rather than a guess: sending a firewall command to the
        wrong agent is the failure this whole layer exists to avoid.
        """
        resp = self._request("GET", "/agents", params={"name": hostname})
        for item in (resp.json().get("data", {}) or {}).get("affected_items", []) or []:
            if str(item.get("name", "")).lower() == hostname.lower():
                return str(item.get("id"))
        return None

    def send_active_response(
        self,
        *,
        agent_id: str,
        command: str,
        arguments: Optional[list[str]] = None,
        alert: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        """Run an active-response command on one agent.

        Wraps ``PUT /active-response``. The manager queues the command for the
        agent and answers with what it accepted, not with what the agent did --
        so a 200 here means "the manager took it", never "the host is now
        isolated". Callers that need the stronger claim have to verify
        separately; see ``WazuhActiveResponseBackend``.
        """
        body: dict[str, Any] = {"command": command, "arguments": list(arguments or [])}
        if alert is not None:
            body["alert"] = alert
        resp = self._request(
            "PUT", "/active-response", params={"agents_list": agent_id}, json=body
        )
        return resp.json()

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: Optional[dict[str, Any]] = None,
        json: Optional[dict[str, Any]] = None,
    ) -> "requests.Response":
        """An authenticated call that retries once on an expired token.

        The manager's tokens expire, and the only way to find out is a 401 on a
        call you meant to make. Re-authenticating and retrying once keeps that
        from surfacing as a spurious failure; a second 401 is a real one.
        """
        def send() -> "requests.Response":
            return self.session.request(
                method,
                f"{self.base_url}{path}",
                headers=self._auth_headers(),
                params=params,
                json=json,
                verify=self.verify_tls,
                timeout=self.timeout,
            )

        resp = send()
        if resp.status_code == 401:
            self._authenticate()
            resp = send()
        resp.raise_for_status()
        return resp

    @staticmethod
    def _to_alert(raw: dict[str, Any]) -> Alert:
        """Map a raw Wazuh JSON alert (from alerts.json) into our normalised
        Alert model. Used by AlertFileReader."""
        rule = raw.get("rule", {}) or {}
        agent = raw.get("agent", {}) or {}
        data = raw.get("data", {}) or {}

        level = rule.get("level")
        ts_raw = raw.get("timestamp")
        ts = _parse_wazuh_timestamp(ts_raw) if ts_raw else datetime.now(timezone.utc)

        return Alert(
            id=str(raw.get("id") or raw.get("_id") or f"{agent.get('id','?')}-{ts.isoformat()}"),
            ts=ts,
            severity=_severity_from_level(level),
            severity_raw=level,
            rule_id=str(rule.get("id")) if rule.get("id") is not None else None,
            rule_description=rule.get("description"),
            agent_id=agent.get("id"),
            agent_name=agent.get("name"),
            source_ip=data.get("srcip"),
            dest_ip=data.get("dstip"),
            # dstuser is the account being targeted (e.g. failed SSH login);
            # srcuser is rarer but covers rules that log the acting user instead.
            user=data.get("dstuser") or data.get("srcuser"),
            decoder=(raw.get("decoder") or {}).get("name"),
            location=raw.get("location"),
            mitre_tactics=(rule.get("mitre") or {}).get("tactic", []) or [],
            mitre_techniques=(rule.get("mitre") or {}).get("id", []) or [],
            raw_log=raw.get("full_log"),
            full_log=raw,
            source="wazuh",
        )


class AlertFileReader:
    """Reads alerts directly from the Wazuh manager's alerts.json file.

    Tracks (inode, offset) rather than a raw byte offset so it survives
    Wazuh's periodic log rotation — if the inode changes or the file is
    smaller than our last known offset, we treat it as a new file and
    start from the beginning.
    """

    def __init__(self, alerts_json_path: str, state_path: str = ".wazuh_alert_offset"):
        self.alerts_json_path = Path(alerts_json_path)
        self.state_path = Path(state_path)

    def _load_state(self) -> dict:
        if self.state_path.exists():
            try:
                data = json.loads(self.state_path.read_text())
            except (json.JSONDecodeError, ValueError):
                return {}
            if not isinstance(data, dict):
                return {}  # old integer-only format from a previous version
            return data
        return {}

    def _save_state(self, inode: int, offset: int, head_sig: str) -> None:
        self.state_path.write_text(json.dumps({"inode": inode, "offset": offset, "head_sig": head_sig}))

    def _head_signature(self, size: int = 256) -> str:
        """First up to `size` bytes of the file, as a hex digest. Since we
        only ever append to alerts.json, this stays stable across polls —
        if it changes, the file was replaced (rotated), even if the inode
        number was coincidentally reused (common on tmpfs when a file is
        removed and recreated at the same path in quick succession)."""
        import hashlib
        with open(self.alerts_json_path, "rb") as fh:
            return hashlib.sha256(fh.read(size)).hexdigest()

    def read_new_alerts(self) -> list[Alert]:
        if not self.alerts_json_path.exists():
            return []
        if not self.alerts_json_path.is_file():
            raise ValueError(
                f"Wazuh alerts path must point to alerts.json, got directory or non-file: "
                f"{self.alerts_json_path}. Set WAZUH_ALERTS_JSON_PATH to the alerts.json file."
            )

        stat = self.alerts_json_path.stat()
        current_inode = stat.st_ino
        current_size = stat.st_size
        current_head_sig = self._head_signature()

        state = self._load_state()
        offset = state.get("offset", 0)
        last_inode = state.get("inode")
        last_head_sig = state.get("head_sig")

        rotated = last_inode is not None and (
            current_inode != last_inode
            or current_size < offset
            or (last_head_sig is not None and current_head_sig != last_head_sig)
        )
        if rotated:
            offset = 0

        alerts: list[Alert] = []
        with open(self.alerts_json_path, "r", encoding="utf-8") as fh:
            fh.seek(offset)
            consumed_offset = offset
            while True:
                line_start = fh.tell()
                raw_line = fh.readline()
                if not raw_line:
                    break  # EOF
                if not raw_line.endswith("\n"):
                    # Incomplete line — Wazuh is still writing it. Don't
                    # consume it; retry from line_start on the next poll.
                    break
                line = raw_line.strip()
                if not line:
                    consumed_offset = fh.tell()
                    continue
                try:
                    raw = json.loads(line)
                except json.JSONDecodeError:
                    # Fully-terminated but unparseable — a genuinely bad
                    # line, not a truncated one. Skip permanently.
                    consumed_offset = fh.tell()
                    continue
                alerts.append(WazuhClient._to_alert(raw))
                consumed_offset = fh.tell()
            offset = consumed_offset

        self._save_state(current_inode, offset, current_head_sig)
        return alerts
