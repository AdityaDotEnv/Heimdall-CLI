"""WazuhClient — polls the Wazuh REST API for alerts and normalises them into
`Alert` objects.

Wazuh's alert-search endpoints changed across major versions; this client
targets the Wazuh 4.x indexer-backed alert search API
(`GET /wazuh-alerts-*/_search` style access is done via Wazuh's own
`/alerts` convenience endpoint on the manager where available, falling back
to `/security/user/authenticate` + `/alerts` on older 4.x managers).
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Iterable, Optional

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


class WazuhAuthError(RuntimeError):
    """Raised when authentication with the Wazuh API fails."""


class WazuhClient:
    """Thin client around the Wazuh manager REST API.

    Usage:
        client = WazuhClient(base_url, username, password, verify_tls=False)
        alerts = client.get_alerts(since=some_datetime)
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

    # ------------------------------------------------------------------
    # Auth
    # ------------------------------------------------------------------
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

    # ------------------------------------------------------------------
    # Alerts
    # ------------------------------------------------------------------
    def get_alerts(
        self,
        since: Optional[datetime] = None,
        limit: int = 500,
        max_pages: int = 100,
    ) -> list[Alert]:
        """Fetch all alerts since `since`, handling pagination and
        deduplicating by alert ID.

        Wazuh paginates via `offset`/`limit` query params; we keep pulling
        pages until a short page is returned or `max_pages` is hit.
        """
        seen_ids: set[str] = set()
        alerts: list[Alert] = []
        offset = 0

        for _ in range(max_pages):
            page = self._fetch_page(since=since, offset=offset, limit=limit)
            if not page:
                break

            for raw in page:
                alert = self._to_alert(raw)
                if alert.id in seen_ids:
                    continue
                seen_ids.add(alert.id)
                alerts.append(alert)

            if len(page) < limit:
                break
            offset += limit

        return alerts

    def _fetch_page(self, since: Optional[datetime], offset: int, limit: int) -> list[dict[str, Any]]:
        params: dict[str, Any] = {"offset": offset, "limit": limit, "sort": "timestamp"}
        if since is not None:
            params["q"] = f"timestamp>{since.astimezone(timezone.utc).isoformat()}"

        resp = self.session.get(
            f"{self.base_url}/alerts",
            headers=self._auth_headers(),
            params=params,
            verify=self.verify_tls,
            timeout=self.timeout,
        )

        # Token may have expired mid-run; retry once after re-authenticating.
        if resp.status_code == 401:
            self._authenticate()
            resp = self.session.get(
                f"{self.base_url}/alerts",
                headers=self._auth_headers(),
                params=params,
                verify=self.verify_tls,
                timeout=self.timeout,
            )

        resp.raise_for_status()
        body = resp.json()
        return body.get("data", {}).get("affected_items", [])

    @staticmethod
    def _to_alert(raw: dict[str, Any]) -> Alert:
        """Map a raw Wazuh JSON alert into our normalised Alert model."""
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
            decoder=(raw.get("decoder") or {}).get("name"),
            location=raw.get("location"),
            mitre_tactics=(rule.get("mitre") or {}).get("tactic", []) or [],
            mitre_techniques=(rule.get("mitre") or {}).get("id", []) or [],
            raw_log=raw.get("full_log"),
            full_log=raw,
            source="wazuh",
        )


def _parse_wazuh_timestamp(value: str) -> datetime:
    # Wazuh timestamps are typically ISO 8601, e.g. "2026-06-30T10:15:00.123+0000".
    normalized = value.replace("Z", "+00:00")
    try:
        return datetime.fromisoformat(normalized)
    except ValueError:
        # Fallback for the "+0000" (no colon) offset format.
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%f%z")
