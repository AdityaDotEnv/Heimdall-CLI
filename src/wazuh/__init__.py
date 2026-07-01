"""Wazuh SIEM alert ingestion."""

from .client import WazuhAuthError, WazuhClient
from .storage import AlertStore

__all__ = ["WazuhClient", "WazuhAuthError", "AlertStore"]
