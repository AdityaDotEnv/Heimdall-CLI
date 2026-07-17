import os
import sys
from pathlib import Path

# Ensure the repo root is importable as `src...` regardless of where pytest is invoked from.
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# Provide minimal required env vars so Settings() can construct during tests
# that don't explicitly override them.
os.environ.setdefault("WAZUH_API_URL", "https://wazuh.test:55000")
os.environ.setdefault("WAZUH_API_USER", "test-user")
os.environ.setdefault("WAZUH_API_PASSWORD", "test-pass")
os.environ.setdefault("POSTGRES_DSN", "sqlite:///:memory:")
