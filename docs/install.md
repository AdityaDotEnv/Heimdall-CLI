# Installation & Dev Environment Setup

This project targets hardware that may not be able to run Docker reliably
(e.g. 8GB RAM laptops). The **native setup is the required, primary path**.
Docker Compose exists as an **optional convenience** for contributors whose
machines can run it — it is never a hard dependency, and nothing elsewhere
in the codebase assumes it's present.

Pick the section that matches your OS:

- **Linux / macOS** → [Section 1](#1-native-setup-linux--macos)
- **Windows 11** → [Section 1a](#1a-native-setup-windows-11) — Wazuh's
  manager is Linux-only, so Windows contributors run it in WSL2 while
  everything else stays native on Windows. Read this section even if
  you're used to "native setup" meaning no VMs — the split is intentional
  and explained below.
- **Anyone, optionally** → [Section 2](#2-docker-compose-optional-path)
- **Everyone, before your first Milestone 4 run** → [Section 1b](#1b-local-llm-setup-phi4-mini--antares-350m)
  — pulling `phi4-mini` and `cisco-antares-350m` into Ollama, same steps
  regardless of OS
- **Everyone, before running the hallucination guard (issue #18)** →
  [Section 1c](#1c-hallucination-guard-secondary-validator) — the
  secondary validator model used to arbitrate flagged conflicts

---

## 1. Native setup (Linux / macOS)

### 1.1 Prerequisites

- Ubuntu 22.04 (or similar Linux) / macOS
- [pyenv](https://github.com/pyenv/pyenv) for pinning Python 3.11.9
- `git`
- `ollama` ([install instructions](https://ollama.com/download)) — either
  locally, or reachable over the network on a teammate's machine
- `volatility3` (installed below via pip; provides the `vol` binary)
- Wazuh manager, installed and running — see
  [Section 1a.2](#1a2-wazuh-manager-in-wsl2) for the install steps; they're
  the same `apt` commands regardless of whether the manager itself lives
  in WSL2 or on bare Linux, only the "how do I reach it from Windows"
  parts in that section are Windows-specific.

### 1.2 Install the pinned Python version

```bash
pyenv install 3.11.9
pyenv local 3.11.9
python --version   # should print Python 3.11.9
```

### 1.3 Create and activate a virtualenv

```bash
python -m venv venv
source venv/bin/activate
```

### 1.4 Install dependencies

```bash
pip install --upgrade pip
pip install -r requirements.txt
```

### 1.5 Configure environment variables

```bash
cp .env.example .env
```

Open `.env` and fill in real values. See the comments in `.env.example` for
what each variable does — at minimum you need:

- `WAZUH_API_URL`, `WAZUH_API_USER`, `WAZUH_API_PASSWORD` — for manager API
  calls (auth, manager info, agent status). **Not** used for alerts — see
  the note in [1a.3](#1a3-why-alerts-dont-come-from-the-rest-api) if that's
  surprising.
- `WAZUH_ALERTS_JSON_PATH` — path to the manager's `alerts.json`. On
  same-host Linux this is just `/var/ossec/logs/alerts/alerts.json`.
- `OLLAMA_HOST`, `OLLAMA_MODEL`
- `POSTGRES_DSN` (or the individual `POSTGRES_*` fields)
- `ABUSEIPDB_API_KEY`, `URLSCAN_API_KEY`, `OTX_API_KEY` — optional; TI
  enrichment (`src/threat_intel`) skips any source whose key is missing
  rather than failing. Set `TI_ENABLED=false` to disable outbound TI
  calls entirely. Free-tier keys: [AbuseIPDB](https://www.abuseipdb.com/account/api),
  [URLScan.io](https://urlscan.io/user/profile/), [OTX](https://otx.alienvault.com/api).
- `TI_CACHE_BACKEND` — `sqlite` (default, zero-config) or `redis` (needs
  `REDIS_URL` and a running Redis instance — install with
  `sudo apt install redis-server` if you want it).
- `TSHARK_BIN`, `NETWORK_CAPTURE_INTERFACE` — for the network capture layer
  (`src/network`). Requires `tshark` (`sudo apt install tshark`); live
  capture as a non-root user additionally needs
  `sudo setcap cap_net_raw,cap_net_admin+eip $(readlink -f $(which dumpcap))`.
- `LLM_PRIMARY_MODEL`, `LLM_VALIDATOR_MODEL` — see [Section 1b](#1b-local-llm-setup-phi4-mini--antares-350m).
- `LLM_SECONDARY_VALIDATOR_MODEL`, `LLM_SECONDARY_VALIDATION_ENABLED`,
  `LLM_SECONDARY_VALIDATION_TIMEOUT`, `CONFLICT_LOG_DSN` — hallucination
  guard (issue #18) secondary validator; see
  [Section 1c](#1c-hallucination-guard-secondary-validator).

### 1.6 Validate the environment

```bash
python scripts/check_env.py
```

This checks the Python version, required binaries (`ollama`, `vol`),
`.env` completeness, and reachability of Wazuh and Ollama. Fix anything
reported as `FAIL` before continuing — `WARN` items are optional.

### 1.7 Start services

`./scripts/start_services.sh` pulls `phi4-mini` automatically the first
time it runs. **It does not pull `cisco-antares-350m`** — that model is
gated on Hugging Face and needs a one-time manual setup; see
[Section 1b](#1b-local-llm-setup-phi4-mini--antares-350m) before your
first Milestone 4 run, then come back here.

```bash
./scripts/start_services.sh
```

This starts Ollama (if not already running), the agent's internal
inference server, and then launches the terminal agent in the foreground.
If Ollama is running on a teammate's machine instead of locally, point
`OLLAMA_HOST` at it in `.env` and run:

```bash
./scripts/start_services.sh --no-ollama
```

### 1.8 Confirm the full agent starts manually

On a clean Ubuntu 22.04 install, after steps 1.1–1.5, this single sequence
should bring up the agent:

```bash
source venv/bin/activate && python -m agent
```

---

## 1a. Native setup (Windows 11)

Wazuh's manager, indexer, and dashboard only ship for Linux — there's no
native Windows build. Rather than running the whole stack in Docker (which
this project avoids on RAM-constrained hardware) or skipping Wazuh
entirely, the setup splits across two environments on the same machine:

| Service             | Where it runs  | Why                                                                            |
| ------------------- | -------------- | ------------------------------------------------------------------------------ |
| Wazuh manager       | WSL2 (Ubuntu)  | No native Windows build exists                                                 |
| PostgreSQL          | Native Windows | Lightweight; no reason to add WSL2 overhead                                    |
| Ollama              | Native Windows | Direct CUDA access to your GPU; WSL2 GPU passthrough adds unnecessary overhead |
| Agent / Python code | Native Windows | Runs wherever your GPU and dev tools are                                       |

If your machine has 8GB RAM or less, also read the note on WSL2 memory
capping in [1a.1](#1a1-wsl2--memory-capping) — this is not optional on
tight hardware, it's the difference between a working setup and Windows
freezing under memory pressure.

### 1a.1 WSL2 + memory capping

From an elevated PowerShell:

```powershell
wsl --install -d Ubuntu-22.04
```

Reboot if prompted, then finish the Ubuntu first-run setup (username,
password).

**Cap WSL2's memory.** By default WSL2 can claim up to 50% of your total
RAM (or 8GB, whichever is smaller) — on an 8GB machine that's up to 4GB
gone before you've opened anything else. Create
`%UserProfile%\.wslconfig`:

```ini
[wsl2]
memory=4GB
processors=2
swap=1GB
```

(`3GB` is workable but was too tight in practice for the Wazuh manager's
own initialization — see the troubleshooting note below if you hit API
timeouts on startup.)

Apply it:

```powershell
wsl --shutdown
```

Reopen your Ubuntu terminal for the cap to take effect. Verify with
`free -h` inside WSL — total should match your configured cap.

> **Don't leave the WSL2 VM running 24/7 in the background** if you're
> RAM-constrained. `wsl --shutdown` when you're not actively working with
> Wazuh reclaims that memory for Windows/VS Code/Chrome/Ollama; bring it
> back with `wsl -d Ubuntu` and `sudo systemctl start wazuh-manager` when
> you need it again.

### 1a.2 Wazuh manager in WSL2

Install **only** the manager — not the indexer or dashboard. The indexer
(OpenSearch) alone typically wants a 4GB+ JVM heap, which doesn't leave
room for anything else on constrained hardware. From inside your WSL2
Ubuntu shell:

```bash
sudo apt update && sudo apt install -y curl gnupg apt-transport-https

curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | sudo gpg --no-default-keyring \
  --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import
sudo chmod 644 /usr/share/keyrings/wazuh.gpg
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" | \
  sudo tee /etc/apt/sources.list.d/wazuh.list

sudo apt update
sudo apt install -y wazuh-manager

sudo systemctl enable wazuh-manager
sudo systemctl start wazuh-manager
sudo systemctl status wazuh-manager   # should show "active (running)"
```

The manager API (port 55000) is bundled with `wazuh-manager` — no separate
install needed. WSL2 auto-forwards `localhost` ports to Windows, so
`https://localhost:55000` is reachable from Windows-side Python without
extra networking config.

**Disable modules that require the indexer.** Current Wazuh versions
(4.8+) have `vulnerability-detection` and the `indexer` connector enabled
by default, and both retry against an indexer endlessly if none exists —
this was observed to stall the API enough to cause request timeouts. Edit
`/var/ossec/etc/ossec.conf`:

```xml
<vulnerability-detection>
  <enabled>no</enabled>
  ...
</vulnerability-detection>

<indexer>
  <enabled>no</enabled>
</indexer>
```

Restart after editing:

```bash
sudo systemctl restart wazuh-manager
```

**Rotate the default API credentials** before scripting against this —
`wazuh-wui:wazuh-wui` is a public default:

```bash
TOKEN=$(curl -k -u wazuh-wui:wazuh-wui -X GET "https://localhost:55000/security/user/authenticate?raw=true")
curl -k -X PUT "https://localhost:55000/security/users/2" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"password":"<your new strong password>"}'
```

### 1a.3 Why alerts don't come from the REST API

The Wazuh 4.x manager API (port 55000) only covers agent/rule/cluster
management — it does **not** expose alert data. Alerts are queryable via
the Wazuh **indexer's** OpenSearch API, which this project doesn't run.
Instead, the manager writes every alert to
`/var/ossec/logs/alerts/alerts.json` (newline-delimited JSON) regardless
of whether an indexer is attached, and `AlertFileReader`
(`src/wazuh/client.py`) reads that file directly. `WazuhClient` remains
for manager API calls that do work this way (auth, manager info, agent
status) — it does not fetch alerts.

**Reaching the file from Windows.** WSL2 exposes its filesystem at
`\\wsl.localhost\<DistroName>\...`. Confirm your distro's exact registered
name:

```powershell
wsl -l -v
```

Set the path in `.env`:

```
WAZUH_ALERTS_JSON_PATH=\\wsl.localhost\Ubuntu\var\ossec\logs\alerts\alerts.json
```

**Permissions.** `alerts.json` and its parent directories are locked down
to the `wazuh` user by default, which blocks the cross-boundary read from
Windows. Loosen traversal/read access on the path (dev-only — don't do
this on a production deployment):

```bash
sudo chmod o+rx /var/ossec
sudo chmod o+rx /var/ossec/logs
sudo chmod o+rx /var/ossec/logs/alerts
sudo chmod o+r /var/ossec/logs/alerts/alerts.json
```

This doesn't survive Wazuh's periodic log rotation (the new file after
rotation won't inherit it), so re-run it periodically, or use
`scripts/fix_wazuh_alert_perms.ps1`, which wraps these four commands as a
one-line fix-up from PowerShell:

```powershell
.\scripts\fix_wazuh_alert_perms.ps1
```
**Rotation detection across the WSL2 boundary.** Because the permission
fix-up above doesn't survive rotation, and Wazuh may rotate `alerts.json`
at any point, `AlertFileReader` needs to reliably tell "this is a rotated
file" apart from "this is the same file, just grown." It checks both the
inode number and a hash of the file's first 256 bytes — inode alone isn't
always enough, since a freed inode can be reused immediately by whatever
file replaces it (observed on tmpfs; possible in principle across the
WSL2/Windows filesystem boundary too). If you see alerts silently
skipped or duplicated right after a rotation, confirm you're running the
current version of `src/wazuh/client.py` — this was a real bug found and
fixed during M1 verification.

### 1a.4 PostgreSQL (native Windows)

1. Download the installer from [postgresql.org](https://www.postgresql.org/download/windows/)
2. Run it, note the port (default 5432) and the `postgres` superuser password
3. Create the app's database, role, and grants:

```sql
CREATE DATABASE soc_agent;
CREATE USER soc_agent WITH PASSWORD '<your password>';
```

Connect to the **`soc_agent` database specifically** (not `postgres`) for
the next part — schema grants are per-database, and the app connects to
`soc_agent`:

```powershell
psql -U postgres -h localhost -d soc_agent
```

```sql
GRANT ALL ON SCHEMA public TO soc_agent;
GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO soc_agent;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON TABLES TO soc_agent;
```

(Postgres 15+ revokes `CREATE` on `public` from non-owner roles by
default — without the first grant, `AlertStore`'s automatic table creation
fails with `permission denied for schema public`.)

### 1a.5 Ollama (native Windows, GPU-accelerated)

1. Download and run the Windows installer from [ollama.com](https://ollama.com)
2. It auto-detects your GPU and uses CUDA — no manual driver config needed
   if your Nvidia drivers are current
3. Pull a model sized for your VRAM/RAM (see `.env.example` comments for
   guidance; `phi4-mini` is a good default for 4GB-VRAM / 8GB-RAM
   machines):

```powershell
ollama pull phi4-mini
```

If you're offloading inference to a teammate's machine instead, skip the
local pull and point `OLLAMA_HOST` at their LAN IP in `.env`.

The validator model, `cisco-antares-350m`, is **not** covered by the pull
above — it's gated on Hugging Face and needs a one-time manual setup. See
[Section 1b](#1b-local-llm-setup-phi4-mini--antares-350m), which is the
same regardless of OS.

### 1a.6 Configure `.env` and validate

```powershell
Copy-Item .env.example .env
```

Fill in, at minimum:

```
WAZUH_API_URL=https://localhost:55000
WAZUH_API_USER=wazuh-wui
WAZUH_API_PASSWORD=<the password you rotated to>
WAZUH_VERIFY_TLS=false
WAZUH_ALERTS_JSON_PATH=\\wsl.localhost\Ubuntu\var\ossec\logs\alerts\alerts.json

OLLAMA_HOST=http://localhost:11434
OLLAMA_MODEL=phi4-mini

POSTGRES_DSN=postgresql+psycopg://soc_agent:<password>@localhost:5432/soc_agent
```

Then:

```powershell
python scripts/check_env.py
```

### 1a.7 Start services

```powershell
.\scripts\fix_wazuh_alert_perms.ps1   # refresh cross-boundary read perms
.\scripts\start_services.sh            # or the Windows equivalent of your ingestion entrypoint
```

If Wazuh's WSL2 instance isn't already running:

```bash
wsl -d Ubuntu
sudo systemctl start wazuh-manager
```


### 1a.3 Running without Wazuh — simulator setup

If you cannot install Wazuh locally (e.g. lack of resources, incompatible OS), you can use the bundled alert simulator to generate traffic. 

1. Create a dummy output file for the simulator:
   ```bash
   touch /tmp/alerts.json
   ```
2. Update `.env` to point to the simulator output:
   ```bash
   WAZUH_ALERTS_JSON_PATH=/tmp/alerts.json
   ```
3. Run the simulator in interactive or synthetic mode:
   ```bash
   # Synthetic continuous mode (1 alert per second)
   python scripts/alert_simulator.py --synthetic --output /tmp/alerts.json --rate 1
   
   # Interactive mode (TUI menu)
   python scripts/alert_simulator.py --interactive --output /tmp/alerts.json
   ```
The agent will ingest these synthetic alerts seamlessly.

---

## 1b. Local LLM setup: phi4-mini + Antares-350M

This section is the same on Linux, macOS, and Windows — it's plain
`hf`/`ollama` CLI usage, not tied to WSL2 or any OS-specific step
elsewhere in this doc. It covers **Milestone 4 / issue #15**: Ollama
serves both `phi4-mini` (primary reasoning) and `cisco-antares-350m`
(vulnerability-localization validator, see `src/reasoning/antares_client.py`).

### 1b.1 `phi4-mini` (primary)

Not gated, no account needed. `./scripts/start_services.sh` (Linux/macOS)
pulls this automatically; on Windows, or to pull it manually anywhere:

```bash
ollama pull phi4-mini
```

### 1b.2 `cisco-antares-350m` (validator) — requires Hugging Face access

Antares-350M ([`fdtn-ai/antares-350m`](https://huggingface.co/fdtn-ai/antares-350m))
is Apache-2.0 licensed, but the repo itself is **gated behind a manual
access-request review** — approval is not instant, so request access
before you need the model, not the day of.

1. **Install the HF CLI** (the old `huggingface-cli` binary is deprecated
   and no longer works — use `hf`):

   ```bash
   pip install -U "huggingface_hub[cli]"
   ```

2. **Request access** on the model page: visit
   [huggingface.co/fdtn-ai/antares-350m](https://huggingface.co/fdtn-ai/antares-350m),
   log in, and accept the access conditions. This is reviewed manually —
   there's no guaranteed turnaround, so treat it as an external dependency
   with unknown latency, not a same-day unblock.

3. **Authenticate** once access is approved:

   ```bash
   hf auth login
   ```

   The resulting token is what `HF_TOKEN` in `.env` / `docker-compose.yml`
   should be set to — a generic HF token without approved access to this
   specific gated repo will fail with a 403, even if it's otherwise valid.

4. **Get the model into Ollama.** The official repo ships safetensors
   only, no GGUF — Ollama's `ollama pull hf.co/<repo>:<tag>` shortcut
   only works against repos that already contain GGUF files, so it
   **cannot** pull `fdtn-ai/antares-350m` directly. Pick one:

   **Path A — convert the official weights yourself (recommended, slower):**

   ```bash
   hf download fdtn-ai/antares-350m --local-dir ./antares-350m-hf
   cat > ./antares-350m-hf/Modelfile <<'EOF'
   FROM .
   EOF
   ollama create cisco-antares-350m -f ./antares-350m-hf/Modelfile --quantize q4_K_M
   ```

   **Path B — pull a community GGUF conversion (faster, unverified provenance):**

   ```bash
   ollama pull hf.co/DevQuasar/fdtn-ai.antares-350m-GGUF
   ollama cp hf.co/DevQuasar/fdtn-ai.antares-350m-GGUF cisco-antares-350m
   ```

   **Path C — load from repo Git LFS weights (fastest, no HF account required):**

   ```bash
   git lfs pull --include="models/antares/*"
   ollama create cisco-antares-350m -f models/antares/Modelfile
   ```

   Path B skips the gating/review wait entirely, since it's a third-party
   repo, not the original gated one — useful for unblocking local dev
   while an access request is pending. If you use it, re-pull from Path A
   once your official access is approved; don't treat a community
   conversion as the long-term source for this model.

5. **Get the tokenizer.** `AntaresClient` is used both for CWE hunting (terminal loop)
   and as a secondary validator in `HallucinationGuard`. It builds every prompt itself via
   `tokenizer.apply_chat_template(...)` and sends the fully-rendered
   prompt to Ollama with `raw=True` — Ollama's own baked-in chat template
   is bypassed, so whichever path you used in step 4 doesn't affect
   correctness here, but you do need the actual HF tokenizer files
   locally:

   ```bash
   hf download fdtn-ai/antares-350m \
     --include "tokenizer*" "config.json" \
     --local-dir ./antares-350m-tokenizer
   ```

   Set in `.env`:

   ```
   ANTARES_TOKENIZER_PATH=./antares-350m-tokenizer
   ```

### 1b.3 Verify both models

```bash
ollama list   # should show phi4-mini and cisco-antares-350m
```

```bash
python -c "
from src.reasoning.llm_client import LLMClient
import time
c = LLMClient(host='http://localhost:11434')
for model in ('phi4-mini', 'cisco-antares-350m'):
    t0 = time.time()
    r = c.generate('Reply with the single word: pong', model=model)
    print(f'{model}: {time.time() - t0:.1f}s -> {r.text!r}')
"
```

Both calls should return well under 60s on 8GB-RAM / 4GB-VRAM class
hardware — this is the AC check for issue #15. If `cisco-antares-350m`
is missing or the pull failed silently, `start_services.sh` / the Docker
entrypoint (`scripts/ollama-entrypoint.sh`) will have logged a `WARNING`
and continued without it rather than failing the whole startup — check
those logs if `ollama list` doesn't show it.

---

## 1c. Hallucination guard secondary validator

Covers **Milestone 4 / issue #18** (LLM response validation and
hallucination guard, `src/reasoning/hallucination_guard.py`). This is a
**third** model role — distinct from `phi4-mini` (primary) and
`cisco-antares-350m` (validator, vulnerability localization only). It is
only called when the guard actually flags something (a primary-vs-ML
verdict conflict, or a hallucinated IOC), not on every triage, so its
latency/resource budget is more forgiving than the primary model's.

### 1c.1 Hardware reality check

Issue #18 names **Llama 3.3 70B** as the reference model for this role.
That does not fit this project's 8GB-RAM / 4GB-VRAM target hardware — see
DESIGN.md § LLM reasoning layer, which already dropped a Llama 3.3 70B
tier for the same reason on the primary/validator pair. Pick one:

- **Run it on the teammate's RTX 4050 machine** and point
  `OLLAMA_HOST` (or a separate host if you split it out — see
  `LLM_SECONDARY_VALIDATOR_MODEL` below) at that machine, the same way
  `start_services.ps1 -SkipOllama` already supports pointing at a
  teammate's Ollama instance for other models.
- **Substitute a smaller model** that fits local hardware — e.g.
  `llama3.2` (3B) or `llama3.2:1b` — by setting
  `LLM_SECONDARY_VALIDATOR_MODEL` accordingly. This is the practical
  default for solo local dev on the 1050-class machine.
- **Disable secondary validation entirely** with
  `LLM_SECONDARY_VALIDATION_ENABLED=false` if a third model genuinely
  isn't feasible. The guard still runs its verdict cross-check and IOC
  grounding check and persists conflicts either way — you just lose the
  arbitration opinion on top.

### 1c.2 Pull the model

```bash
# Pick whichever you decided on above; smaller models pull faster and are
# what most contributors on 8GB-RAM/4GB-VRAM hardware should actually use.
ollama pull llama3.2        # smaller substitute (recommended for 1050-class hardware)
# or, on hardware/hosts that can actually serve it:
ollama pull llama3.3
```

### 1c.3 Configure `.env`

```
LLM_SECONDARY_VALIDATOR_MODEL=llama3.2
LLM_SECONDARY_VALIDATION_ENABLED=true
LLM_SECONDARY_VALIDATION_TIMEOUT=180
CONFLICT_LOG_DSN=
```

Leave `CONFLICT_LOG_DSN` blank to reuse `POSTGRES_DSN` for the conflict
audit log (same DB, separate `triage_conflicts` table via
`ConflictStore`); set it explicitly only if you want the audit log in a
different database.

### 1c.4 Verify

```bash
ollama list   # should show whichever model you set LLM_SECONDARY_VALIDATOR_MODEL to
```

```bash
python -c "
from src.reasoning.llm_client import LLMClient
import os, time
c = LLMClient(host=os.environ.get('OLLAMA_HOST', 'http://localhost:11434'))
model = os.environ.get('LLM_SECONDARY_VALIDATOR_MODEL', 'llama3.2')
t0 = time.time()
r = c.generate('Reply with the single word: pong', model=model)
print(f'{model}: {time.time() - t0:.1f}s -> {r.text!r}')
"
```

Then run the full guard demo against real Ollama:

```bash
python scripts/demo_hallucination_guard.py
```

See the [README §Verification](../README.md#verification-issue-18-hallucination-guard)
for the unit-test commands (no live Ollama needed) and what the demo
script's output should look like.

---

## 2. Docker Compose (optional path)

> **Docker Compose is an optional convenience only.** It is not required
> for development. Everything you can do with it, you can also do
> natively — use whichever fits your machine.

### 2.1 Prerequisites

- Docker Engine ≥ 24 and Docker Compose plugin (`docker compose version`)
- At least 6 GB free RAM available to Docker (8 GB recommended)
- `.env` filled in — copy from `.env.example` first (see §1.5)
- ~5 GB free disk for images + model weights (model weights stored in `MODELS_DIR`, not baked into images)

> **On slow or metered connections:** The Ollama container pulls `phi4-mini` (~2.5 GB) on
> first start. The setup script handles this with retry + exponential back-off so a
> transient network drop doesn't abort the whole install. Tune `PULL_RETRIES` and
> `PULL_RETRY_DELAY` in `.env` if your connection is especially unreliable.

### 2.2 First-run walkthrough

**Use the setup script** — it handles image pulls with retry so a transient network
drop doesn't abort the install:

```bash
# 1. Run the setup script — does everything in order
bash scripts/docker-setup.sh
```

The script:
- Creates `.env` from `.env.example` if missing and prompts you to fill it in
- Validates required `.env` values
- Pre-pulls `postgres`, `wazuh`, and `ollama` base images one at a time with
  exponential-back-off retry (up to 5 attempts per image)
- Builds the `inference` and `agent` images in parallel
- Runs `docker compose up -d`

**Manual equivalent** (if you prefer step-by-step):

```bash
# 1. Copy and fill in environment config
cp .env.example .env
# Edit .env — set WAZUH_API_USER, WAZUH_API_PASSWORD, POSTGRES_PASSWORD at minimum

# 2. Pull base images separately (retry if interrupted)
docker pull postgres:16-alpine
docker pull wazuh/wazuh-manager:4.9.0
docker pull ollama/ollama:0.6.5

# 3. Build inference and agent images
docker compose build inference agent

# 4. Start the stack
docker compose up -d
```

```bash
# 5. Watch the Ollama model pull — phi4-mini (~2.5 GB), takes 5-15 min on first run
docker compose logs -f ollama
# Wait for: "[ollama-entrypoint] model setup complete."

# 6. Check all services are healthy
docker compose ps
```

Expected output (all services `healthy`):

```
NAME                   IMAGE                             STATUS
soc-agent-wazuh        wazuh/wazuh-manager:4.9.0         Up (healthy)
soc-agent-ollama       ollama/ollama:0.6.5               Up (healthy)
soc-agent-postgres     postgres:16-alpine                Up (healthy)
soc-agent-inference    soc-agent-inference               Up (healthy)
soc-agent              soc-agent                         Up (healthy)
```

> **Health check timings:**
> - `wazuh`: 60s start period (takes ~30-40s to init)
> - `ollama`: **10 min** start period — covers a first-time model pull on slow connections
> - `postgres`: 30s start period
> - `inference`: 60s start period (model warm-up ~20s)
>
> The `agent` waits on all four being `healthy` before starting.

**Customisation without editing `docker-compose.yml`:**

```bash
# Copy the override template
cp docker-compose.override.yml.example docker-compose.override.yml
# Uncomment what you need (skip Ollama container, GPU, custom model dir, etc.)
docker compose up -d
```

**Slow/metered connections — tune pull retries:**

Add to `.env` before running the setup script:
```ini
PULL_RETRIES=10       # default 5 — increase on flaky connections
PULL_RETRY_DELAY=15   # default 10s — seconds between first retry (doubles each attempt)
```

```bash
# 5. Verify the inference service
curl -s http://localhost:8000/healthz | python3 -m json.tool
# Expected: {"status": "ok", "models": {"cnn": {"loaded": true}, "lstm": {"loaded": true}}}

# 6. Verify the agent is running
curl -s http://localhost:8765/health
# Expected: {"status": "ok"}

# 7. Follow agent logs
docker compose logs -f agent
```

### 2.3 Stopping and restarting

```bash
# Stop all services (keeps volumes)
docker compose down

# Stop and remove volumes (wipes Postgres data and Wazuh state)
docker compose down -v

# Restart a single service
docker compose restart agent

# Rebuild the agent image after code changes
docker compose up -d --build agent
```

### 2.4 Running individual services

```bash
# Inference service only (useful for testing without the full stack)
docker compose up -d inference

# Ollama only (useful when running the agent natively but wanting Docker Ollama)
docker compose up -d ollama
```

---

## 3. Native first-run checklist

After completing sections 1–1c on a clean Ubuntu 22.04 machine, run through
this checklist in order before declaring the setup done:

```bash
# 1. Environment validation — fix any FAIL before continuing
python scripts/check_env.py

# 2. Verify both LLM models respond
python -c "
from src.reasoning.llm_client import LLMClient
import time
c = LLMClient(host='http://localhost:11434')
for m in ('phi4-mini', 'cisco-antares-350m'):
    t0 = time.time()
    r = c.generate('Reply with the single word: pong', model=m)
    print(f'{m}: {time.time()-t0:.1f}s -> {r.text!r}')
"
# Both should return 'pong' in under 60s

# 3. Verify the inference service
python scripts/run_inference_service.py &
sleep 5
curl -s localhost:8000/healthz | python3 -m json.tool
# Expected: status ok, both models loaded

# 4. Ingest any pending Wazuh alerts
python ingest_alerts.py

# 5. Run the hallucination guard demo
python scripts/demo_hallucination_guard.py
# Expected: two ConflictRecord objects printed, one CONFLICT, one hallucinated IOC

# 6. Start the agent
python -m agent
# Expected: prompt [soc-agent | N active alerts] >
```

If all six steps complete without errors, the setup is verified.

---

## 4. How the codebase picks a mode

The agent never checks "is Docker running" to decide anything. It reads
`AGENT_ENV` (`native` or `docker`), which `start_services.sh` and
`docker-compose.yml` set automatically. All other config (Wazuh URL, Ollama
host, Postgres DSN, etc.) comes from environment variables in both paths,
so the two setups never assume the other is present.

---

## 5. Troubleshooting FAQ

### FAQ 1 — `python scripts/check_env.py` reports Wazuh FAIL

**Symptom:** `WAZUH_API_URL` is reachable but check_env reports a connection failure or 401.

**Cause (a):** Wazuh manager not running.
```bash
sudo systemctl status wazuh-manager
sudo systemctl start wazuh-manager
```

**Cause (b):** Default credentials were not rotated and `check_env.py` uses the ones from `.env`.
```bash
# Confirm credentials match .env values
curl -k -u "$WAZUH_API_USER:$WAZUH_API_PASSWORD" \
  -X GET "https://localhost:55000/security/user/authenticate?raw=true"
# If this returns a token, credentials are correct
```

**Cause (c):** `vulnerability-detection` or `indexer` modules stalling the API (Wazuh 4.8+).
Disable them in `/var/ossec/etc/ossec.conf` (see §1a.2) and restart.

---

### FAQ 2 — Ollama model pull hangs or fails

**Symptom:** `ollama pull phi4-mini` stalls indefinitely or exits with a network error.

**Cause (a):** DNS / proxy blocking `ollama.com`.
```bash
curl -v https://ollama.com   # confirm reachability
```

**Cause (b):** Disk space exhausted.
```bash
df -h ~/.ollama   # phi4-mini needs ~2.5 GB free
```

**Cause (c):** Ollama daemon not running when you attempt the pull.
```bash
ollama serve &
sleep 2
ollama pull phi4-mini
```

**Cause (d):** `cisco-antares-350m` pull fails with 403 — HF access not yet approved.
Use the community GGUF as a temporary unblock while the access request is reviewed
(see §1b.2 Path B).

---

### FAQ 3 — `docker compose ps` shows `inference` or `agent` as `unhealthy`

**Symptom:** One or more services stuck in `starting` or `unhealthy` after `docker compose up -d`.

**Cause (a):** Ollama still pulling the model — the `agent` health check will fail until Ollama is
`healthy`. Wait for the pull to finish:
```bash
docker compose logs -f ollama
# Wait for: model 'phi4-mini' is ready
```

**Cause (b):** Inference container can't load model artifacts.
```bash
docker compose logs inference
# Look for: FileNotFoundError or model load errors
# Fix: confirm MODELS_DIR in .env points to a directory containing models/cnn/ and models/lstm/
```

**Cause (c):** Postgres not ready when inference/agent starts.
```bash
docker compose restart inference agent
# Both depend on postgres: service_healthy; a restart after postgres is up resolves this
```

---

### FAQ 4 — Alert file permissions break after Wazuh log rotation

**Symptom:** `ingest_alerts.py` worked yesterday but fails today with `PermissionError`.

**Cause:** Wazuh rotates `alerts.json` periodically. The new file does not inherit the `o+r`
permissions set manually.

**Fix (Linux):**
```bash
sudo chmod o+r /var/ossec/logs/alerts/alerts.json
```

**Fix (Windows / WSL2):** Run the bundled script — it wraps the four `chmod` commands:
```powershell
.\scripts\fix_wazuh_alert_perms.ps1
```

For a durable fix, add a Wazuh `logrotate` postrotate hook or a `cron` job that
runs the chmod commands after each rotation.

---

### FAQ 5 — WSL2 memory pressure causes timeouts or OOM kills

**Symptom:** On Windows, the WSL2 VM gradually consumes RAM; Wazuh API requests time out
or the WSL2 terminal freezes.

**Cause:** WSL2 defaults to claiming up to 50% of total RAM (or 8 GB, whichever is smaller).
On an 8 GB machine that's 4 GB gone before anything else starts.

**Fix:** Cap WSL2 memory in `%UserProfile%\.wslconfig`:
```ini
[wsl2]
memory=4GB
processors=2
swap=1GB
```

Apply:
```powershell
wsl --shutdown
```

Verify inside WSL2:
```bash
free -h   # "total" should match your configured cap
```

When not actively working with Wazuh, `wsl --shutdown` from PowerShell reclaims that
memory for Windows, Ollama, and VS Code. Restart WSL2 and the manager only when needed:
```bash
wsl -d Ubuntu
sudo systemctl start wazuh-manager
```
