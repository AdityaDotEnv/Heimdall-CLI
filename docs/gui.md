# The SIEM dashboard and dual launchers

*Issue #159 (QoL#8). Backend: `src/api/dashboard.py`. Frontend: `frontend/`.
Launchers: `Heimdall-GUI.sh`, `Heimdall-CLI.sh --gui`, shared
`scripts/bootstrap.sh`. Backend tests: `tests/api/test_dashboard.py`; launcher
tests: `tests/test_gui_launchers.py`.*

A light-theme React/TypeScript dashboard over FastAPI, taking its shape from
Wazuh: useful operational information, not decorative charts. Every number comes
from the same `AlertStore` the CLI reads, so the two cannot disagree.

## Launching it

Two paths, the same environment:

```bash
./Heimdall-GUI.sh              # standalone: bring up the backend and serve the GUI
./Heimdall-CLI.sh --gui        # from the CLI launcher, reusing its prepared env
./Heimdall-GUI.sh --check      # validate prerequisites and exit
./Heimdall-GUI.sh --api-only   # backend only, no frontend
```

### One bootstrap, no duplication

The issue is explicit that the two launchers must not duplicate environment
setup. So the shared logic — virtual environment, dependency check,
configuration, environment export — lives once in `scripts/bootstrap.sh`, and
**both** launchers source it. `Heimdall-CLI.sh` was refactored to use it too, so
its venv and dependency handling is the same code the GUI runs, not a copy.
Tests assert neither launcher contains `-m venv` or `pip install -r
requirements.txt` — that logic exists only in the bootstrap.

`--gui` on the CLI launcher hands off to `Heimdall-GUI.sh` **after** the shared
bring-up has run, so the GUI path never sets up a second environment.

### What the GUI launcher does

1. Source the shared bootstrap (venv, dependencies — adding `fastapi` and
   `uvicorn` to the check — configuration, environment).
2. Verify the database is reachable, printing which one and how many alerts it
   holds — the same "which database is this" answer the CLI's `status` gives.
3. Report the frontend state: a built bundle, a dev setup, needs `npm install`,
   or no Node at all. Reported rather than guessed, because the right message
   differs in each.
4. Refuse to start a second backend on a port that already answers; reuse it.
5. Start the FastAPI backend, wait for `/healthz`, then serve the frontend.
6. Track every process it starts and tear them down on exit — never signalling
   one it did not start.

## The backend

`src/api/dashboard.py` mounts a `/dashboard` router on the existing inference
service. Every metric is a `GROUP BY` query over the alert store — never a
fetch-and-tally, which would fall over on the thousand-row database that
motivated #153. The aggregation reuses the `AlertQuery` filter from #153, so a
filtered dashboard view and a filtered `alerts` command select identically.

| Endpoint | Returns |
|---|---|
| `GET /dashboard/overview` | totals, by-severity, by-source, top hosts, 24h/7d, backend identity |
| `GET /dashboard/alerts-over-time?hours=&buckets=` | a bucketed time series |
| `GET /dashboard/severity`, `/sources`, `/top-hosts` | the individual distributions |
| `GET /dashboard/alerts?limit=&offset=&severity=` | a filtered, paged slice, demo rows flagged |

The time series is bucketed in Python over one ordered scan rather than with
dialect-specific date functions, because `strftime` (SQLite) and `date_trunc`
(Postgres) disagree and a series that rendered on only one backend would be
worse than one bounded scan. A database failure is a `503` with the reason, not
a `500`.

CORS is allowed from `localhost` dev origins only (overridable with
`HEIMDALL_GUI_ORIGINS`); in production the built bundle is served by the backend
itself, same-origin, so no cross-origin request happens at all.

## The frontend

React + TypeScript + Vite, built under `strict` TypeScript with zero errors. It
pulls in **no charting library** — the one chart is a hand-rolled SVG — so there
is nothing that can break `npm run build` beyond React and Vite themselves.

- **`src/lib/api.ts`** — the typed client. Its interfaces mirror the Pydantic
  models and are the contract between the halves. A network failure surfaces as
  a banner, not a blank page.
- **`src/lib/theme.css`** — the light theme. Severity colours match the
  terminal's, so an analyst reads them the same way in both.
- **`src/components/`** — KPI tiles, distribution bars, the SVG time chart, and
  the recent-alerts table.
- It refreshes every 15 seconds, so a continuously-ingesting system (#155) shows
  new alerts without a manual reload, and it marks demo rows (#152) with a
  badge and a mode strip.

### Building it

```bash
cd frontend
npm install
npm run build      # produces frontend/dist, which the backend then serves at /
# or, for development:
npm run dev        # dev server, proxying /api to the backend
```

`frontend/node_modules` and `frontend/dist` are gitignored — the source is
committed, the build is not. The backend serves `frontend/dist` at `/` when it
exists, so after one `npm run build` the dashboard is same-origin on the API's
port; without it, `--api-only` and the dev-server path still work.

## What is not addressed

- **The build is not committed, by design.** The source compiles cleanly
  (verified here with `npm run build`), but `node_modules` and `dist` are not in
  the repository. A deployment runs `npm install && npm run build` once, which
  the launcher detects and reports.
- **The dashboard is the overview page.** It covers the issue's Overview
  metrics in full. The deeper per-section drill-downs (a dedicated telemetry
  page, an investigations page) are not built; the API endpoints and the typed
  client are structured so they can be added without backend changes.
- **No live push.** Updates are a 15-second poll, not WebSocket/SSE. The issue
  lists live updates as an option; polling is the simpler choice that needs no
  new backend surface, and the endpoints are cheap `GROUP BY` queries.
- **No authentication on the dashboard endpoints.** They are read-only over the
  alert store and bound to localhost by the launcher; a network-exposed
  deployment should put them behind the same auth as the rest of the service.

## Related

- `docs/alert_retrieval.md` — the `AlertQuery` the metrics reuse (#153)
- `docs/ingestion_lifecycle.md` — the continuous ingestion the refresh surfaces (#155)
- `docs/demo_mode.md` — the demo rows the dashboard badges (#152)
