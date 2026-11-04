# Alert retrieval, pagination and troubleshooting

*Issue #153 (QoL#2). Code: `src/wazuh/storage.py`. Tests:
`tests/test_alert_pagination.py`, `tests/test_alerts_command.py`.*

## The reported defect

Roughly 1,030 alerts existed in the database while the application displayed a
small fraction of them. The investigation found two distinct ways that happens,
and both are now closed and tested. They are worth separating, because they look
identical from a terminal and have different fixes.

### 1. A display limit that cannot be raised

`AlertStore.recent()` took `limit: int = 10` and there was no `alerts` command
in the REPL at all — so the only way to read alerts was through the SOC agent's
`list_alerts` tool, at whatever limit it passed. A caller could not ask for
more, and nothing on screen distinguished "10 alerts exist" from "10 were
fetched".

**Fixed by:** `AlertStore.page()` with an explicit `limit`/`offset`, where
`limit=None` means no limit. `DEFAULT_PAGE_SIZE` (50) is a display default, not
a ceiling. `alerts <count>`, `alerts all` and `--offset` are all available from
the REPL.

### 2. A "count" that was really the page size

The more misleading failure. If an application fetches a page and reports
`len(rows)`, the number it prints is the page size — so a table of 1,030 alerts
reports "25" and looks empty, while `SELECT count(*)` in `psql` disagrees.

**Fixed by:** `AlertPage.total` is a separate `SELECT count(*)` over the same
filter, counted in SQL. `AlertPage.summary()` renders `showing 1-25 of 1030`, so
the page size and the total can never be confused on screen. A test asserts the
application count equals the direct SQL count on a 1,030-row table.

### 3. The one that had not been found yet: unstable page boundaries

`ORDER BY ts DESC` is **not a total order** when alerts share a timestamp — and
they do constantly, because a burst of failed logins, or a scenario generator
stamping a phase, produces many events at the same instant. With ties the
database may return them in any order, and it need not pick the same order
twice. Paging over that **silently skips some rows and repeats others**: every
page looks plausible in isolation, and the totals only disagree if you collect
the ids and compare.

**Fixed by:** every ordered query appends `id` as a tiebreaker, making the order
total. `tests/test_alert_pagination.py::test_paging_is_stable_when_every_timestamp_is_identical`
pages through 300 alerts that all share one timestamp and asserts all 300 appear
exactly once.

## Querying

One filter object, shared by the terminal and the future dashboard API, so the
two cannot drift:

```python
from src.wazuh.storage import AlertQuery, AlertStore

store = AlertStore(dsn=settings.postgres_dsn)

page = store.page(
    AlertQuery(severity=["critical", "high"], host="web-01", since=one_hour_ago),
    limit=100,
    offset=0,
    order_by="ts",
    descending=True,
)

page.alerts       # the rows
page.total        # how many match the filter, not how many are on screen
page.has_more     # whether to offer another page
page.next_offset  # where that page starts
page.summary()    # "showing 1-100 of 1030 (severity critical/high, host web-01)"
```

| Filter | Matches |
|---|---|
| `severity` | One value or a list (OR). Case-insensitive. |
| `source` | `wazuh`, `journalctl`, … |
| `host` | Either `agent_name` or `agent_id` — whichever the caller has |
| `source_ip`, `user`, `rule_id` | Exact match on the indexed column |
| `since` / `until` | Half-open window: `since` inclusive, `until` exclusive |

Every filter maps to an indexed column. `store.count(query)` answers the same
question in SQL without fetching rows.

**Sorting** is an allow-list (`SORTABLE_COLUMNS`), not `getattr`, because the
sort key reaches the store from a CLI argument and eventually an HTTP query
string.

**Large reads** use `store.iter_all(query, batch_size=500)`, which pages in SQL
and yields each row exactly once. Nothing in this module loads the whole table
to count it.

## Terminal usage

```
heimdall> alerts                      # the display default
heimdall> alerts 200                  # any count
heimdall> alerts all                  # everything
heimdall> alerts 100 --offset 100     # the second hundred
```

A mistyped argument is an error, not a silent fallback to the default — `alerts
1oo` reporting 20 rows is how this class of bug hides.

## Troubleshooting: "my alerts are missing"

Work down this list. The first two steps catch the large majority.

**1. Confirm which database you are reading.**

```
heimdall> status
```

`status` now prints the dialect and the database name alongside the count. The
single most common cause of "the alerts are gone" is an application pointed at a
different database than the `psql` session you are comparing against — a
`POSTGRES_DSN` that fell back to the SQLite default, for instance.

Programmatically:

```python
store.describe_backend()
# {'dialect': 'postgresql', 'database': 'heimdall', 'host': 'localhost',
#  'current_schema': 'public', 'search_path': '"$user", public',
#  'alert_count': 1030, 'tables': [...]}
```

Credentials are redacted from any DSN this prints.

**2. Compare the application count with SQL directly.**

```sql
SELECT count(*) FROM alerts;
```

If that disagrees with `status`, it is a connection or schema problem, not a
query problem. Check `current_schema()` and `search_path` from
`describe_backend()`: a table in a schema outside the search path is invisible
to unqualified queries while plainly present in the database.

**3. Check the time window.** `alerts --since 1h` (QoL#3) and any `since`/`until`
filter compare in **UTC**. A naive datetime is coerced to UTC rather than being
interpreted in whatever the session timezone happens to be, which is the other
way a "last hour" filter silently returns nothing. If a row's `ts` was written
from a source with a wrong clock, it will fall outside the window — compare
`ts` against `ingested_at`.

**4. Check the filter, not the table.** `page.summary()` always prints the filter
it applied (`no filter` when there is none). A total of 0 under a filter and a
non-zero `store.count()` means the filter excluded everything.

**5. Read the error.** A database failure raises `StorageError` naming the
operation and the (redacted) DSN it was attempted against, rather than letting a
raw `OperationalError` traceback reach the terminal — that traceback reads as an
application crash, and the usual reaction is to assume the data is gone.

## What is not addressed

- **No cursor-based pagination.** `OFFSET` is correct and stable here because the
  order is total, but on a very large table a deep offset still scans. A
  keyset cursor (`WHERE (ts, id) < (:ts, :id)`) would be the next step if deep
  paging becomes common.
- **No server-side result caching.** `page()` issues two statements, the slice
  and the count. Both are indexed; neither is cached.
- **Postgres was not exercised in CI.** The 1,030-row regression tests run on
  SQLite, which is what the test suite can provision. The schema, the ORM
  mapping and the ordering are dialect-independent, but a Postgres-specific
  behaviour would not be caught here. `describe_backend()` reports
  `current_schema` and `search_path` precisely because that is the gap.

## Related

- `src/wazuh/storage.py` — the store, the query object and the page
- `docs/configuration.md` — `POSTGRES_DSN` and related settings
