# Phase 12 operational closure: request ledger and kill switch

This note closes the bounded F4 and F5 work. It adds shared instrumentation only; it does not change candidate construction, chain contracts, profiles, evidence grades, or the unattended allowlist. The measurements use local test services and are not service guarantees.

## F4: unified request ledger

Every request admitted through the scoped Python adapter or a supported scanner's request-aware proxy now produces a request ID and lifecycle records in `scope.request_ledger_events`:

| Lifecycle | Meaning | Counts against the shared budget |
| --- | --- | --- |
| `attempted` | The Python client or scanner proxy asked to send the request | No |
| `dispatched` | Scope, deadline, kill-switch, rate, and budget checks passed immediately before transport | Yes |
| `completed` | A response body was consumed, a transport error occurred, or a response was cancelled/closed | No |

A request rejected before dispatch has only its `attempted` record, with a terminal outcome such as `scope_denied`, `budget_stop`, `error`, or `cancelled`. The hash-chained audit also records the blocked decision. The report ledger keeps query values out of `url_or_route` and binds each row to the same `run_id` and `target_fingerprint` as its live report. Scanner requests include the scanner child PID when the request came from a managed child process.

`bytes_out` records the request body size when the body is a byte or text value; it is zero when the body size cannot be measured by the adapter. `bytes_in` records response body bytes as they are consumed. These values do not include HTTP headers.

All supported scanner wrappers create the local request-aware proxy and pass its proxy settings before starting a child. The proxy requires a finite shared request budget and request rate. If proxy setup or scanner accounting is unavailable, the scanner cannot be dispatched through the scoped pipeline. Python and scanner requests use the same counter, rate policy, total response-byte limit, and validation reserve.

Focused verification on local services:

- Python and scanner events were reconciled by the existing Phase 12 analyzer as `reconciled_reported_dispatches`.
- The integration run recorded a scanner request, then a Python attempt rejected before dispatch at the shared budget. It reported two attempts, one dispatch, one completion, and one budget-stop outcome; only the dispatched request counted toward the budget.
- Query values were absent from recorded paths, response bytes were counted, and a scanner child PID was present.

The live report schema carries `request_ledger_schema_version: 1`, `request_ledger_status`, and the event list under `metrics.scope` and the top-level scope snapshot. Reports created before this instrumentation remain historical and do not gain retroactive lifecycle events.

## F5: measured stop behavior

The local-only harness is [phase12_kill_switch_measurement.py](../benchmarking/phase12_kill_switch_measurement.py). Its saved run is [kill-switch-measurements.json](../reports/phase12/kill-switch-measurements.json).

| Measurement | Samples | Min | Median | Max |
| --- | ---: | ---: | ---: | ---: |
| New Python request blocked after switch activation | 10 | 0.000780 s | 0.000912 s | 0.002066 s |
| Scanner child process exited after switch activation | 5 | 0.208759 s | 0.209232 s | 0.211910 s |

For the in-flight case, the local server held its response for 350 ms. The kill file was created after the server accepted the request. The request returned to the adapter 0.357587 seconds later; because the switch was active before the headers arrived, the adapter closed and rejected the response. The kill switch does not interrupt a Python request already blocked in transport. If response headers have already reached the caller before switch activation, the current code may continue consuming that response. Later dispatches are blocked immediately once the switch is observed.

The scanner measurement polls child processes at 200 ms intervals. It records process exit itself and excludes proxy shutdown time. All five scanner children were terminated by the switch. The measured values reflect one macOS environment and short local requests; the stored sample values are reproducible measurements, not latency bounds for remote networks or loaded hosts.

## Verification

The focused tests cover scope admission, metered Python/scanner traffic, scanner child attribution, ledger reconciliation, and the Phase 12 analyzer. The harness also verifies the in-flight response behavior and measures actual local stop latencies. F4 and F5 are met for new runs using this instrumentation; older fixture reports remain unchanged.
