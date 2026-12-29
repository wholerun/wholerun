# The audit log

wholerun records every decision about a live run in `<state directory>/audit/`. This page describes the files, how to check them, and what they cannot show.

## Checking a log

```sh
wholerun audit verify <state directory>
wholerun audit verify -expect <seq:hash> <state directory>
```

It needs no settings file and no secrets, and works while the gateway is running. It prints the number of files and records, the first and last sequence number, and the last hash as `seq:hash`.

**Keep a copy of that `seq:hash` somewhere else.** With `-expect`, verify then also fails if the log was cut before that point or rebuilt.

| Exit code | Meaning |
|---|---|
| 0 | The chain is whole. A missing start (files you archived) or an unfinished last record is reported, but is not damage |
| 1 | Damage, no log, or the log does not match `-expect` |
| 2 | Wrong usage |

## What it cannot show

- **It is not tamper-proof.** The chain shows accidental damage and careless edits. Someone who can write the files can rebuild the whole chain, or cut records off the end. Only a `seq:hash` kept elsewhere shows that, and only up to that point.
- **Requests without a live token** are not here. Neither is a run that reached its maximum lifetime: no record says that it expired.
- **The order can differ from the state files** when calls run in parallel. The state files decide what is allowed. This log is evidence.
- **Deleting the state directory deletes the log.** Copy it first if you need it.

## Files

Files are named `00000001.log`, `00000002.log` and so on. A new one starts before a file would pass 64 MiB, and carries on the same chain. wholerun never deletes them. You can move the oldest ones away, but a gap in the middle counts as damage. Names that do not end in `.log` are ignored.

**Disk use.** A typical allowed refund takes 349 bytes, and its outcome 333. Each root run can record 100,000 calls and refused sub-agent requests, about 65 MiB at that size, and 1.6 GB if every line were as long as it can be. After that, one `run_full` record is written and the rest are refused without a record. The count is kept in memory, so it starts again when the gateway restarts. There is no limit on the total.

## Records

One line per record: the SHA-256 of the JSON in lowercase hex, a space, and the JSON.

```text
b06c526d69a7ebebb399e01a1474950c2e4ae0c2e37a244546511980a2f4ba1b {"seq":1,"time":"2026-01-01T00:00:00Z","prev":"0000000000000000000000000000000000000000000000000000000000000000","event":"run_started","run":"run1","agent":"agent1"}
```

Every record has `seq` (from 1, across all files), `time` (UTC), `prev` (the hash of the record before it, or 64 zeros for the first) and `event`.

| Event | Other fields | Written when |
|---|---|---|
| `run_started`, `child_created` | `run`, `agent` | A run or sub-agent was created |
| `child_refused` | `run`, `agent` | `agent` asked for a sub-agent it may not have |
| `run_ended` | `run`, `agent` | A run, or one sub-agent, was ended |
| `call` | `run`, `agent`, `tool`, `decision`, `rule` | A call was `allowed` or `refused` |
| `outcome` | `run`, `agent`, `tool`, `decision`, and `rule` if withheld | The result of an allowed call was `released` or `withheld` |
| `run_full` | `run`, `agent` | The run reached its 100,000 records |
| `recovered` | `bytes`, if any were cut | An unfinished last line was repaired at startup |

- `run` is the ID of the root run, and `agent` the ID of the run or sub-agent that acted. They are equal for the root. Both are random and are not tokens.
- `rule` names the rules that were checked on an allowed call (`owner`, `seen`, `limit`, `taints`, `tainted`, `remember`, or `none`), or the reason for a refused call or a withheld result.
- `tool` is the name in the settings. A name that is not there is recorded as `unknown`, because the agent chose it.
- **No record holds** a principal, argument, result, record ID, token, or key.
- An allowed call with no outcome means that wholerun stopped before it could release the result.

Unknown, repeated, missing and empty fields count as damage.

## When it is written

An allowed call is written and synced to disk **before it is sent**. Everything else is written before the reply but not synced on its own: it survives a killed process, but the last few records could be lost in a power cut. We have not tested power loss.

If a write fails, wholerun refuses every further call until it is restarted, and withholds any result it has not released yet.

At startup, only the newest two files are checked. An unfinished last line is repaired and recorded. Any other damage in them stops startup. Run verify to check the older files.

## Checking it by hand

```sh
line=$(sed -n '1p' state/audit/00000001.log)
printf '%s' "${line#* }" | sha256sum
```

The result must match the start of that line, and `prev` in the next one. On a Mac, use `shasum -a 256`.
