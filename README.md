# logtriage

[![ci](https://github.com/Nitaru/logtriage/actions/workflows/ci.yml/badge.svg)](https://github.com/Nitaru/logtriage/actions/workflows/ci.yml)

First-pass triage of Linux logs and support bundles. Point it at a directory of logs and it reports the known failure
patterns it finds (OOM kills, disk and NVMe errors, filesystem shutdowns, hung tasks, crashed or flapping services, link
drops...), split into what the logs **prove** happened and what they only **suggest**, with what to check next and a
timeline.

```sh
pip install git+https://github.com/Nitaru/logtriage
logtriage /path/to/bundle                  # text report
logtriage -f markdown bundle/ > triage.md  # paste into a ticket
logtriage -f json bundle/ | jq .           # for scripts
```

Exit status: `0` nothing found, `1` findings, `2` error. No dependencies outside the Python standard library (3.11+).

## Why

In my day job I investigate incidents on production cloud and storage clusters, and the first twenty minutes of a case are
always the same: open a multi-gigabyte problem report, grep for the usual suspects, and work out which error came first.
This tool does that pass. It deliberately keeps **found** (the line itself proves it: a process was killed, a sector
failed) apart from **suspected** (a symptom such as a hung task, whose cause still needs confirming), because mixing the
two is how escalations go wrong.

## Example

`examples/storage-incident/` is a two-hour bundle from a database host (1,303 lines, mostly normal activity):

```
$ logtriage examples/storage-incident
logtriage: 2 file(s), 1,303 lines, 9 finding(s): 4 critical, 5 warning

FOUND (the log line itself proves it happened)
  CRITICAL  Disk I/O error: nvme0n1  x6  2026-11-20 03:14:36 .. 2026-11-20 03:14:41  on db1
            why:   Reads or writes failed on a block device. Data on it may be at risk.
            check: smartctl -a /dev/DEVICE (or nvme smart-log); check cabling or the controller if several devices fail at once.
            > examples/storage-incident/var/log/kern.log:9  Nov 20 03:14:36 db1 kernel: I/O error, dev nvme0n1, sector 88342016 ...
  ...
SUSPECTED (a symptom: confirm the cause)
  WARNING   Task blocked for a long time: postgres  x1  2026-11-20 03:16:50  on db1
  ...
  WARNING   Network link down: eno1  x1  2026-11-20 02:41:03  on db1

TIMELINE (first and last occurrence)
  2026-11-20 02:41:03  first  warning   Network link down: eno1
  2026-11-20 03:12:00  first  warning   NVMe command timeout: nvme0
  2026-11-20 03:14:04  last   warning   NVMe command timeout: nvme0
  2026-11-20 03:14:35  first  critical  NVMe controller reset or down: nvme0
  2026-11-20 03:14:36  first  critical  Disk I/O error: nvme0n1
  2026-11-20 03:14:41  last   critical  Disk I/O error: nvme0n1
  2026-11-20 03:14:43  first  critical  Filesystem error or forced read-only: nvme0n1p1
  2026-11-20 03:16:50  first  warning   Task blocked for a long time: postgres
  2026-11-20 03:16:51  first  warning   Task blocked for a long time: xfsaild/nvme0n1p1
  2026-11-20 03:17:01  first  warning   Service failed: postgresql@16-main.service
  2026-11-20 03:17:26  last   warning   Service failed: postgresql@16-main.service
  2026-11-20 03:17:33  first  critical  Service gave up restarting: postgresql@16-main.service
```

The timeline reads as the incident happened: the drive timed out, its controller went down, writes failed, XFS shut
itself down, PostgreSQL blocked and then crashed until systemd gave up. The link drop half an hour earlier is listed, but
as suspected, and the timeline shows it is unrelated. The example is synthetic (written for this README); a test keeps
its output as documented.

## How it works

- **Input:** files or directories (recursively), `.gz` included. Each line's timestamp is parsed from journalctl
  `short-iso`, traditional syslog, `dmesg -T` or raw `dmesg` (seconds since boot). Binary files, such as `.journal`
  files, are skipped with a hint to export them with `journalctl --file FILE -o short-iso`.
- **Streaming:** files are read line by line, and each finding keeps a count, its first and last line and three samples,
  so memory does not grow with the input.
- **Fast rejection:** each rule lists plain strings that a matching line must contain. One search for all of them throws
  away the lines that cannot match anything (nearly all of them), before any timestamp is parsed or regex tried.
- **Rules** are data, in [`src/logtriage/rules.toml`](src/logtriage/rules.toml): id, severity, found or suspected, the
  strings and regex, why it matters, what to check. A regex's named group (device, process, unit) splits the findings, so
  errors on `sda` and `sdb` are two findings. Add or replace rules with `--rules my-rules.toml`.

| Rule | Severity | Evidence | Meaning |
|---|---|---|---|
| `kernel-panic` | critical | found | Kernel panic |
| `kernel-bug` | critical | found | Kernel BUG or oops |
| `oom-kill` | critical | found | Process killed by the OOM killer (host or cgroup) |
| `disk-io-error` | critical | found | Disk I/O error |
| `fs-error` | critical | found | Filesystem error or forced read-only |
| `nvme-controller-down` | critical | found | NVMe controller reset or down |
| `nvme-timeout` | warning | found | NVMe command timeout |
| `hardware-error` | critical | found | Machine check or uncorrected memory error |
| `memory-corrected` | warning | found | Corrected memory errors (ECC) |
| `soft-lockup` | critical | found | CPU soft lockup |
| `hung-task` | warning | suspected | Task blocked for a long time |
| `rcu-stall` | warning | suspected | RCU stall |
| `segfault` | warning | found | Process crashed (x86 and arm64 wording) |
| `service-failed` | warning | found | systemd service failed |
| `service-restart-loop` | critical | found | systemd gave up restarting a service |
| `link-down` | warning | suspected | Network link down (NIC or bond member) |
| `conntrack-full` | critical | found | Connection tracking table full |
| `nfs-not-responding` | warning | suspected | NFS server not responding |
| `disk-full` | warning | found | No space left on device |
| `smart-failing` | critical | found | SMART reports failing or bad sectors |

## Results (measured 2026-12-01)

**On a real kernel.** I used the Linux VM inside Docker Desktop (arm64, kernel 7.0.14):

| Step | Result |
|---|---|
| Kernel log as it was (596 lines of boot and container activity) | **0 findings**, exit 0 |
| Ran a container with a 64 MB limit that allocates 500 MB | the kernel killed it (exit 137) |
| Ran a process that reads address 0 | it died with SIGSEGV (exit 139), and the kernel logged **nothing**: this VM has `debug.exception-trace=0` |
| Turned `debug.exception-trace` on, crashed it again, then turned it back off | the kernel logged `python3[1211]: unhandled exception: DABT (lower EL) ...` |
| logtriage on the new log (840 lines) | first version: the OOM kill only. **The crash was missed**: my rule only knew x86's `segfault at`, and arm64 words it differently |
| After adding the arm64 wording (and the real line as a test case) | **exactly 2 findings**: the OOM kill of `python3` (critical, found) and the crash of `python3` |

That real log is in `tests/data/` and CI checks that it still gives exactly those two findings. The missed crash matters
beyond my laptop: arm64 servers (AWS Graviton, for one) log crashes the same way.

**On a large file.** A 1.0 GB log (11.6 million lines of realistic noise with errors mixed in) on an Apple M5:

| Version | Time | Peak memory |
|---|---|---|
| First version: one combined regex of all the patterns, tried on every line | 240.7 s | 23.6 MB |
| With the literal prefilter | **24.8 s** (about 470,000 lines/s) | 23.4 MB |

Both versions reported identical findings and counts. At that speed a 16 GB problem report takes about 7 minutes, in
constant memory.

## What is tested

`pytest`, run by CI on Python 3.11 and 3.13, along with ruff and strict mypy:

- **Every rule** against realistic lines it must catch (36 lines, at least one per rule, also checking the device or
  process it extracts), and **22 lines from healthy systems** it must ignore, several worded close to a rule ("NIC Link is
  Up", "nfs: server nas01 OK", "oom_reaper: reaped process").
- **Timestamp parsing** for the four formats, a missing year, Feb 29 in a non-leap year, and invalid UTF-8.
- **Grouping, ordering and the timeline**; **rules files** (custom rules, overrides, and five kinds of malformed file);
  **the CLI** (exit codes, the three formats, binary files, missing paths).
- **The example bundle** and **the real kernel log** above, end to end.
- **To check the tests can fail**, I broke the code six ways, one at a time: grouping key ignored (32 tests failed),
  prefilter broken (48), sample cap removed (1), a typo in the OOM regex (7), dmesg parsing off (3), and the arm64
  crash wording dropped from the prefilter (3).

## What is not tested, and limits

- **Most rule examples are written by me**, from the kernel's and systemd's message formats. Only the OOM kill and the
  arm64 crash are captured from a real kernel. Other kernel versions or drivers may word things differently, as the arm64
  crash showed. Real samples are the best way to add or fix a rule.
- **x86 was not tested live**: the live test ran on an arm64 kernel.
- **Syslog lines have no year**: `--year` sets it (this year by default), so a bundle spanning New Year sorts wrongly.
- **Time zones are dropped**: times are kept as written, which is right for one host but can misorder hosts in
  different zones.
- **Raw `dmesg` has no wall-clock time**: those findings show seconds since boot and stay out of the timeline. Use
  `dmesg -T` when collecting.
- **No deduplication across files**: the same event in both `kern.log` and a `dmesg` capture is counted twice.
- **No correlation logic**: the timeline puts events in order; deciding that the NVMe failure caused the PostgreSQL crash
  is still the engineer's job.
- **Binary journals are not read**: export them first.
