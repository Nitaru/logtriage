"""Every built-in rule against realistic lines it must catch, and lines from healthy systems it must ignore."""

import pytest

from logtriage.analyze import Analyzer
from logtriage.rules import load

# (message as the kernel or a daemon writes it, expected rule id, expected key)
POSITIVE = [
    ("Kernel panic - not syncing: Fatal exception in interrupt", "kernel-panic", ""),
    ("BUG: unable to handle page fault for address: ffffa4c8c0a3f000", "kernel-bug", ""),
    (
        "general protection fault, probably for non-canonical address 0xdead000000000100: 0000 [#1] SMP NOPTI",
        "kernel-bug",
        "",
    ),
    ("kernel BUG at mm/slub.c:4321!", "kernel-bug", ""),
    (
        "Out of memory: Killed process 4321 (java) total-vm:8123456kB, anon-rss:7654321kB, file-rss:0kB, shmem-rss:0kB, "
        "UID:1000 pgtables:15000kB oom_score_adj:0",
        "oom-kill",
        "java",
    ),
    (
        "Memory cgroup out of memory: Killed process 777 (python3) total-vm:131072kB, anon-rss:65536kB, file-rss:0kB",
        "oom-kill",
        "python3",
    ),
    ("I/O error, dev sdb, sector 123456 op 0x0:(READ) flags 0x0 phys_seg 1 prio class 2", "disk-io-error", "sdb"),
    (
        "blk_update_request: I/O error, dev sdc, sector 2048 op 0x1:(WRITE) flags 0x800 phys_seg 1 prio class 0",
        "disk-io-error",
        "sdc",
    ),
    ("Buffer I/O error on dev sdb1, logical block 0, async page read", "disk-io-error", "sdb1"),
    (
        "EXT4-fs error (device sda3): ext4_find_entry:1455: inode #2: comm ls: reading directory lblock 0",
        "fs-error",
        "sda3",
    ),
    ("XFS (dm-0): Corruption detected. Unmount and run xfs_repair", "fs-error", "dm-0"),
    ("XFS (sdb1): Filesystem has been shut down due to log error (0x2).", "fs-error", "sdb1"),
    ("EXT4-fs (sda3): Remounting filesystem read-only", "fs-error", ""),
    ("nvme nvme1: controller is down; will reset: CSTS=0xffffffff, PCI_STATUS=0x10", "nvme-controller-down", "nvme1"),
    ("nvme nvme0: I/O 42 QID 3 timeout, aborting", "nvme-timeout", "nvme0"),
    ("mce: [Hardware Error]: Machine check events logged", "hardware-error", ""),
    (
        "EDAC MC0: 1 UE memory read error on CPU_SrcID#0_Ha#0_Chan#1_DIMM#0 (channel:1 slot:0 page:0x1234)",
        "hardware-error",
        "",
    ),
    (
        "EDAC MC0: 1 CE memory read error on CPU_SrcID#0_Ha#0_Chan#1_DIMM#0 (channel:1 slot:0 page:0x1234)",
        "memory-corrected",
        "",
    ),
    ("watchdog: BUG: soft lockup - CPU#5 stuck for 23s! [kworker/5:1:1234]", "soft-lockup", "5"),
    ("INFO: task jbd2/sda1-8:345 blocked for more than 122 seconds.", "hung-task", "jbd2/sda1-8"),
    ("rcu: INFO: rcu_sched detected stalls on CPUs/tasks:", "rcu-stall", ""),
    (
        "python3[2345]: segfault at 0 ip 00007f3a1c2b4d10 sp 00007ffd9a8b7c60 error 4 in libc.so.6[7f3a1c200000+195000]",
        "segfault",
        "python3",
    ),
    # Captured from a real arm64 kernel (7.0.14) with debug.exception-trace=1; the x86-only pattern missed it.
    (
        "python3[1211]: unhandled exception: DABT (lower EL), ESR 0x0000000092000006, level 2 translation fault in "
        "libc.so.6[a2ed0,ffff9ca20000+19a000]",
        "segfault",
        "python3",
    ),
    (
        "python3[99]: unhandled level 2 translation fault (11) at 0x00000000, esr 0x92000006, in libc.so.6[ffff8+1a0000]",
        "segfault",
        "python3",
    ),
    ("systemd[1]: nginx.service: Failed with result 'exit-code'.", "service-failed", "nginx.service"),
    ("systemd[1]: app@2.service: Main process exited, code=killed, status=9/KILL", "service-failed", "app@2.service"),
    ("systemd[1]: nginx.service: Start request repeated too quickly.", "service-restart-loop", "nginx.service"),
    ("ixgbe 0000:03:00.1 eth1: NIC Link is Down", "link-down", "eth1"),
    ("bond0: link status definitely down for interface eth2, disabling it", "link-down", "eth2"),
    ("bond0: (slave eth3): link status definitely down, disabling slave", "link-down", "eth3"),
    ("r8169 0000:02:00.0 enp2s0: Link is Down", "link-down", "enp2s0"),
    ("nf_conntrack: nf_conntrack: table full, dropping packet", "conntrack-full", ""),
    ("nfs: server nas01 not responding, still trying", "nfs-not-responding", "nas01"),
    ('postgres[1234]: could not write to file "base/16384/2619": No space left on device', "disk-full", ""),
    ("smartd[812]: Device: /dev/sda [SAT], 8 Currently unreadable (pending) sectors", "smart-failing", "/dev/sda"),
    ("smartd[812]: Device: /dev/sdb [SAT], FAILED SMART self-check. BACK UP DATA NOW!", "smart-failing", "/dev/sdb"),
]

# Lines a healthy system writes, several of them close to a rule's wording.
NEGATIVE = [
    "nvme nvme0: 8/0/0 default/read/poll queues",
    "EXT4-fs (sda1): mounted filesystem 0b1e7c-4f2a r/w with ordered data mode. Quota mode: none.",
    "XFS (sda1): Mounting V5 Filesystem 3c2d1e0f-aaaa-bbbb-cccc-0123456789ab",
    "XFS (sda1): Ending clean mount",
    "e1000e 0000:00:1f.6 eno1: NIC Link is Up 1000 Mbps Full Duplex, Flow Control: None",
    "systemd[1]: nginx.service: Deactivated successfully.",
    "systemd[1]: Started nginx.service - A high performance web server and a reverse proxy server.",
    "EDAC MC: Ver: 3.0.0",
    "EDAC sbridge: Seeking for: PCI ID 8086:2fa0",
    "mce: CPU0: Thermal monitoring enabled (TM2)",
    "oom_reaper: reaped process 4321 (java), now anon-rss:0kB, file-rss:0kB, shmem-rss:0kB",
    "nfs: server nas01 OK",
    "smartd[812]: Device: /dev/sda [SAT], SMART Usage Attribute: 194 Temperature_Celsius changed from 64 to 63",
    "rcu: Hierarchical SRCU implementation.",
    "watchdog: Disabling watchdog on nohz_full cores by default",
    "ACPI: [Firmware Bug]: BIOS _OSI(Linux) query ignored",
    "io scheduler mq-deadline registered",
    "sshd[1201]: Disconnected from user root 203.0.113.5 port 52114",
    "Memory: 16316532K/16776628K available (18432K kernel code, 2900K rwdata)",
    "systemd-journald[312]: Journal started",
    "bond0: (slave eth3): link status definitely up, 10000 Mbps full duplex",
    "nvme nvme0: Shutdown timeout set to 10 seconds",
]


def _analyze(message: str) -> list[tuple[str, str]]:
    a = Analyzer(load())
    a.feed("test.log", [(1, message)], 2026)
    return [(f.rule.id, f.key) for f in a.result(1).findings]


@pytest.mark.parametrize(("message", "rule", "key"), POSITIVE, ids=[f"{r}:{m[:40]}" for m, r, _ in POSITIVE])
def test_rule_catches(message: str, rule: str, key: str) -> None:
    assert _analyze(message) == [(rule, key)]


@pytest.mark.parametrize("message", NEGATIVE, ids=[m[:50] for m in NEGATIVE])
def test_healthy_line_is_ignored(message: str) -> None:
    assert _analyze(message) == []


def test_every_rule_has_a_positive_example() -> None:
    covered = {rule for _, rule, _ in POSITIVE}
    assert {r.id for r in load()} <= covered
