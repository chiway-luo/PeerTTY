"""Inject WAN faults after the same two real SSH shells are already open."""
from contextlib import contextmanager
import json
import re
import subprocess
import time

from menu_check import LAN, check, grant_snapshot
from ssh_check import command, endpoint


def send_probe(windows, marker):
    for w in windows:
        w.send(f"printf '\\n{marker}=%s\\n' \"$$\"")
    # The echoed command contains %s. Only the remote shell can supply its PID.
    return rf"\n{marker}=(\d+)\r?\n"


def read_pids(windows, pattern, seconds=35):
    deadline = time.monotonic() + seconds
    return tuple(w.expect(pattern, max(0.1, deadline - time.monotonic()))[1] for w in windows)


def assert_blocked(windows, pattern):
    if any(re.search(pattern, w.unread()) for w in windows):
        raise RuntimeError("a shell completed a round trip while the WAN was blocked")


def wait_for_phase(keys, programs, phase, seconds):
    start = time.monotonic()
    while True:
        phases = {r: command(r, programs[r], "status", "-key", k).splitlines()[0]
                  for r, k in keys.items()}
        if all(f" · {phase} · " in s for s in phases.values()):
            return time.monotonic() - start
        if time.monotonic() - start >= seconds:
            raise RuntimeError(f"expected both workers to report {phase}: {phases}")
        time.sleep(0.3)


def expect_same_shells(windows, pattern, pids):
    if read_pids(windows, pattern) != pids:
        raise RuntimeError("the WAN fault replaced an existing SSH shell")


def weak_link(windows, pids, keys, programs):
    expect_same_shells(windows, send_probe(windows, "WEAK_PID"), pids)
    payload = bytes(range(256)) * 32
    start = time.monotonic()
    echo = subprocess.run(endpoint("engineer", programs["engineer"], "link", "-key",
                                   keys["engineer"], "--", "cat"),
                          input=payload, capture_output=True, timeout=90, check=True)
    if echo.stdout != payload:
        raise RuntimeError("binary SSH echo differs on the impaired WAN")
    print(f"{len(payload)} bytes echoed exactly in {time.monotonic() - start:.1f}s", flush=True)


def check_alternate_port(guest, windows, pids, keys, programs, offer, answer):
    def udp_port(role, ticket):
        sdp = json.loads(command(role, "cat", ticket))["claims"]["sdp"]
        candidates = [line.split() for line in sdp.splitlines() if line.startswith("a=candidate:")]
        ports = {c[5] for c in candidates
                 if c[1] == "1" and c[2].lower() == "udp" and c[4] == LAN[role] and c[7] == "host"}
        if len(ports) != 1:
            raise RuntimeError(f"{role}: expected one UDP candidate on the business interface: {ports}")
        return ports.pop()

    guest("device", "drop-udp-pair", udp_port("device", offer), udp_port("engineer", answer))
    start = time.monotonic()
    expect_same_shells(windows, send_probe(windows, "NEW_PORT_PID"), pids)
    elapsed = time.monotonic() - start
    result = command("engineer", programs["engineer"], "link", "-key", keys["engineer"], "--", "id -un")
    counter = guest("device", "dropped-udp-pair", stdout=subprocess.PIPE).stdout
    dropped = re.search(r"packets ([1-9]\d*) ", counter)
    if result != "ptlab" or not dropped:
        raise RuntimeError(f"selected UDP flow did not drop traffic or SSH login failed: {counter}, {result!r}")
    if any("换网直连" not in command(r, programs[r], "status", "-key", keys[r]) for r in keys):
        raise RuntimeError("both workers must confirm the alternate UDP path")
    print(f"original UDP pair still blocked ({dropped[1]} drops); both shell PIDs returned in {elapsed:.1f}s "
          "and a fresh SSH login succeeded", flush=True)


def interrupted_link(case, fault, mode, windows, pids, keys, programs):
    profiles = {"asymmetric": ("one-way", "one-way-reverse"), "bursts": ("offline",) * 3,
                "remap": ("clean",), "tcp": ("offline",)}[case]
    pending = []
    for i, profile in enumerate(profiles):
        # Let the burst case flap repeatedly before reading any replies.
        if case != "bursts":
            wait_for_phase(keys, programs, "已连接", 15)
        with fault(profile, "nat-remap" if case == "remap" else mode):
            pattern = send_probe(windows, f"{case.upper()}_{i}")
            if case in ("asymmetric", "remap"):
                elapsed = wait_for_phase(keys, programs, "正在重连", 16)
                print(f"both workers reported the outage in {elapsed:.1f}s", flush=True)
            else:
                time.sleep(3)
            assert_blocked(windows, pattern)
        restored = time.monotonic()
        if case == "bursts":
            pending.append(pattern)
            time.sleep(1)
        else:
            expect_same_shells(windows, pattern, pids)
            print(f"{case}/{profile}: both shells replied in {time.monotonic() - restored:.1f}s after restore",
                  flush=True)
    for pattern in pending:
        expect_same_shells(windows, pattern, pids)
    if pending:
        print("both original shells returned all three queued replies in order", flush=True)


def run_session(binary, apply, guest, mode, normal, protocol, cases, accepting=None):
    def restore():
        apply(normal, mode)
        if accepting:
            guest("engineer", "block-inbound-tcp")

    @contextmanager
    def fault(profile, edge):
        try:
            apply(profile, edge)
            yield
        finally:
            restore()

    def exercise(windows, keys, programs, offer, answer):
        original = grant_snapshot(keys, offer, answer)
        pids = read_pids(windows, send_probe(windows, "BASE_PID"))
        if len(set(pids)) != 2:
            raise RuntimeError("expected two independent SSH shells")
        for case in cases:
            print("testing", case, "on", protocol, mode, flush=True)
            if case == "weak":
                with fault("extreme", mode):
                    weak_link(windows, pids, keys, programs)
            elif case == "stale-flow":
                check_alternate_port(guest, windows, pids, keys, programs, offer, answer)
            else:
                interrupted_link(case, fault, mode, windows, pids, keys, programs)
            wait_for_phase(keys, programs, "已连接", 15)
            if grant_snapshot(keys, offer, answer) != original:
                raise RuntimeError(f"{case}: worker endpoint or signed exchange changed")

    restore()
    check(mode, binary, False, "revoke", expected_protocol=protocol,
          accepting_role=accepting, exercise_network=exercise)


def check_recovery(binary, selected, apply, guest):
    udp_cases = [c for c in ("asymmetric", "bursts", "remap", "weak") if selected in (None, c)]
    if udp_cases:
        run_session(binary, apply, guest, "nat", "clean", "udp", udp_cases)
    if selected in (None, "stale-flow"):
        run_session(binary, apply, guest, "routed", "clean", "udp", ["stale-flow"])
    if selected in (None, "tcp"):
        run_session(binary, apply, guest, "routed", "udp-blocked", "tcp", ["tcp"], accepting="device")
