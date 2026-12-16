"""Two independent Lima guests, real PeerTTY workers and built-in SSH shells."""
from contextlib import ExitStack, contextmanager
import hashlib
import os
import re
import select
import subprocess
import time

from menu_check import (LAB, LAN, STUN, Menu, check_ticket, endpoint_addresses, grant_snapshot,
                        private_endpoint, require_ended, transfer, verify_handover, wait_migrated)
from recovery_check import (assert_blocked, check_alternate_port, expect_same_shells, interrupted_link, read_pids,
                            send_probe, wait_for_phase, weak_link)
from ssh_check import command, endpoint

ROLES = ("device", "engineer")
B_LAN, B_WAN = "10.78.2.2", "198.18.1.2"


def stage(stack, role, binary):
    directory = command(role, "mktemp", "-d", "/tmp/pt-builtin.XXXXXXXX")
    if not re.fullmatch(r"/tmp/pt-builtin\.[A-Za-z0-9]{8}", directory):
        raise ValueError("unexpected fixture path")
    stack.callback(command, role, "rm", "-rf", "--", directory)
    command(role, "mkdir", "-m", "700", directory + "/tmp")
    dest = directory + "/peertty"
    subprocess.run(["limactl", "copy", "--backend=scp", binary, f"{role}:{dest}"],
                   env=dict(os.environ, LIMA_HOME=str(LAB / ".lima")), check=True, timeout=60)
    command(role, "chmod", "700", dest)
    if command(role, "sha256sum", dest).split()[0] != hashlib.sha256(binary.read_bytes()).hexdigest():
        raise RuntimeError(f"{role}: incorrect executable")
    return directory, dest, directory + "/profile"


@contextmanager
def pair(binary, mode, protocol, fallback=False, delayed_join=None, cold_b=None):
    """Keep the management channel out of the application path."""
    with ExitStack() as files, ExitStack() as sessions:
        dirs, programs, keys, menus = {}, {}, {}, {}
        for r in ROLES:
            private_endpoint(r, lan=B_LAN if cold_b and r == "device" else LAN[r])
            dirs[r], programs[r], keys[r] = stage(files, r, binary)
            sessions.callback(subprocess.run, endpoint(r, programs[r], "revoke", "-key", keys[r]),
                              capture_output=True, timeout=20)
            stun = STUN[r] if mode != "routed" else "none"
            if fallback:
                stun = stun.replace(":3478", ":3479") + "," + stun
            menus[r] = Menu(sessions, r, dirs[r], programs[r],
                            ["menu", "-key", keys[r], "-ssh-mode", "builtin", "-ttl", "5m",
                             "-stun", stun, "-no-clipboard"])
        host, client = menus["device"], menus["engineer"]
        host.send("2")
        host.expect("授权时长", 10)
        host.send("")
        offer = host.expect(r"邀请文件  ([^\r\n]+)\r?\n", 20)[1]
        invite = dirs["engineer"] + "/received.offer"
        transfer("device", offer, "engineer", invite)
        client.send("1", invite)
        client.expect("内置 SSH 仅限本次授权账号", 10)
        client.send("")
        answer = client.expect(r"回执文件  ([^\r\n]+)\r?\n", 20)[1]
        reply = dirs["device"] + "/received.answer"
        transfer("engineer", answer, "device", reply)
        if mode != "routed":
            for role, ticket in zip(ROLES, (offer, answer)):
                raw = command(role, "cat", ticket)
                if cold_b and role == "device":
                    check_ticket(role, raw, cold_b, False, lan=B_LAN, wan=B_WAN)
                else:
                    check_ticket(role, raw, mode, False)
        host.send(reply)
        host.expect("y 批准本次连接", 10)
        if delayed_join:
            delayed_join("device", "roam-cut")
            if endpoint_addresses("device"):
                raise RuntimeError("unexpected device route at approval")
        host.send("y")
        if delayed_join:
            host.expect("已批准本次连接", 10)
            approved = grant_snapshot(keys, offer, answer)
            host.expect("授权期内继续等待可达路径", 76)
            delayed_join("device", "roam-join")
            if endpoint_addresses("device") != ["10.78.2.2"]:
                raise RuntimeError("wrong device subnet after delayed join")
        host.expect("被控会话已连接 · " + protocol + " ", 55)
        client.expect("直连已建立 · " + protocol + " ", 15)
        other = Menu(sessions, "engineer", dirs["engineer"], programs["engineer"],
                     ["link", "-key", keys["engineer"]])
        windows = (client, other)
        pids = read_pids(windows, send_probe(windows, "BASE_PID"))
        if len(set(pids)) != 2:
            raise RuntimeError("two separate shells required")
        for r in ROLES:
            status = command(r, programs[r], "status", "-key", keys[r])
            if "内置 SSH" not in status or "已连接 · 2 个终端" not in status:
                raise RuntimeError(f"{r}: missing two live built-in SSH terminals")
        owner = command("device", "id", "-un")
        original = grant_snapshot(keys, offer, answer)
        if delayed_join:
            if original != approved:
                raise RuntimeError("waiting for the first connection replaced the approved exchange")
            wait_migrated(keys, programs)
            print("first connection after 60s without a route: two shells on B, original approval", flush=True)
        print(f"paired via {protocol} {mode}, two distinct built-in SSH shells", flush=True)
        yield windows, pids, keys, programs, offer, answer, owner, sessions, dirs
        wait_for_phase(keys, programs, "已连接", 15)
        if grant_snapshot(keys, offer, answer) != original:
            raise RuntimeError("the workers or approved exchange changed")
        result = command("engineer", programs["engineer"], "link", "-key", keys["engineer"],
                         "--", "hostname && id -un")
        if result.splitlines() != ["lima-device", owner]:
            raise RuntimeError("new SSH login did not reach the expected target")
        command("device", programs["device"], "revoke", "-key", keys["device"])
        require_ended(keys, programs)


def repeated_handover(guest, windows, pids, keys, programs):
    """Hold the same two processes and open a third link on every network."""
    def translated():
        output = guest("device", "roam-count", stdout=subprocess.PIPE).stdout
        return int(re.search(r"packets (\d+) ", output)[1])

    for step, (on_b, gap) in enumerate(((True, 0), (False, 4), (True, 8)), start=1):
        before = translated()
        guest("device", "roam-cut" if on_b else "roam-cut-new")
        if endpoint_addresses("device"):
            raise RuntimeError("old address still present during switch")
        time.sleep(gap)
        joined = time.monotonic()
        guest("device", "roam-join" if on_b else "roam-original")
        address, nic = ("10.78.2.2", "roam0") if on_b else (LAN["device"], "eth0")
        if endpoint_addresses("device") != [address]:
            raise RuntimeError(f"wrong device network at switch {step}")
        expect_same_shells(windows, send_probe(windows, f"SWITCH_{step}"), pids)
        elapsed = time.monotonic() - joined
        wait_for_phase(keys, programs, "已连接", 15)
        result = command("engineer", programs["engineer"], "link", "-key", keys["engineer"],
                         "--", "ip -4 -o addr show dev " + nic)
        if f"inet {address}/24 " not in result:
            raise RuntimeError("fresh session did not reach the new device address")
        if on_b:
            wait_migrated(keys, programs)
            if translated() <= before:
                raise RuntimeError("the new gateway carried no UDP traffic")
        print(f"switch {step} to {nic} after {gap}s offline: both shell PIDs returned in {elapsed:.1f}s "
              "and a fresh login verified the interface", flush=True)


def inflight_handover(guest, windows, pids, keys, programs):
    """A third SSH stream carries binary input before, during and after the move."""
    link = endpoint("engineer", programs["engineer"], "link", "-key", keys["engineer"], "--", "cat")
    with subprocess.Popen(link, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as echo:
        try:
            head = b"before-switch\n"
            echo.stdin.write(head)
            echo.stdin.flush()
            received = b""
            deadline = time.monotonic() + 15
            while received != head:
                if not select.select([echo.stdout], [], [], max(0, deadline-time.monotonic()))[0]:
                    raise RuntimeError("binary link did not complete the initial exchange")
                chunk = os.read(echo.stdout.fileno(), len(head)-len(received))
                received += chunk
                if not chunk or not head.startswith(received):
                    raise RuntimeError("binary link returned unexpected initial data")
            guest("device", "roam-cut")
            if endpoint_addresses("device"):
                raise RuntimeError("device still has a route during the transfer")
            queued = bytes(range(256)) * 4
            echo.stdin.write(queued)
            echo.stdin.flush()
            marker = send_probe(windows, "QUEUED_WITH_DATA")
            for role in ROLES:
                guest(role, "roam-shape")
            time.sleep(6)
            assert_blocked(windows, marker)
            if select.select([echo.stdout], [], [], 0)[0]:
                raise RuntimeError("binary link ended or returned data during the outage")
            joined = time.monotonic()
            guest("device", "roam-join")
            if endpoint_addresses("device") != ["10.78.2.2"]:
                raise RuntimeError("expected new device address during transfer")
            tail = bytes(reversed(range(256))) * 256
            output, diag = echo.communicate(tail, timeout=75)
            exact = output == queued + tail
            if echo.returncode or not exact:
                # Only the stderr of this fixed 'cat' command, never the
                # pairing transcripts, can appear in the failure record.
                reason = diag.decode(errors="replace").strip().splitlines()[-2:]
                reason = re.sub(r"[A-Za-z0-9+/=_-]{32,}", "…", " ".join(reason))[:240]
                raise RuntimeError(f"binary stream failed after move, rc={echo.returncode}, bytes={len(output)}, "
                                   f"exact={exact}, elapsed={time.monotonic()-joined:.1f}s, status={reason}")
        finally:
            if echo.poll() is None:
                echo.kill()
                echo.wait()
    expect_same_shells(windows, marker, pids)
    wait_migrated(keys, programs)
    drops = 0
    for role in ROLES:
        stats = guest(role, "roam-stats", stdout=subprocess.PIPE).stdout
        drops += int(re.search(r"dropped (\d+)", stats)[1])
    if not drops:
        raise RuntimeError("the impaired transfer exercised no packet loss")
    print(f"same binary stream on A and B, {len(output)} bytes verified after a 6s gap, "
          f"two original shell PIDs, {drops} netem drops, {time.monotonic()-joined:.1f}s since join", flush=True)


def resume_hotspot(guest, state, marker, joined):
    """B already has a route but its upstream is down past the shell timeout."""
    windows, _, keys, programs, _, _, owner, sessions, dirs = state
    wait_for_phase(keys, programs, "正在重连", 12)
    while True:
        assert_blocked(windows, marker)
        states = [command(r, programs[r], "status", "-key", keys[r]).splitlines()[0] for r in ROLES]
        if any(" · 正在重连 · " not in s for s in states):
            raise RuntimeError("peer reported a working path before B had an upstream")
        elapsed = time.monotonic() - joined
        if elapsed >= 24 and all("正在重连 · 0 个终端" in s for s in states):
            break
        if elapsed > 40:
            raise RuntimeError("the stalled shells were not released on B")
        time.sleep(0.4)
    if windows[1].process.wait(timeout=8) == 0:
        raise RuntimeError("stalled shell exited successfully during the outage")

    pending = Menu(sessions, "engineer", dirs["engineer"], programs["engineer"],
                   ["link", "-key", keys["engineer"], "--", "hostname && id -un"])
    pending.expect("网络连接已断开，正在重连", 8)
    stats = guest("device", "roam-stats", stdout=subprocess.PIPE).stdout
    dropped = int(re.search(r"dropped (\d+)", stats)[1])
    if not dropped or pending.process.poll() is not None:
        raise RuntimeError("missing upstream loss or queued login")
    private_endpoint("device", lan=B_LAN)
    held = time.monotonic() - joined
    guest("device", "roam-resume-wan")
    start = time.monotonic()
    pending.expect("直连已恢复。", 45)
    pending.expect(r"\nlima-device\r?\n" + re.escape(owner) + r"\r?\n", 30)
    if pending.process.wait(timeout=10):
        raise RuntimeError("login queued while the hotspot was unavailable failed")
    assert_blocked(windows, marker)
    print(f"B upstream held {held:.1f}s, {dropped} drops, both workers at zero terminals, "
          f"queued login returned after {time.monotonic()-start:.1f}s", flush=True)


def nat_switch(case, binary, apply, guest):
    """Compare a cold login on B and the very same network reached from A."""
    network = {"nat-delayed": "nat-switch", "nat-idle": "nat-switch-remap",
               "nat-resume": "nat-switch-remap"}.get(case, case)

    def count(role, action="roam-count"):
        output = guest(role, action, stdout=subprocess.PIPE).stdout
        return int(re.search(r"packets (\d+) ", output)[1])

    def leave_a():
        guest("device", "roam-cut")
        if endpoint_addresses("device"):
            raise RuntimeError("old address still present before joining B")

    def check_login(programs, keys):
        address = command("engineer", programs["engineer"], "link", "-key", keys["engineer"],
                          "--", "ip -4 -o addr show dev roam0")
        if f"inet {B_LAN}/24 " not in address:
            raise RuntimeError("new SSH login did not reach the B interface")

    def verify_idle(windows, pids, keys, programs, gap, joined):
        # Do not queue input or request a login until the two workers have
        # independently reported a working UDP path on the new network.
        terminals = 0 if case == "nat-resume" else 2
        while True:
            states = [command(r, programs[r], "status", "-key", keys[r]) for r in ROLES]
            elapsed = time.monotonic() - joined
            if all(f"已连接 · {terminals} 个终端" in s.splitlines()[0] and
                   "udp · 换网直连 · IPv4" in s for s in states):
                break
            if elapsed >= 36:
                raise RuntimeError("workers did not recover on B without a queued command or login")
            time.sleep(0.3)
        if not all(count(r) for r in ROLES):
            raise RuntimeError("idle recovery did not traverse both NAT gateways")
        if terminals:
            expect_same_shells(windows, send_probe(windows, "IDLE_PID"), pids)
        check_login(programs, keys)
        print(f"idle {gap}s: both workers on B at {elapsed:.2f}s before input, "
              f"{terminals} original shells, new login verified", flush=True)

    for cold in (True, False):
        # Each mode transition creates a fresh conntrack zone. Neither the
        # mappings nor the temporary port set from the cold start may leak.
        apply("clean", "routed")
        apply("clean", "nat")
        with ExitStack() as cleanup:
            for role in ROLES:
                cleanup.callback(guest, role, "roam-restore")
                guest(role, "roam-nat-prepare", network)
            if any(count(role) for role in ROLES):
                raise RuntimeError("nonempty gateway counters before trial")
            b_mode = "nat-remap" if network == "nat-switch-remap" else "nat"
            if cold:
                leave_a()
                guest("device", "roam-join")
            with pair(binary, "nat", "udp", cold_b=b_mode if cold else None) as state:
                windows, pids, keys, programs = state[:4]
                if cold:
                    check_login(programs, keys)
                    if not all(count(role) for role in ROLES):
                        raise RuntimeError("cold login did not use both NAT gateways")
                    print(f"cold B {b_mode}: signed mapping, two shell PIDs and new login verified", flush=True)
                    continue

                leave_a()
                idle = case in ("nat-idle", "nat-resume")
                gap = {"nat-idle": 8, "nat-resume": 96}.get(case, 6)
                marker = None if idle else send_probe(windows, "NAT_SWITCH")
                time.sleep(gap)
                if not idle:
                    assert_blocked(windows, marker)
                elif any(count(r) for r in ROLES):
                    raise RuntimeError("unexpected traffic from B before the switch")
                if case == "nat-resume":
                    for r in ROLES:
                        status = command(r, programs[r], "status", "-key", keys[r])
                        if "正在重连 · 0 个终端" not in status.splitlines()[0]:
                            raise RuntimeError(f"{r}: expected an idle grant after the outage")
                if case == "nat-delayed":
                    guest("device", "roam-hold-wan")
                guest("device", "roam-join")
                joined = time.monotonic()
                private_endpoint("device", lan=B_LAN)
                if idle:
                    verify_idle(windows, pids, keys, programs, gap, joined)
                elif case == "nat-closed":
                    wait_for_phase(keys, programs, "正在重连", 12)
                    while time.monotonic() - joined < 24:
                        assert_blocked(windows, marker)
                        for role in ROLES:
                            status = command(role, programs[role], "status", "-key", keys[role])
                            if " · 正在重连 · " not in status.splitlines()[0]:
                                raise RuntimeError(f"{role}: accepted a path without a return route")
                        time.sleep(0.4)
                    sent, refused = count("device"), count("engineer", "roam-refused")
                    if not sent or not refused or count("engineer"):
                        raise RuntimeError("did not reproduce a closed return path")
                    assert_blocked(windows, marker)
                    guest("device", "roam-cut-new")
                    guest("device", "roam-original")
                    private_endpoint("device")
                    wait_for_phase(keys, programs, "已连接", 25)
                    print(f"24s without false recovery: sent={sent}, refused={refused}; back on A", flush=True)
                elif case == "nat-delayed":
                    resume_hotspot(guest, state, marker, joined)
                    wait_migrated(keys, programs)
                    check_login(programs, keys)
                    if not all(count(role) for role in ROLES):
                        raise RuntimeError("B did not carry the recovered login")
                else:
                    expect_same_shells(windows, marker, pids)
                    elapsed = time.monotonic() - joined
                    wait_migrated(keys, programs)
                    check_login(programs, keys)
                    sent, forwarded = count("device"), count("engineer")
                    if not sent or not forwarded:
                        raise RuntimeError("migration bypassed a NAT gateway")
                    print(f"A to B: both original shell PIDs in {elapsed:.1f}s, new login verified, "
                          f"sent={sent}, forwarded={forwarded}", flush=True)
            print("original approval, workers, login and revocation verified", flush=True)


def exercise(case, binary, apply, guest):
    if case in ("nat-switch", "nat-switch-remap", "nat-closed", "nat-delayed", "nat-idle", "nat-resume"):
        return nat_switch(case, binary, apply, guest)
    normal = "udp-blocked" if case == "tcp" else "clean"
    protocol = "tcp" if case == "tcp" else "udp"
    moving = case in ("handover", "long", "bounce", "inflight", "before-connect")
    routed = moving or case in ("stale-flow", "tcp")
    mode = "routed" if routed else "nat-remap" if case == "nat-remap" else "nat"

    def restore():
        apply(normal, mode)
        if case == "tcp":
            guest("engineer", "block-inbound-tcp")
        elif routed:
            for role in ROLES:
                guest(role, "block-inbound-tcp")

    @contextmanager
    def fault(profile, edge):
        try:
            apply(profile, edge)
            yield
        finally:
            restore()

    restore()
    with ExitStack() as links:
        if moving:
            for role in ROLES:
                links.callback(guest, role, "roam-restore")
                guest(role, "roam-prepare")
        with pair(binary, mode, protocol, case == "nat-remap",
                  delayed_join=guest if case == "before-connect" else None) as state:
            windows, pids, keys, programs, offer, answer, owner, sessions, dirs = state
            if case in ("faults", "tcp"):
                parts = ("asymmetric", "bursts", "remap") if case == "faults" else ("tcp",)
                for part in parts:
                    interrupted_link(part, fault, mode, windows, pids, keys, programs)
            elif case == "weak":
                with fault("extreme", mode):
                    weak_link(windows, pids, keys, programs)
            elif case == "stale-flow":
                check_alternate_port(guest, windows, pids, keys, programs, offer, answer, owner)
            elif case == "bounce":
                repeated_handover(guest, windows, pids, keys, programs)
            elif case == "inflight":
                inflight_handover(guest, windows, pids, keys, programs)
            elif case in ("handover", "long"):
                verify_handover(guest, windows, dirs, programs, offer, answer, sessions,
                                case == "long", keys, owner, device_gap=8 if case == "long" else 0)
                return
            expect_same_shells(windows, send_probe(windows, "END_PID"), pids)


def run_matrix(binary, rounds, scenarios, apply, guest):
    print("Linux ARM64 SHA-256", hashlib.sha256(binary.read_bytes()).hexdigest(), flush=True)
    for index in range(1, rounds + 1):
        for case in scenarios:
            start = time.monotonic()
            print(f"START {index} {case}", flush=True)
            exercise(case, binary, apply, guest)
            print(f"PASS {index} {case} {time.monotonic()-start:.2f}s", flush=True)
