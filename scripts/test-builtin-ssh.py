#!/usr/bin/env python3
"""Run a two-profile, no-STUN PeerTTY pairing on a macOS or Linux test machine."""
import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import re
import runpy
import select
import subprocess
import tempfile
import time


desktop = runpy.run_path(str(Path(__file__).with_name("test-desktop-menu.py")))
Menu = desktop["Menu"]
ticket_on = desktop["ticket_on"]


def paste(ticket):
    return "\x1b[200~" + ticket.decode() + "\x1b[201~"


def exercise(binary, root, stack, expiry, system, host_binary=None):
    env = dict(os.environ, TERM="xterm-256color", NO_COLOR="1", HOME=str(root),
               TMPDIR=str(root), XDG_CONFIG_HOME=str(root / "config"), PATH=str(root),
               SHELL="/bin/sh", HISTFILE="/dev/null")
    host = Menu(stack, host_binary or binary, root / "host", None, env)
    start = time.monotonic()
    client_env = env if not system else dict(env, PATH=os.environ["PATH"])
    control = Menu(stack, binary, root / "control", 22 if system else None, client_env)
    control.act("\x1b[I/stat\x1b[Ous", "当前没有有效")
    control.act("", "选择角色")
    other = Menu(stack, binary, root / "control", 22 if system else None, client_env)
    os.write(other.master, b"1\n")
    screen = other.until("邀请文件路径或整段邀请文本") + other.until("❯ ")
    visible = screen.rsplit(b"\x1b[2J", 1)[-1].decode()
    assert "正在读取本机授权状态" not in visible, "stale loading line above the invitation field"
    assert "等待邀请" in visible
    os.write(other.master, b"/li")  # Keep a partial line through the status change.

    def cli(op, *args, code=0, stdin=b""):
        p = subprocess.run([binary, op, "-key", root / "control", *args],
                           cwd=root, env=client_env, capture_output=True, timeout=30, input=stdin)
        assert p.returncode == code, (op, p.returncode, p.stderr[:350])
        return p.stdout

    assert "内置 SSH" in host.act("2", "授权时长")
    host.act("1m" if expiry else "", "粘贴回执或输入命令")
    invite = ticket_on(host.act("v", "回车返回配对步骤"))
    host.act("", "粘贴回执或输入命令")
    assert "内置 SSH" in control.act(paste(invite), "远端 SSH 用户名")
    first = control.act("", "回车复制回执")
    fingerprint = re.search(r"[0-9a-f]{4}(?:-[0-9a-f]{4}){3}", first).group()
    receipt = ticket_on(control.act("v", "回车返回回执页"))
    control.act("", "回车复制回执")
    assert fingerprint in host.act(paste(receipt), "选择是否批准")
    assert cli("link", "--", "echo not-authorized", code=1) == b""
    print("PASS matched approval fingerprint and blocked unapproved link")
    host.act("y", "被控会话已连接")
    control.until("正在登录 SSH")
    time.sleep(0.6)
    os.write(control.master, b"printf 'terminal-%s\\n' ready\r")
    control.until("terminal-ready")
    other.until("已连接 · /link 打开 SSH 终端")
    os.write(other.master, b"nk\n")
    other.until("正在登录 SSH")
    time.sleep(0.6)
    os.write(other.master, b"printf 'second-%s\\n' terminal\r")
    other.until("second-terminal")
    os.write(other.master, b"exit\r")
    other.until("继续连接")
    other.until("❯ ")
    other.quit()
    print("PASS invitation field followed another window's grant and preserved /link input")
    # This harness has no controlling tty to deliver SIGWINCH to an external
    # ssh process. Its initial PTY request still exercises server sizing.
    if not system:
        control.resize(101, 33)
        time.sleep(0.6)
    os.write(control.master, b"stty size\r")
    control.until("30 120" if system else "33 101")
    print("PASS native PTY shell and size" if system else "PASS PTY shell input and resize")
    if not system:
        assert "内置 SSH".encode() in cli("status")
    out = subprocess.run([binary, "link", "-key", root / "control", "--",
                         "printf out; printf err >&2; exit 37"],
                         env=client_env, input=b"", capture_output=True, timeout=20)
    assert out.returncode == 37 and out.stdout == b"out" and out.stderr.endswith(b"err"), out.stderr[:350]
    data = os.urandom(300000)
    assert cli("link", "--", "cat", stdin=data) == data
    print("PASS concurrent exec, separate stdout/stderr, exit 37 and 300000-byte stdin")

    src = root / "source 中文"
    src.mkdir()
    (src / "hello 1.txt").write_bytes(data)
    (src / "empty").mkdir()
    remote = root / "uploaded"
    cli("cp", "-r", str(src), ":" + str(remote))
    assert (remote / "hello 1.txt").read_bytes() == data
    cli("cp", "-r", "remote:" + str(remote), "downloaded")
    assert (root / "downloaded" / "hello 1.txt").read_bytes() == data
    assert (root / "downloaded" / "empty").is_dir()
    batch = root / "batch"
    batch.write_text(f'cd "{remote}"\nls\nget "hello 1.txt" "batch copy"\n'
                     'put "batch copy" "from batch"\nbye\n', encoding="utf-8")
    listing = cli("sftp", "-b", str(batch))
    assert b"hello 1.txt" in listing and (remote / "from batch").read_bytes() == data
    if not system:
        cli("cp", "batch copy", ":" + str(remote / "from batch"))
        (root / "symlink").symlink_to(src / "hello 1.txt")
        cli("cp", "symlink", ":" + str(remote / "from batch"), code=1)
        assert (remote / "from batch").read_bytes() == data
        assert not list(remote.glob(".peertty-*"))
    print("PASS recursive cp and SFTP batch in both directions")
    # Leave focus reporting enabled in the remote program. Even if the
    # session is revoked, the menu must reclaim a clean terminal.
    os.write(control.master, b"printf '\\033[?1004h'\r")
    control.until("\x1b[?1004h")
    if system:
        host.act("q", "本次授权已撤销")
        time.sleep(0.4)
        cli("link", "--", "echo stale", code=1)
        print("PASS revocation with native client")
        return
    with subprocess.Popen([binary, "sftp", "-key", root / "control"],
                          env=client_env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as waiting:
        try:
            waiting.stdin.write(b"pwd\n")
            waiting.stdin.flush()
            assert select.select([waiting.stdout], [], [], 8)[0], "SFTP did not start"
            assert waiting.stdout.readline()
            if expiry:
                waiting.wait(timeout=max(5, 72 - (time.monotonic() - start)))
                elapsed = time.monotonic() - start
                assert 57 < elapsed < 72, f"unexpected disconnect at {elapsed:.2f}s"
                print(f"Signed grant ended at {elapsed:.2f}s")
            else:
                # Start a slow download to a pre-existing file. Revocation
                # must unblock both the idle session and the rate limiter.
                existing = root / "existing"
                existing.write_bytes(b"keep")
                with subprocess.Popen([binary, "sftp", "-key", root / "control",
                                       "-b", "-", "-l", "64"], cwd=root, env=client_env,
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE) as slow:
                    try:
                        slow.stdin.write(f'get "{remote}/hello 1.txt" existing\n'.encode())
                        slow.stdin.flush()
                        deadline = time.monotonic() + 8
                        while not list(root.glob(".peertty-*")):
                            assert slow.poll() is None and time.monotonic() < deadline
                            time.sleep(0.05)
                        host.act("q", "本次授权已撤销")
                        assert slow.wait(timeout=8) != 0
                    finally:
                        if slow.poll() is None:
                            slow.kill()
                assert existing.read_bytes() == b"keep" and not list(root.glob(".peertty-*"))
                print("PASS interrupted transfer preserved the destination and removed partial file")
                waiting.wait(timeout=8)
        finally:
            if waiting.poll() is None:
                waiting.kill()
    time.sleep(0.4)
    control.until("\x1b[?1004l")
    print("PASS queued focus events and focus reset after SSH interruption")
    cli("link", "--", "echo stale", code=1)
    print("PASS", "expiry" if expiry else "revocation", "with open PTY, idle SFTP and refused reentry")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--host-binary", type=Path, help="test a different PeerTTY version on the controlled side")
    parser.add_argument("--expiry", action="store_true", help="wait for a signed one-minute expiry")
    parser.add_argument("--system-client", action="store_true", help="use a native OpenSSH controller")
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="pt-builtin-") as temp, ExitStack() as stack:
        host = options.host_binary.resolve() if options.host_binary else None
        exercise(options.binary.resolve(), Path(temp), stack, options.expiry, options.system_client, host)
