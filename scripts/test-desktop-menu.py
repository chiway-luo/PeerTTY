"""Exercise the built CLI with two PTYs and an independent clipboard client on Linux."""

import argparse
from contextlib import ExitStack
import errno
import fcntl
import os
from pathlib import Path
import pty
import re
import select
import socketserver
import struct
import subprocess
import tempfile
import termios
import threading
import time


ANSI = re.compile(rb"\x1b(?:\[[0-?]*[ -/]*[@-~]|[78])")
TICKET = re.compile(r"-----BEGIN PEERTTY TICKET-----\n.*?\n-----END PEERTTY TICKET-----", re.S)


class Menu:
    def __init__(self, stack, binary, key, port, env):
        self.master, slave = pty.openpty()
        self.role = key.name
        self.buffer = b""
        stack.callback(os.close, self.master)
        self.resize(120, 30)
        with os.fdopen(slave, "r+b", buffering=0) as terminal:
            self.proc = subprocess.Popen(
                [binary, "menu", "-key", key, "-ttl", "5m", "-stun", "none",
                 "-no-clipboard", "-ssh-port", str(port), "-ssh-config", "none"],
                stdin=terminal, stdout=terminal, stderr=terminal, env=env,
            )
        # The menu can leave an authorized worker running after it exits.
        stack.callback(subprocess.run, [binary, "revoke", "-key", key],
                       env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
        stack.callback(self.stop)
        self.until("❯ ")

    def resize(self, columns, rows):
        fcntl.ioctl(self.master, termios.TIOCSWINSZ, struct.pack("HHHH", rows, columns, 0, 0))

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()

    def until(self, label):
        marker = label.encode()
        deadline = time.monotonic() + 25
        while marker not in self.buffer:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([self.master], [], [], remaining)[0]:
                raise RuntimeError(f"{self.role} timed out waiting for {label!r}, exit={self.proc.poll()}")
            try:
                chunk = os.read(self.master, 65536)
            except OSError as err:
                if err.errno != errno.EIO:
                    raise
                chunk = b""  # Linux PTYs report EIO after the slave closes.
            if not chunk:
                raise RuntimeError(f"{self.role} closed while waiting for {label!r}")
            self.buffer += chunk
        end = self.buffer.index(marker) + len(marker)
        page, self.buffer = self.buffer[:end], self.buffer[end:]
        return page

    def act(self, entry, label):
        os.write(self.master, (entry + "\n").encode())
        page = self.until(label) + self.until("❯ ")
        return ANSI.sub(b"", page).decode().replace("\r", "")

    def quit(self):
        os.write(self.master, b"0\n")
        if self.proc.wait(timeout=5) != 0:
            raise RuntimeError("menu exited unsuccessfully")


class SSHBanner(socketserver.BaseRequestHandler):
    # Host preflight only needs an SSH identification line on loopback.
    def handle(self):
        self.request.sendall(b"SSH-2.0-desktop-test\r\n")


def ticket_on(page):
    match = TICKET.search(page)
    if not match:
        raise AssertionError("the full-text page did not show a complete ticket")
    return (match.group() + "\n").encode()


def exercise(binary, backend):
    display, private_display = (("DISPLAY", "PEERTTY_TEST_X11_DISPLAY") if backend == "X11"
                                else ("WAYLAND_DISPLAY", "PEERTTY_TEST_WAYLAND_DISPLAY"))
    if not os.environ.get(private_display) or os.environ.get(display) != os.environ[private_display]:
        raise RuntimeError("start the private displays with scripts/test-linux-desktop.sh")
    print(f"Testing {backend} terminal menus", flush=True)
    reader = (["xclip", "-selection", "clipboard", "-out"] if backend == "X11"
              else ["wl-paste", "--type", "text", "--no-newline"])

    def paste():
        return subprocess.check_output(reader, timeout=5)

    with tempfile.TemporaryDirectory(prefix="pt-menu-") as tmp, ExitStack() as stack:
        root = Path(tmp)
        env = dict(os.environ, TERM="xterm-256color", NO_COLOR="1", HOME=tmp,
                   TMPDIR=tmp, XDG_CONFIG_HOME=str(root / "config"))
        # The controller must copy using the backend shipped in the production binary.
        commands = root / "bin"
        commands.mkdir()
        ssh = commands / "ssh"
        ssh.write_text("#!/bin/sh\nprintf '%s\\n' PEERTTY_TEST_SSH_HANDOFF\n")
        ssh.chmod(0o700)
        control_env = dict(env, PATH=str(commands))
        listener = stack.enter_context(socketserver.TCPServer(("127.0.0.1", 0), SSHBanner))
        threading.Thread(target=listener.serve_forever, daemon=True).start()
        stack.callback(listener.shutdown)
        port = listener.server_address[1]
        host = Menu(stack, binary, root / "host", port, env)
        control = Menu(stack, binary, root / "control", port, control_env)

        control.act("?", "全部操作")
        control.act("/status", "当前没有有效")
        control.act("3", "STUN 服务")
        control.act("1", "auto 使用默认服务")
        control.act("invalid", "STUN 地址应为")
        control.act("none", "连接设置已应用")
        control.act("2", "回车保留当前端口")
        control.act("65536", "请输入 1–65535")
        control.act("", "连接设置已应用")
        control.act("0", "选择角色")
        control.act("5", "SSH 服务可用")
        control.act("", "选择角色")
        host.act("2", "授权时长")
        host.act("25", "请输入 1 到 24")
        guide = host.act("", "粘贴回执或输入命令")
        code = re.search(r"[A-F0-9]{8}(?:-[A-F0-9]{8}){3}", guide).group()
        offer = ticket_on(host.act("v", "回车返回配对步骤"))
        host.act("", "粘贴回执或输入命令")
        host.act("c", "已复制到系统剪贴板")
        assert paste() == offer, "host copy differs from its full-text invitation"

        control.act("1", "邀请文件路径或整段邀请文本")
        control.act("p", "无法读取邀请")
        control.act("\x1b[200~" + offer.decode() + "\x1b[201~", "一次性配对码")
        control.act("bad", "请重新输入配对码")
        control.act(code, "远端 SSH 用户名")
        control.act("bad user", "请输入有效的 SSH 用户名")
        control.act("fixture", "SSH 登录私钥路径")
        first = control.act("", "回车复制回执")
        assert "将回执私发给被控方" in first and "等待直连" in first
        assert "自动登录 SSH" in first and "-----BEGIN" not in first
        fingerprint = re.search(r"[0-9a-f]{4}(?:-[0-9a-f]{4}){3}", first).group()
        control.act("d", "回车返回回执页")
        control.act("", "回车复制回执")
        receipt = ticket_on(control.act("v", "回车返回回执页"))
        control.act("", "回车复制回执")
        assert paste() == offer, "viewing the receipt overwrote the clipboard with auto-copy off"
        copied = control.act("c", "回车复制回执")
        assert receipt != offer and paste() == receipt, "c did not copy the complete receipt"
        assert "已复制到系统剪贴板" in copied, "c did not confirm the desktop copy"
        host.act("c", "已复制到系统剪贴板")
        assert paste() == offer, "host failed to replace the controller's selection"
        control.act("", "回车复制回执")
        assert paste() == receipt, "Enter did not restore the receipt"

        control.act("b", "继续连接")
        control.resize(36, 12)
        review = control.act("/receipt", "快捷键后按回车")
        assert fingerprint in review and "直连后按回车登录 SSH" in review
        control.act("b", "继续连接")
        control.quit()
        assert paste() == receipt, "closing the controller menu lost the clipboard selection"

        approval = host.act("p", "选择是否批准")
        assert fingerprint in approval, "copied receipt did not identify the same controller"
        host.act("", "选择是否批准")
        host.act("r", "粘贴回执或输入命令")
        host.act("/paste", "选择是否批准")
        reopened = Menu(stack, binary, root / "control", port, control_env)
        reopened.act("/receipt", "回车复制回执")
        reopened.act("d", "回车返回回执页")
        host.act("y", "被控会话已连接")
        reopened.until("已连接")
        ready = reopened.act("", "回车打开 SSH 终端")
        assert "直连已建立" in ready and "PEERTTY_TEST_SSH_HANDOFF" not in ready
        reopened.act("", "PEERTTY_TEST_SSH_HANDOFF")
        reopened.quit()
        host.act("q", "本次授权已撤销")
        host.quit()
    print(f"PASS {backend}: settings, invitation, receipt, paste after exit, approval and SSH handoff")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("backend", choices=("X11", "Wayland"))
    args = parser.parse_args()
    exercise(args.binary.resolve(), args.backend)
