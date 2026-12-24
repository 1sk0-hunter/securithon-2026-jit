#!/usr/bin/env python3
"""Агент записи и контроля SSH-сессий внутри целевых Linux-контейнеров.

Поддерживает:
- неинтерактивный режим (SSH_ORIGINAL_COMMAND, веб-терминал и автотесты);
- интерактивный режим (реальный ssh.exe через pty);
- журналирование session_start/end/killed, command, process_exec, priv_esc, file_change, perm_change;
- стриминг чанков терминала для воспроизведения (/internal/session-chunks);
- фоновый watchdog каждые 2 сек: при истечении TTL или отзыве гранта убивает сессию.
"""
import argparse
import json
import os
import pty
import re
import select
import shlex
import signal
import stat
import subprocess
import sys
import termios
import threading
import time
import tty
import urllib.error
import urllib.request
from typing import Any

WATCH_DIRS = [
    "/etc/app",
    "/var/www",
    "/etc/db",
    "/opt/backups",
    "/home/jitadmin",
    "/tmp",
    "/opt",
]

PRIV_ESC_RE = re.compile(
    r"(^|[;&|\s])(sudo|su|pkexec)(\s|$)|chmod\s+[^\s]*\+s|chmod\s+4[0-7]{3}",
    re.IGNORECASE,
)


def load_node_env() -> dict[str, str]:
    env = {
        "SERVER_ID": os.environ.get("SERVER_ID", "srv-web-01"),
        "JIT_API_URL": os.environ.get("JIT_API_URL", "http://host.docker.internal:8000"),
        "INTERNAL_NODE_TOKEN": os.environ.get("INTERNAL_NODE_TOKEN", "jit-node-secret-2026"),
    }
    env_path = "/etc/jit_node.env"
    if os.path.exists(env_path):
        try:
            with open(env_path, "r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line or line.startswith("#") or "=" not in line:
                        continue
                    k, v = line.split("=", 1)
                    env[k.strip()] = v.strip()
        except OSError:
            pass
    return env


class NodeReporter:
    def __init__(self, api_url: str, token: str, grant_id: str, admin: str, server: str) -> None:
        self.api_url = api_url.rstrip("/")
        self.token = token
        self.grant_id = grant_id
        self.admin = admin
        self.server = server
        self._lock = threading.Lock()
        self._chunk_buf: list[dict[str, Any]] = []
        self._start_mono = time.monotonic()

    def _post(self, path: str, payload: dict[str, Any], timeout: float = 2.5) -> dict[str, Any] | None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(
            f"{self.api_url}{path}",
            data=data,
            headers={
                "Content-Type": "application/json",
                "X-Node-Token": self.token,
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body = resp.read().decode("utf-8", errors="replace")
                return json.loads(body) if body else {}
        except Exception:
            return None

    def check_grant(self) -> tuple[bool, str]:
        req = urllib.request.Request(
            f"{self.api_url}/internal/grants/{self.grant_id}/check",
            headers={"X-Node-Token": self.token},
            method="GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=2.0) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
                return bool(data.get("active", False)), str(data.get("reason", ""))
        except Exception:
            # При временном сбое сети полагаемся на локальный expires
            return True, ""

    def emit_event(
        self,
        event_type: str,
        command_text: str = "",
        details: dict[str, Any] | None = None,
    ) -> None:
        self._post(
            "/internal/events",
            {
                "grant_id": self.grant_id,
                "admin_user": self.admin,
                "server_id": self.server,
                "event_type": event_type,
                "command_text": command_text,
                "details": details or {},
            },
        )

    def emit_events(self, events: list[dict[str, Any]]) -> None:
        if not events:
            return
        payload_events = []
        for ev in events:
            payload_events.append(
                {
                    "grant_id": self.grant_id,
                    "admin_user": self.admin,
                    "server_id": self.server,
                    "event_type": ev["event_type"],
                    "command_text": ev.get("command_text", ""),
                    "details": ev.get("details", {}),
                }
            )
        self._post("/internal/events", {"events": payload_events})

    def queue_chunk(self, stream: str, text: str) -> None:
        if not text:
            return
        t = round(time.monotonic() - self._start_mono, 3)
        with self._lock:
            self._chunk_buf.append({"t": t, "stream": stream, "data": text})

    def flush_chunks(self) -> None:
        with self._lock:
            if not self._chunk_buf:
                return
            batch = self._chunk_buf[:]
            self._chunk_buf.clear()
        self._post(
            "/internal/session-chunks",
            {"grant_id": self.grant_id, "frames": batch},
        )


def snapshot_fs() -> dict[str, tuple[int, int, str, int, int]]:
    snap: dict[str, tuple[int, int, str, int, int]] = {}
    for root_dir in WATCH_DIRS:
        if not os.path.exists(root_dir):
            continue
        for dirpath, _dirnames, filenames in os.walk(root_dir):
            for fname in filenames:
                fpath = os.path.join(dirpath, fname)
                try:
                    st = os.lstat(fpath)
                    mode_oct = f"{stat.S_IMODE(st.st_mode):04o}"
                    snap[fpath] = (st.st_mtime_ns, st.st_size, mode_oct, st.st_uid, st.st_gid)
                except OSError:
                    continue
    return snap


def diff_fs_events(
    before: dict[str, tuple[int, int, str, int, int]],
    after: dict[str, tuple[int, int, str, int, int]],
    source_cmd: str = "",
) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    all_paths = set(before.keys()) | set(after.keys())
    for p in sorted(all_paths):
        b = before.get(p)
        a = after.get(p)
        if b is None and a is not None:
            events.append(
                {
                    "event_type": "file_change",
                    "command_text": source_cmd or f"created {p}",
                    "details": {"path": p, "action": "created", "mode": a[2], "size": a[1]},
                }
            )
        elif b is not None and a is None:
            events.append(
                {
                    "event_type": "file_change",
                    "command_text": source_cmd or f"deleted {p}",
                    "details": {"path": p, "action": "deleted", "old_mode": b[2]},
                }
            )
        elif b is not None and a is not None:
            if b[2] != a[2] or b[3] != a[3] or b[4] != a[4]:
                events.append(
                    {
                        "event_type": "perm_change",
                        "command_text": source_cmd or f"chmod {a[2]} {p}",
                        "details": {
                            "path": p,
                            "old_mode": b[2],
                            "new_mode": a[2],
                            "old_uid": b[3],
                            "new_uid": a[3],
                            "old_gid": b[4],
                            "new_gid": a[4],
                        },
                    }
                )
            if b[0] != a[0] or b[1] != a[1]:
                events.append(
                    {
                        "event_type": "file_change",
                        "command_text": source_cmd or f"modified {p}",
                        "details": {
                            "path": p,
                            "action": "modified",
                            "old_size": b[1],
                            "new_size": a[1],
                            "mode": a[2],
                        },
                    }
                )
    return events


def build_command_events(cmd_line: str) -> list[dict[str, Any]]:
    cleaned = cmd_line.strip()
    if not cleaned:
        return []
    events: list[dict[str, Any]] = [
        {"event_type": "command", "command_text": cleaned, "details": {}}
    ]

    # Разбираем запускаемые программы (process_exec)
    segments = re.split(r"(?:&&|\|\||;|\|)", cleaned)
    for seg in segments:
        seg = seg.strip()
        if not seg:
            continue
        try:
            tokens = shlex.split(seg)
        except ValueError:
            tokens = seg.split()
        if not tokens:
            continue
        prog = tokens[0]
        if prog == "sudo" and len(tokens) > 1:
            inner_prog = next((t for t in tokens[1:] if not t.startswith("-")), tokens[1])
            events.append(
                {
                    "event_type": "process_exec",
                    "command_text": seg,
                    "details": {"program": inner_prog, "via_sudo": True, "argv": tokens},
                }
            )
        else:
            events.append(
                {
                    "event_type": "process_exec",
                    "command_text": seg,
                    "details": {"program": prog, "via_sudo": False, "argv": tokens},
                }
            )

    if PRIV_ESC_RE.search(cleaned):
        events.append(
            {
                "event_type": "priv_esc",
                "command_text": cleaned,
                "details": {"trigger": "sudo/su/suid"},
            }
        )
    return events


def kill_process_group(pid: int) -> None:
    for sig in (signal.SIGHUP, signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(os.getpgid(pid), sig)
        except OSError:
            try:
                os.kill(pid, sig)
            except OSError:
                return
        time.sleep(0.15)


def run_noninteractive(
    reporter: NodeReporter, orig_cmd: str, expires: int
) -> int:
    # Проверяем активность перед выполнением
    active, reason = reporter.check_grant()
    if not active or time.time() >= expires:
        msg = f"[JIT-SECURITY] Доступ недействителен ({reason or 'expired'}).\n"
        sys.stderr.write(msg)
        sys.stderr.flush()
        reporter.emit_event("session_killed", orig_cmd, {"reason": reason or "expired"})
        return 126

    before_fs = snapshot_fs()
    reporter.emit_events(build_command_events(orig_cmd))
    reporter.queue_chunk("i", f"$ {orig_cmd}\n")

    proc = subprocess.Popen(
        ["/bin/bash", "-lc", orig_cmd],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )

    stop_flag = threading.Event()
    killed_reason: list[str] = []

    def watchdog() -> None:
        while not stop_flag.wait(1.5):
            if time.time() >= expires:
                killed_reason.append("expired")
                break
            ok, rsn = reporter.check_grant()
            if not ok:
                killed_reason.append(rsn or "revoked")
                break
        if killed_reason and proc.poll() is None:
            notice = f"\r\n[JIT-SECURITY] Сессия принудительно завершена ({killed_reason[0]}).\r\n"
            sys.stderr.write(notice)
            sys.stderr.flush()
            reporter.queue_chunk("o", notice)
            reporter.emit_event("session_killed", orig_cmd, {"reason": killed_reason[0]})
            kill_process_group(proc.pid)

    wd = threading.Thread(target=watchdog, daemon=True)
    wd.start()

    out_bytes, err_bytes = proc.communicate()
    stop_flag.set()
    wd.join(timeout=1.0)

    out_text = out_bytes.decode("utf-8", errors="replace") if out_bytes else ""
    err_text = err_bytes.decode("utf-8", errors="replace") if err_bytes else ""

    if out_text:
        sys.stdout.write(out_text)
        sys.stdout.flush()
        reporter.queue_chunk("o", out_text)
    if err_text:
        sys.stderr.write(err_text)
        sys.stderr.flush()
        reporter.queue_chunk("o", err_text)

    after_fs = snapshot_fs()
    fs_events = diff_fs_events(before_fs, after_fs, source_cmd=orig_cmd)
    if fs_events:
        reporter.emit_events(fs_events)

    reporter.flush_chunks()
    return proc.returncode


def run_interactive(reporter: NodeReporter, expires: int) -> int:
    active, reason = reporter.check_grant()
    if not active or time.time() >= expires:
        sys.stderr.write(f"[JIT-SECURITY] Вход отклонён: доступ {reason or 'expired'}.\r\n")
        sys.stderr.flush()
        return 126

    ttl_left = max(0, int(expires - time.time()))
    banner = (
        f"[JIT] Вход выполнен: {reporter.admin}@{reporter.server} "
        f"(Grant: {reporter.grant_id}, осталось {ttl_left} сек)\r\n"
    )
    sys.stdout.write(banner)
    sys.stdout.flush()
    reporter.queue_chunk("o", banner)
    reporter.emit_event("session_start", "", {"ttl_remaining": ttl_left})
    reporter.flush_chunks()

    fs_state = snapshot_fs()
    master_fd, slave_fd = pty.openpty()

    env = os.environ.copy()
    env.setdefault("TERM", "xterm-256color")
    env["PS1"] = f"[{reporter.admin}@{reporter.server} \\W]$ "

    pid = os.fork()
    if pid == 0:
        os.setsid()
        os.dup2(slave_fd, 0)
        os.dup2(slave_fd, 1)
        os.dup2(slave_fd, 2)
        if slave_fd > 2:
            os.close(slave_fd)
        os.close(master_fd)
        os.execvpe("/bin/bash", ["/bin/bash", "-l"], env)

    os.close(slave_fd)
    stop_flag = threading.Event()
    killed_flag = threading.Event()

    def watchdog() -> None:
        while not stop_flag.wait(2.0):
            if time.time() >= expires:
                rsn = "expired"
            else:
                ok, rsn = reporter.check_grant()
                if ok:
                    continue
                rsn = rsn or "revoked"
            killed_flag.set()
            notice = (
                f"\r\n\r\n[JIT-SECURITY] Срок доступа истёк или доступ отозван ({rsn}). "
                f"Сессия принудительно завершена!\r\n"
            )
            try:
                os.write(1, notice.encode("utf-8"))
            except OSError:
                pass
            reporter.queue_chunk("o", notice)
            reporter.flush_chunks()
            reporter.emit_event("session_killed", "", {"reason": rsn})
            kill_process_group(pid)
            break

    wd = threading.Thread(target=watchdog, daemon=True)
    wd.start()

    stdin_fd = sys.stdin.fileno()
    old_tty = None
    if os.isatty(stdin_fd):
        old_tty = termios.tcgetattr(stdin_fd)
        tty.setraw(stdin_fd)

    input_line = ""
    last_flush = time.monotonic()

    try:
        while not killed_flag.is_set():
            fds = [master_fd]
            if not killed_flag.is_set():
                fds.append(stdin_fd)
            try:
                rlist, _, _ = select.select(fds, [], [], 0.3)
            except (InterruptedError, ValueError):
                break

            if master_fd in rlist:
                try:
                    data = os.read(master_fd, 4096)
                except OSError:
                    break
                if not data:
                    break
                os.write(1, data)
                reporter.queue_chunk("o", data.decode("utf-8", errors="replace"))

            if stdin_fd in rlist:
                try:
                    data = os.read(stdin_fd, 1024)
                except OSError:
                    break
                if not data:
                    break
                os.write(master_fd, data)
                text = data.decode("utf-8", errors="replace")
                reporter.queue_chunk("i", text)

                for ch in text:
                    if ch in ("\r", "\n"):
                        cmd = input_line.strip()
                        input_line = ""
                        if cmd:
                            reporter.emit_events(build_command_events(cmd))
                            new_fs = snapshot_fs()
                            fs_ev = diff_fs_events(fs_state, new_fs, source_cmd=cmd)
                            if fs_ev:
                                reporter.emit_events(fs_ev)
                            fs_state = new_fs
                    elif ch in ("\x7f", "\b"):
                        input_line = input_line[:-1]
                    elif ord(ch) >= 32:
                        input_line += ch

            if time.monotonic() - last_flush >= 0.6:
                reporter.flush_chunks()
                last_flush = time.monotonic()
    finally:
        stop_flag.set()
        if old_tty is not None:
            termios.tcsetattr(stdin_fd, termios.TCSADRAIN, old_tty)
        try:
            os.close(master_fd)
        except OSError:
            pass
        try:
            _, status = os.waitpid(pid, 0)
            rc = os.waitstatus_to_exitcode(status)
        except OSError:
            rc = 0
        new_fs = snapshot_fs()
        fs_ev = diff_fs_events(fs_state, new_fs)
        if fs_ev:
            reporter.emit_events(fs_ev)
        reporter.flush_chunks()
        if not killed_flag.is_set():
            reporter.emit_event("session_end", "", {"exit_code": rc})
        wd.join(timeout=1.0)

    return rc


def main() -> int:
    parser = argparse.ArgumentParser(description="JIT SSH session recorder")
    parser.add_argument("--grant-id", required=True)
    parser.add_argument("--admin", required=True)
    parser.add_argument("--server", required=True)
    parser.add_argument("--expires", type=int, required=True)
    args = parser.parse_args()

    node_env = load_node_env()
    reporter = NodeReporter(
        api_url=node_env["JIT_API_URL"],
        token=node_env["INTERNAL_NODE_TOKEN"],
        grant_id=args.grant_id,
        admin=args.admin,
        server=args.server,
    )

    orig_cmd = os.environ.get("SSH_ORIGINAL_COMMAND")
    if orig_cmd:
        return run_noninteractive(reporter, orig_cmd, args.expires)
    return run_interactive(reporter, args.expires)


if __name__ == "__main__":
    sys.exit(main())
