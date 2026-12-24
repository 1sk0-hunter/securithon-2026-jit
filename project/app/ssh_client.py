"""Выполнение команд на целевых Linux-серверах через реальный OpenSSH с сертификатом."""
import shutil
import subprocess
from dataclasses import dataclass

from app.ca import get_cert_paths
from app.config import SERVERS_BY_ID


@dataclass
class SSHExecResult:
    exit_code: int
    stdout: str
    stderr: str
    auth_denied: bool


def execute_ssh_command(
    *,
    grant_id: str,
    server_id: str,
    command: str,
    timeout: int = 20,
) -> SSHExecResult:
    """Подключается к Linux-контейнеру по временному сертификату через системный ssh."""
    ssh_exe = shutil.which("ssh")
    if not ssh_exe:
        raise RuntimeError("Утилита ssh не найдена в PATH")

    srv = SERVERS_BY_ID[server_id]
    key_path, cert_path = get_cert_paths(grant_id)
    if not key_path.exists() or not cert_path.exists():
        return SSHExecResult(
            exit_code=255,
            stdout="",
            stderr="Файлы временного SSH-сертификата не найдены",
            auth_denied=True,
        )

    args = [
        ssh_exe,
        "-i",
        str(key_path),
        "-o",
        f"CertificateFile={cert_path}",
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=NUL",
        "-o",
        "BatchMode=yes",
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "ConnectTimeout=5",
        "-p",
        str(srv["ssh_port"]),
        f"{srv['ssh_user']}@{srv['host']}",
        command,
    ]

    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        return SSHExecResult(
            exit_code=124,
            stdout=(exc.stdout or "") if isinstance(exc.stdout, str) else "",
            stderr="Превышено время ожидания выполнения команды по SSH",
            auth_denied=False,
        )

    stderr_clean = proc.stderr or ""
    auth_denied = proc.returncode == 255 and (
        "permission denied" in stderr_clean.lower()
        or "certificate" in stderr_clean.lower()
        or "connection closed" in stderr_clean.lower()
    )

    return SSHExecResult(
        exit_code=proc.returncode,
        stdout=proc.stdout or "",
        stderr=stderr_clean,
        auth_denied=auth_denied,
    )
