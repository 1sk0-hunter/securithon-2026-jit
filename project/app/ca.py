"""Управление центром сертификации OpenSSH (CA) и выпуском временных сертификатов."""
import shutil
import subprocess
from pathlib import Path
from typing import Any

from app.config import CA_DIR, CERTS_DIR, SERVERS_BY_ID

CA_PRIVATE_KEY = CA_DIR / "jit_ca"
CA_PUBLIC_KEY = CA_DIR / "jit_ca.pub"


def _find_ssh_keygen() -> str:
    exe = shutil.which("ssh-keygen")
    if not exe:
        raise RuntimeError("Утилита ssh-keygen не найдена в PATH")
    return exe


def ensure_ca_keys() -> tuple[Path, Path]:
    """Создаёт ключи OpenSSH CA (ed25519), если они ещё не существуют."""
    CA_DIR.mkdir(parents=True, exist_ok=True)
    if CA_PRIVATE_KEY.exists() and CA_PUBLIC_KEY.exists():
        return CA_PRIVATE_KEY, CA_PUBLIC_KEY

    if CA_PRIVATE_KEY.exists():
        CA_PRIVATE_KEY.unlink()
    if CA_PUBLIC_KEY.exists():
        CA_PUBLIC_KEY.unlink()

    ssh_keygen = _find_ssh_keygen()
    subprocess.run(
        [
            ssh_keygen,
            "-t",
            "ed25519",
            "-f",
            str(CA_PRIVATE_KEY),
            "-N",
            "",
            "-C",
            "jit-openssh-ca",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    return CA_PRIVATE_KEY, CA_PUBLIC_KEY


def is_ca_ready() -> bool:
    """Проверяет наличие пары ключей OpenSSH CA."""
    return (
        CA_PRIVATE_KEY.exists()
        and CA_PUBLIC_KEY.exists()
        and CA_PUBLIC_KEY.stat().st_size > 0
    )


def issue_user_certificate(
    *,
    grant_id: str,
    admin_user: str,
    server_id: str,
    ttl_seconds: int,
    expires_unix: int,
) -> dict[str, Any]:
    """Выпускает временный OpenSSH-сертификат с TTL и force-command jit_recorder.py."""
    ensure_ca_keys()
    ssh_keygen = _find_ssh_keygen()

    grant_dir = CERTS_DIR / grant_id
    grant_dir.mkdir(parents=True, exist_ok=True)
    key_path = grant_dir / "id_ed25519"
    pub_path = grant_dir / "id_ed25519.pub"
    cert_path = grant_dir / "id_ed25519-cert.pub"

    for p in (key_path, pub_path, cert_path):
        if p.exists():
            p.unlink()

    subprocess.run(
        [
            ssh_keygen,
            "-t",
            "ed25519",
            "-f",
            str(key_path),
            "-N",
            "",
            "-C",
            f"{admin_user}@{server_id}:{grant_id}",
        ],
        check=True,
        capture_output=True,
        text=True,
    )

    force_cmd = (
        f"force-command=/usr/local/bin/jit_recorder.py "
        f"--grant-id {grant_id} --admin {admin_user} "
        f"--server {server_id} --expires {int(expires_unix)}"
    )

    subprocess.run(
        [
            ssh_keygen,
            "-s",
            str(CA_PRIVATE_KEY),
            "-I",
            grant_id,
            "-n",
            server_id,
            "-V",
            f"-5s:+{int(ttl_seconds)}s",
            "-O",
            force_cmd,
            str(pub_path),
        ],
        check=True,
        capture_output=True,
        text=True,
    )

    inspect = subprocess.run(
        [ssh_keygen, "-L", "-f", str(cert_path)],
        check=True,
        capture_output=True,
        text=True,
    )

    return build_credentials_payload(
        grant_id=grant_id,
        server_id=server_id,
        cert_details=inspect.stdout.strip(),
    )


def get_cert_paths(grant_id: str) -> tuple[Path, Path]:
    grant_dir = CERTS_DIR / grant_id
    return grant_dir / "id_ed25519", grant_dir / "id_ed25519-cert.pub"


def inspect_certificate(cert_path: Path) -> str:
    if not cert_path.exists():
        return ""
    ssh_keygen = _find_ssh_keygen()
    res = subprocess.run(
        [ssh_keygen, "-L", "-f", str(cert_path)],
        capture_output=True,
        text=True,
    )
    return res.stdout.strip() if res.returncode == 0 else ""


def build_credentials_payload(
    *,
    grant_id: str,
    server_id: str,
    cert_details: str | None = None,
) -> dict[str, Any]:
    """Формирует пути, содержимое сертификата и готовую команду ssh."""
    srv = SERVERS_BY_ID[server_id]
    key_path, cert_path = get_cert_paths(grant_id)
    key_str = key_path.resolve().as_posix()
    cert_str = cert_path.resolve().as_posix()
    cert_pub = cert_path.read_text(encoding="utf-8").strip() if cert_path.exists() else ""
    details = cert_details if cert_details is not None else inspect_certificate(cert_path)

    ssh_cmd = (
        f'ssh -i "{key_str}" -o CertificateFile="{cert_str}" '
        f'-o StrictHostKeyChecking=no -o UserKnownHostsFile=NUL '
        f'-p {srv["ssh_port"]} {srv["ssh_user"]}@{srv["host"]}'
    )

    return {
        "key_path": key_str,
        "cert_path": cert_str,
        "certificate_pub": cert_pub,
        "cert_details": details,
        "ssh_command": ssh_cmd,
    }
