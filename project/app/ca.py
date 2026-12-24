"""Управление центром сертификации OpenSSH (CA) через системный ssh-keygen."""
import shutil
import subprocess
from pathlib import Path

from app.config import CA_DIR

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
