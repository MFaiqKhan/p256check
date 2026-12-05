"""Provision CI deploy keys and run remote commands."""
import io

import paramiko

DEPLOY_KEY_BITS = 4096


def generate_deploy_key(bits: int = DEPLOY_KEY_BITS):
    key = paramiko.RSAKey.generate(bits=bits)
    buf = io.StringIO()
    key.write_private_key(buf)
    public_line = f"{key.get_name()} {key.get_base64()} deploy@ci"
    return buf.getvalue(), public_line


def run(host: str, user: str, pkey, command: str) -> str:
    client = paramiko.SSHClient()
    client.load_system_host_keys()
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    client.connect(
        host,
        username=user,
        pkey=pkey,
        disabled_algorithms={"pubkeys": ["ssh-rsa", "ssh-dss"]},
    )
    try:
        _, stdout, _ = client.exec_command(command, timeout=60)
        return stdout.read().decode()
    finally:
        client.close()
