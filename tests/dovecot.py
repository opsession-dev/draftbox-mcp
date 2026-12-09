"""Start a throw-away dovecot IMAP server for integration tests."""

from __future__ import annotations

import getpass
import grp
import os
import pwd
import shutil
import socket
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

CONFIG = """\
base_dir = {tmp}/run
state_dir = {tmp}/state
log_path = {tmp}/dovecot.log
info_log_path = {tmp}/dovecot.log
protocols = imap
listen = 127.0.0.1
ssl = required
ssl_cert = <{tmp}/cert.pem
ssl_key = <{tmp}/key.pem
disable_plaintext_auth = yes
auth_mechanisms = plain
default_internal_user = {internal_user}
default_internal_group = {internal_group}
default_login_user = {login_user}
passdb {{
  driver = passwd-file
  args = scheme=PLAIN username_format=%u {tmp}/users
}}
userdb {{
  driver = static
  args = uid={uid} gid={gid} home={tmp}/home/%u
}}
mail_location = maildir:~/Maildir
first_valid_uid = 1
namespace inbox {{
  inbox = yes
  separator = /
  mailbox Drafts {{
    special_use = \\Drafts
    auto = subscribe
  }}
  mailbox Sent {{
    special_use = \\Sent
    auto = subscribe
  }}
}}
service imap-login {{
  chroot =
  inet_listener imap {{
    port = {port_starttls}
  }}
  inet_listener imaps {{
    port = {port_ssl}
    ssl = yes
  }}
}}
service anvil {{
  chroot =
}}
service stats {{
  unix_listener stats-reader {{
    user = {internal_user}
  }}
  unix_listener stats-writer {{
    user = {internal_user}
  }}
}}
"""


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@dataclass
class Dovecot:
    tmp: Path
    port_ssl: int
    port_starttls: int
    user: str
    password: str
    cafile: Path
    proc: subprocess.Popen

    def stop(self) -> None:
        self.proc.terminate()
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()


def unavailable_reason() -> str | None:
    """Why the integration server cannot be started here, or None if it can."""
    binary = shutil.which("dovecot")
    if binary is None or shutil.which("openssl") is None:
        return "dovecot/openssl not installed (apt install dovecot-imapd)"
    version = subprocess.run([binary, "--version"], capture_output=True, text=True).stdout.strip()
    major_minor = tuple(int(p) for p in version.split()[0].split(".")[:2]) if version else (0, 0)
    if major_minor != (2, 3):
        return f"test helper supports dovecot 2.3 only, found {version!r}"
    return None


def start(tmp: Path) -> Dovecot:
    binary = shutil.which("dovecot")
    assert binary
    tmp.mkdir(parents=True, exist_ok=True)
    for sub in ("run", "state", "home"):
        (tmp / sub).mkdir(exist_ok=True)
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost,IP:127.0.0.1",
            "-keyout",
            str(tmp / "key.pem"),
            "-out",
            str(tmp / "cert.pem"),
        ],
        check=True,
        capture_output=True,
    )
    user, password = "agent@example.com", "test-password-123"
    (tmp / "users").write_text(f"{user}:{{PLAIN}}{password}\n")
    uid, gid = os.getuid(), os.getgid()
    if os.geteuid() == 0:
        # dovecot refuses uid 0 for mail users; use the unprivileged dovecot user.
        internal_user, internal_group, login_user = "dovecot", "dovecot", "dovenull"
        pw = pwd.getpwnam("dovecot")
        uid, gid = pw.pw_uid, pw.pw_gid
        os.chmod(tmp, 0o755)
        os.chown(tmp / "home", uid, gid)
    else:
        # Running unprivileged (e.g. CI): everything runs as the current user.
        internal_user = login_user = getpass.getuser()
        internal_group = grp.getgrgid(os.getgid()).gr_name
    port_ssl, port_starttls = _free_port(), _free_port()
    conf = tmp / "dovecot.conf"
    conf.write_text(
        CONFIG.format(
            tmp=tmp,
            uid=uid,
            gid=gid,
            port_ssl=port_ssl,
            port_starttls=port_starttls,
            internal_user=internal_user,
            internal_group=internal_group,
            login_user=login_user,
        )
    )
    proc = subprocess.Popen([binary, "-F", "-c", str(conf)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out = proc.stdout.read().decode(errors="replace") if proc.stdout else ""
            log = (tmp / "dovecot.log").read_text() if (tmp / "dovecot.log").exists() else ""
            raise RuntimeError(f"dovecot exited early:\n{out}\n{log}")
        try:
            with socket.create_connection(("127.0.0.1", port_ssl), timeout=0.5):
                break
        except OSError:
            time.sleep(0.1)
    else:
        proc.kill()
        raise RuntimeError("dovecot did not start")
    return Dovecot(tmp, port_ssl, port_starttls, user, password, tmp / "cert.pem", proc)
