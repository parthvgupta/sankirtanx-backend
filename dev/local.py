#!/usr/bin/env python3
"""Run a private, persistent development stack for the current OS user."""
import fcntl
import os
from pathlib import Path
import secrets
import shlex
import shutil
import signal
import subprocess
import sys
import time
from urllib.parse import quote
from urllib.request import urlopen
from urllib.error import HTTPError, URLError

ROOT = Path(__file__).resolve().parents[1]
IDENTITY = ROOT / "identity"
LOCAL = ROOT / ".local"
DATA = LOCAL / "pgdata"
SOCKET = LOCAL / "socket"
OWNER = "sx_local_owner"
RUNTIME = "sx_local_runtime"
OPERATOR = "sx_local_operator"


def dsn(role):
    return f"postgresql://{role}@localhost/postgres?host={quote(str(SOCKET), safe='')}"


def run(*command, cwd=ROOT, **kwargs):
    return subprocess.run(command, cwd=cwd, check=True, **kwargs)


def local_env(**extra):
    # Limit each child to its own credentials and ignore existing database configuration.
    allowed = ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "GOTOOLCHAIN", "GOCACHE", "GOPATH")
    return {**{k: os.environ[k] for k in allowed if k in os.environ}, **extra}


def secret(name):
    path = LOCAL / name
    if not path.exists():
        with path.open("x") as file:
            file.write(secrets.token_hex(32))
    return path.read_text().strip()


def setup_schema():
    psql = ["psql", "-X", "-h", str(SOCKET), "-p", "5432", "-U", OWNER, "-d", "postgres",
            "-v", "ON_ERROR_STOP=1"]
    def query(sql):
        return run(*psql, "-Atc", sql, env=local_env(), capture_output=True, text=True).stdout.strip()
    for role in (RUNTIME, OPERATOR):
        if query(f"SELECT 1 FROM pg_roles WHERE rolname='{role}'") != "1":
            query(f"CREATE ROLE {role} LOGIN")
    if query("SELECT to_regclass('public.staff') IS NOT NULL") == "f":
        run(*psql, "-qf", IDENTITY / "migrations/001_identity.sql", env=local_env())
    run(*psql, "-q", "-v", f"runtime_role={RUNTIME}", "-v", f"operator_role={OPERATOR}",
        "-f", IDENTITY / "migrations/grants.sql", env=local_env())


def start():
    for exe in ("initdb", "pg_ctl", "psql", "go", "caddy", "node", "npm"):
        if not shutil.which(exe):
            sys.exit(f"Missing {exe}. See the prerequisites in README.md.")
    LOCAL.mkdir(mode=0o700, exist_ok=True)
    lock = (LOCAL / "run.lock").open("a")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        sys.exit("This checkout is already running.")
    SOCKET.mkdir(mode=0o700, exist_ok=True)
    if len(os.fsencode(SOCKET / ".s.PGSQL.5432")) >= 104:
        sys.exit("Clone the backend to a shorter path for the PostgreSQL Unix socket.")
    if not (DATA / "PG_VERSION").exists():
        run("initdb", "-D", DATA, "-U", OWNER, "--auth-local=trust", "--auth-host=reject",
            "--no-locale", "--encoding=UTF8", "--no-instructions", env=local_env(), stdout=subprocess.DEVNULL)
    run("npm", "run", "build", cwd=IDENTITY)
    run("go", "build", "-o", LOCAL / "staff", "./staff", cwd=ROOT / "core")
    pg_options = shlex.join(["-c", "listen_addresses=", "-k", str(SOCKET), "-p", "5432"])
    run("pg_ctl", "-D", DATA, "-o", pg_options, "-l", LOCAL / "postgres.log", "-w", "start", env=local_env())
    children = []
    try:
        setup_schema()
        key = secret("validator-key")
        children.append(subprocess.Popen(["node", "dist/main.js"], cwd=IDENTITY, env=local_env(
            IDENTITY_DATABASE_URL=dsn(RUNTIME), BETTER_AUTH_SECRET=secret("signing-key"), IDENTITY_INTERNAL_KEY=key)))
        children.append(subprocess.Popen([LOCAL / "staff"], env=local_env(IDENTITY_INTERNAL_KEY=key,
            IDENTITY_VALIDATOR_ORIGIN="http://127.0.0.1:4101", ENCORE_LISTEN_ADDR="127.0.0.1:4000")))
        children.append(subprocess.Popen(["caddy", "run", "--config", ROOT / "dev/Caddyfile",
                                          "--adapter", "caddyfile"], env=local_env()))
        ready = False
        for _ in range(80):
            if any(p.poll() is not None for p in children):
                sys.exit("A service exited during startup. Check the messages above.")
            try:
                with urlopen("http://127.0.0.1:4100/auth/me", timeout=0.5):
                    pass
            except HTTPError as error:
                if error.code == 401:
                    ready = True
                    break
            except (URLError, TimeoutError):
                pass
            time.sleep(0.1)
        if not ready:
            sys.exit("The local API did not become ready.")
        print("Staff API ready at http://127.0.0.1:4100. In another terminal run: python3 dev/local.py create 1 2", flush=True)
        while all(p.poll() is None for p in children):
            time.sleep(0.5)
        sys.exit("A service stopped.")
    finally:
        for child in reversed(children):
            child.terminate()
        for child in children:
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
        run("pg_ctl", "-D", DATA, "-m", "fast", "-w", "stop", env=local_env())


if __name__ == "__main__":
    os.umask(0o077)
    args = sys.argv[1:]
    if args == ["start"]:
        signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
        try:
            start()
        except KeyboardInterrupt:
            pass
    elif args and args[0] in ("create", "reissue", "revoke", "disable", "prune"):
        os.chdir(IDENTITY)
        os.execvpe("node", ["node", "dist/operator.js", *args], local_env(IDENTITY_OPERATOR_DATABASE_URL=dsn(OPERATOR)))
    else:
        sys.exit("Usage: python3 dev/local.py start | create ROLE LOCATION | reissue/revoke/disable STAFF_UUID | prune")
