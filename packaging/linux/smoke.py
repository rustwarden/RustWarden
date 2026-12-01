"""Checks an installed package, as root: the service runs under its AppArmor profile, everything it sets up at start
worked, requests that change netfilter succeed, and AppArmor refused it nothing. Run by the release workflows."""

import json
import socket
import subprocess
import sys
import time

SOCKET = "/run/rustwarden/rustwarden.sock"
# What the service prints when part of its start didn't work.
FAILURES = ("no firewall", "no bandwidth limits", "no host names", "no network watch", "counting TCP sockets only")
failed = []


def run(*command):
    return subprocess.run(command, capture_output=True, text=True).stdout


def check(name, ok, note=""):
    print(("ok    " if ok else "FAIL  ") + name, note)
    if not ok:
        failed.append(name)


def ask(method, params=None):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(10)
    s.connect(SOCKET)
    s.sendall((json.dumps({"id": 1, "method": method, "params": params or {}}) + "\n").encode())
    reply = json.loads(s.makefile().readline())
    s.close()
    check(method, reply["ok"], reply.get("error") or "")


time.sleep(5)
check("service is running", run("systemctl", "is-active", "rustwarden").strip() == "active")
pid = run("systemctl", "show", "-p", "MainPID", "--value", "rustwarden").strip()
with open(f"/proc/{pid}/attr/current") as f:
    label = f.read().strip()
check("confined by AppArmor", label.startswith("rustwarden-daemon") and "enforce" in label, label)
for method, params in [
    ("ping", {}),
    ("fw.profile", {}),
    ("qos.list", {}),
    ("net.domains", {"domains": ["blocked.invalid"]}),
    ("net.domains", {"domains": []}),
    ("net.dns", {"resolver": "192.0.2.1"}),
    ("net.dns", {"resolver": None}),
]:
    ask(method, params)
# As another user: the service then looks up who is asking, which it doesn't for root.
knock = f"import socket; s = socket.socket(socket.AF_UNIX); s.settimeout(10); s.connect({SOCKET!r}); print(s.makefile().readline())"
answer = subprocess.run([sys.executable, "-I", "-c", knock], user=65534, group=65534, extra_groups=[], capture_output=True, text=True)
check("others are refused", "not allowed" in answer.stdout, answer.stdout + answer.stderr)
log = run("journalctl", "-u", "rustwarden", "--no-pager", "-o", "cat")
print(log)
check("started completely", not any(f in log for f in FAILURES))
denied = [line for line in run("journalctl", "-k", "--no-pager").splitlines() if 'apparmor="DENIED"' in line and "rustwarden" in line]
check("nothing refused by AppArmor", not denied, "\n".join(denied[:20]))
run("systemctl", "stop", "rustwarden")
check("stopping removes the firewall table", subprocess.run(["nft", "list", "table", "inet", "rustwarden"], capture_output=True).returncode != 0)
sys.exit(1 if failed else 0)
