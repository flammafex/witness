#!/usr/bin/env python3
"""Bounded live check using isolated disposable state and pinned Go tools."""

import argparse
import base64
import hashlib
import json
import os
import pathlib
import re
import shutil
import socket
import struct
import subprocess
import tempfile
import time
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[2]
BASE = pathlib.Path(os.environ["INTEROP_TOOLS"]).resolve()
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--retain-state", action="store_true")
parser.add_argument("--with-cli", action="store_true", help="Require built witness CLI")
parser.add_argument("--with-tiles", action="store_true", help="Verify hash tiles and growth using Go")
args = parser.parse_args()
os.umask(0o077)
STATE = pathlib.Path(tempfile.mkdtemp(prefix="witness-live-", dir=BASE))
processes = []


def run(*command, **kwargs):
    return subprocess.check_output(command, text=True, **kwargs).strip()


def port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def start(name, command, env=None, cwd=None):
    with open(STATE / (name + ".log"), "w") as log:
        process = subprocess.Popen(
            command, stdout=log, stderr=subprocess.STDOUT, env=env, cwd=cwd
        )
    processes.append(process)


def wait(function):
    last = None
    for _ in range(100):
        try:
            return function()
        except Exception as error:
            last = error
            time.sleep(0.2)
    raise RuntimeError(str(last))


def write(name, value):
    path = STATE / name
    path.write_text(json.dumps(value))
    return str(path)


def vkey(name, key, algorithm):
    raw = bytes([algorithm]) + key
    identifier = hashlib.sha256(name.encode() + b"\n" + raw).digest()[:4].hex()
    return name + "+" + identifier + "+" + base64.b64encode(raw).decode()


def get(url):
    with urllib.request.urlopen(url, timeout=2) as response:
        return response.read().decode()


def main():
    node_port, gateway_port, external_port = port(), port(), port()
    node = str(ROOT / "target/debug/witness-node")
    keys = []
    for _ in range(2):
        output = run(node, "--generate-key")
        public = re.search(r"Public key:\s+(\w+)", output)[1]
        private = re.search(r"Private key:\s+(\w+)", output)[1]
        keys.append((public, private))
    (log_public, log_private), (signer_public, signer_private) = keys
    origin = "interop.example/live"
    external = "interop.example/external"
    log_vkey = vkey(origin, bytes.fromhex(log_public), 1)
    # Darwin limits AF_UNIX paths even when the containing temp path is valid.
    # All socket users resolve this short relative name from the private state.
    agent_socket = "agent.sock"
    start("agent", ["ssh-agent", "-D", "-a", agent_socket], cwd=STATE)
    try:
        wait(lambda: os.stat(STATE / agent_socket))
    except RuntimeError as error:
        log = (STATE / "agent.log").read_text()
        raise RuntimeError(f"SSH agent readiness failed: {error}\n{log}") from error
    ssh_key = str(STATE / "sshkey")
    run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", ssh_key)
    run(
        "ssh-add", ssh_key,
        env=dict(os.environ, SSH_AUTH_SOCK=agent_socket), cwd=STATE,
    )
    fingerprint = run("ssh-keygen", "-lf", ssh_key + ".pub").split()[1]
    raw = base64.b64decode((STATE / "sshkey.pub").read_text().split()[1])
    external_vkey = vkey(external, raw[-32:], 4)
    database = str(STATE / "external.db")
    controller = str(BASE / "witnessctl")
    run(controller, "add-log", "-db", database, "-origin", origin)
    run(
        controller, "add-key", "-db", database,
        "-origin", origin, "-key", log_vkey,
    )
    start("external", [
        str(BASE / "litewitness"), "-db", database, "-name", external,
        "-ssh-agent", agent_socket, "-key", fingerprint,
        "-listen", f"127.0.0.1:{external_port}",
    ], cwd=STATE)
    wait(lambda: get(f"http://127.0.0.1:{external_port}/"))
    token = os.urandom(32).hex()
    node_config = write("node.json", {
        "id": "interop.example/signer",
        "private_key": signer_private,
        "port": node_port,
        "network_id": "interop",
        "key_epoch": 1,
        "checkpoint_state_path": str(STATE / "checkpoint"),
        "log_origin": origin,
        "log_public_key": log_public,
        "signing_auth_token": token,
    })
    network = {
        "id": "interop",
        "key_epoch": 1,
        "log": {"origin": origin, "public_key": log_public},
        "witnesses": [{
            "id": "interop.example/signer",
            "pubkey": signer_public,
            "endpoint": f"http://127.0.0.1:{node_port}",
            "auth_token": token,
        }],
        "threshold": 1,
    }
    network_config = write("network.json", network)
    external_config = write("external.json", [{
        "name": external,
        "vkey": external_vkey,
        "url": f"http://127.0.0.1:{external_port}",
    }])
    (STATE / "logkey").write_text(log_private)
    start("node", [node, "-c", node_config])
    start("gateway", [
        str(ROOT / "target/debug/witness-gateway"),
        "-c", network_config, "-p", str(gateway_port),
        "-d", str(STATE / "gateway.db"),
        "--log-key", str(STATE / "logkey"),
        "--external-witnesses", external_config,
        "--batch-period-secs", "1",
    ], env=dict(os.environ, WITNESS_JOB_SIGNING_WINDOW_SECS="60"))
    url = f"http://127.0.0.1:{gateway_port}"
    wait(lambda: get(url + "/health"))
    request = urllib.request.Request(
        url + "/v1/attestations",
        data=json.dumps({
            "hash": hashlib.sha256(b"isolated live interoperability").hexdigest()
        }).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=5) as response:
        if response.status != 202:
            raise RuntimeError(f"unexpected submission status {response.status}")

    def checkpoint():
        text = get(url + "/checkpoint")
        if "— " + external + " " not in text:
            raise RuntimeError("external cosignature not yet attached")
        return text

    (STATE / "note.txt").write_text(wait(checkpoint))
    print(run(
        "go", "run", "-mod=readonly", "./cmd/verify-live",
        str(STATE / "note.txt"), log_vkey, external_vkey,
        cwd=ROOT / "interop/go",
    ))
    if args.with_tiles:
        content_hash = hashlib.sha256(b"isolated live interoperability").hexdigest()
        job = json.loads(get(url + "/v1/attestations/" + content_hash))
        a = job["attestation"]
        if a["hash"] != content_hash or a["network_id"] != "interop":
            raise RuntimeError("unexpected receipt identity")
        # Independent protocol-v2 canonicalization, never sourced from a tile.
        network_bytes = a["network_id"].encode()
        canonical = (
            bytes.fromhex(a["hash"]) + struct.pack("<Q", a["timestamp"])
            + struct.pack("<I", len(network_bytes)) + network_bytes
            + struct.pack("<QQ", a["sequence"], a["key_epoch"])
        )
        leaf = hashlib.sha256(b"witness/v2/leaf\0" + canonical).hexdigest()
        old_size = int((STATE / "note.txt").read_text().splitlines()[1])
        request = urllib.request.Request(
            url + "/v1/attestations",
            data=json.dumps({"hash": hashlib.sha256(b"tile growth").hexdigest()}).encode(),
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(request, timeout=5) as response:
            if response.status != 202:
                raise RuntimeError("growth submission failed")

        def grown():
            text = checkpoint()
            if int(text.splitlines()[1]) <= old_size:
                raise RuntimeError("waiting for tree growth")
            return text

        (STATE / "note-grown.txt").write_text(wait(grown))
        print(run(
            "go", "run", "-mod=readonly", "./cmd/verify-tiles", url,
            str(STATE / "note.txt"), str(STATE / "note-grown.txt"),
            log_vkey, external_vkey, "0", leaf, cwd=ROOT / "interop/go",
        ))
    if args.with_cli:
        # Only public trust material is needed for local CLI verification.
        network["witnesses"][0].pop("auth_token")
        public_config = write("public.json", network)
        policy = write("policy.json", {
            "witnesses": [external_vkey], "threshold": 1,
        })
        command = [
            str(ROOT / "target/debug/witness"), "--gateway", url,
            "log", "checkpoint", "--verify", "--network-config", public_config,
            "--witness-policy", policy,
        ]
        print(run(*command))
        unmatched = vkey("interop.example/unmatched", bytes.fromhex(log_public), 4)
        write("policy.json", {"witnesses": [unmatched], "threshold": 1})
        result = subprocess.run(command, text=True, capture_output=True)
        if result.returncode == 0:
            raise RuntimeError("CLI accepted unmatched witness key")
        print(f"PASS: CLI unmatched witness rejected (exit {result.returncode})")
        print(result.stderr.strip())
    else:
        print("SKIP: Witness CLI policy path (enable with --with-cli)")


try:
    main()
finally:
    for process in reversed(processes):
        if process.poll() is None:
            process.terminate()
    for process in reversed(processes):
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
    if args.retain_state:
        print("Private disposable state retained:", STATE)
    else:
        # STATE is exactly the directory created by mkdtemp above.
        shutil.rmtree(STATE)
        print("All harness processes stopped; disposable state removed")
