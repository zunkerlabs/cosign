"""A 2-of-3 threshold wallet, set up, funded and spent over the Cosign channel.

Starts Zebra, lightwalletd and a Post Mailbox Server on loopback. Alice, Bob and Carol
each have their own devtool wallet and Cosign home, and every command of theirs is a
process of its own; during the setup the three run at the same time. The only things that
this script carries between them are what SPEC.md says goes out of band: the cards, the
fingerprints and the join code.

Dishonest participants are played by examples/adversary.rs.

    scripts/build-deps.sh --regtest
    cargo build --bins --examples
    python3 tests/e2e_regtest.py [--deps deps]
"""

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from urllib.error import URLError

ROOT = Path(__file__).resolve().parent.parent
COSIGNERS = ("Alice", "Bob", "Carol")
TIMEOUT = 600
# Any valid onion address: --post-loopback replaces it with the local server.
ONION = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion:7878"
passed = []


def ok(what):
    passed.append(what)
    print(f"ok   {what}", flush=True)


class Net:
    """The services, and the commands of every participant."""

    def __init__(self, args, directory, services):
        # The regtest helpers of the pinned devtool checkout.
        sys.path.insert(0, str(args.deps / "zcash-devtool" / "tests"))
        import bonsai_regtest as regtest

        self.regtest = regtest
        self.dir = directory
        self.bin = args.deps / "bin"
        self.target = args.target
        p2p, self.rpc_port, grpc, http, post, dead = regtest.local_ports(6)
        self.server = f"127.0.0.1:{grpc}"
        self.post, self.dead = f"127.0.0.1:{post}", f"127.0.0.1:{dead}"

        heights = "\n".join(f'"{node}" = {h}' for node, _, h in regtest.ACTIVATIONS)
        (directory / "zebrad.toml").write_text(f"""
[network]
network = "Regtest"
listen_addr = "127.0.0.1:{p2p}"
initial_testnet_peers = []
[network.testnet_parameters.activation_heights]
{heights}
[consensus]
checkpoint_sync = false
[mining]
miner_address = "{regtest.MINER_ADDRESS}"
[rpc]
listen_addr = "127.0.0.1:{self.rpc_port}"
enable_cookie_auth = false
[state]
ephemeral = true
""")
        (directory / "heights.toml").write_text(
            "".join(f"{wallet} = {h}\n" for _, wallet, h in regtest.ACTIVATIONS)
        )
        server_id = secrets.token_hex(32)
        (directory / "post.toml").write_text(
            f'listen = "{self.post}"\nserver_id = "{server_id}"\n'
            f'database = "{directory / "post.sqlite3"}"\n'
        )
        self.servers = directory / "servers.json"
        self.servers.write_text(json.dumps({
            "format": "zunker-provisional-1",
            "servers": [{"server_id": server_id, "onion": ONION}],
        }))

        node = services.enter_context(regtest.daemon(
            [self.bin / "zebrad", "-c", directory / "zebrad.toml", "start"],
            directory / "zebrad.log",
        ))

        def node_ready():
            try:
                return self.rpc("getblockcount") >= 0
            except (URLError, RuntimeError):
                return False

        regtest.wait_until_ready(node, node_ready)
        self.rpc("generate", 1)
        self.lightwalletd = services.enter_context(regtest.daemon(
            [
                self.bin / "lightwalletd", "--rpchost", "127.0.0.1",
                "--rpcport", str(self.rpc_port), "--rpcuser", "regtest",
                "--rpcpassword", "regtest", "--grpc-bind-addr", self.server,
                "--http-bind-addr", f"127.0.0.1:{http}", "--no-tls-very-insecure",
                "--data-dir", directory / "lightwalletd",
                "--log-file", directory / "lightwalletd.log",
            ],
            directory / "lightwalletd-stdout.log",
        ))
        mailbox = services.enter_context(regtest.daemon(
            [self.bin / "zunker-cli", "serve", "--config", directory / "post.toml"],
            directory / "post.log",
        ))
        for process, address in ((self.lightwalletd, self.server), (mailbox, self.post)):
            host, port = address.split(":")

            def listening():
                try:
                    with socket.create_connection((host, int(port)), timeout=0.25):
                        return True
                except OSError:
                    return False

            regtest.wait_until_ready(process, listening)

    def rpc(self, method, *params):
        return self.regtest.rpc(self.rpc_port, method, *params)

    def run(self, command, check=True, env=None):
        done = subprocess.run(
            command, stdin=subprocess.DEVNULL, capture_output=True, text=True,
            timeout=TIMEOUT, env=env,
        )
        if check and done.returncode != 0:
            raise RuntimeError(f"{command}\n{done.stdout}\n{done.stderr}")
        return done

    def devtool(self, who, *command, check=True):
        return self.run(
            [self.bin / "zcash-devtool", "wallet", "-w", self.dir / f"{who}.wallet", *command],
            check,
        )

    def env(self, who, post=None):
        return os.environ | {
            "ZUNKER_COSIGN_HOME": str(self.dir / f"{who}.home"),
            "ZCASH_DEVTOOL": str(self.bin / "zcash-devtool"),
            "ZUNKER_POST_SERVERS": str(self.servers),
            "ZUNKER_POST_LOOPBACK": post or self.post,
        }

    def cosign(self, who, *command, check=True, post=None):
        return self.run([self.target / "zunker-cosign", *command], check, self.env(who, post))

    def start(self, who, *command):
        """Starts a command and leaves it running. Its output goes to a log."""
        log = self.dir / f"{who}-{command[0]}-{time.monotonic_ns()}.log"
        with log.open("w") as out:
            process = subprocess.Popen(
                [self.target / "zunker-cosign", *command], stdin=subprocess.DEVNULL,
                stdout=out, stderr=subprocess.STDOUT, env=self.env(who),
            )
        return process, log

    def adversary(self, who, wallet, *command):
        home = self.dir / f"{who}.home"
        return self.run(
            [self.target / "examples" / "adversary", "--home", home, "--wallet", wallet, *command],
            env=self.env(who),
        )

    def status(self, who, wallet):
        return json.loads(self.cosign(who, "status", "--wallet", wallet, "--json").stdout)


def until(what, probe, seconds=120):
    deadline = time.monotonic() + seconds
    while not probe():
        if time.monotonic() > deadline:
            raise RuntimeError(f"timed out: {what}")
        time.sleep(0.2)


def run(args, directory, services):
    net = Net(args, directory, services)

    # --- Wallets and identities. Mallory is not a cosigner of anything.
    cards = {}
    for who in (*COSIGNERS, "Mallory"):
        net.devtool(
            who, "init", "--name", who, "-i", directory / f"{who}.identity", "-n", "regtest",
            "--activation-heights", directory / "heights.toml", "-s", net.server,
        )
        card = directory / f"{who}.card"
        shown = net.cosign(who, "identity", "--name", who, "--card", card).stdout
        fingerprint = next(
            line.split(": ")[1] for line in shown.splitlines() if line.startswith("Fingerprint")
        )
        cards[who] = f"{card}={fingerprint}"

    def setup(who, wallet, keys=1):
        """The options that `who` states on its own."""
        others = [other for other in COSIGNERS if other not in (who, "Alice")]
        return [
            "--wallet", wallet, "--threshold", "2-of-3", "--keys", str(keys),
            "--network", "regtest", "--server", net.server, "--poll", "1", "--timeout", "300",
            "--devtool-wallet", directory / f"{who}.wallet",
            "--devtool-identity", directory / f"{who}.identity",
            *[a for other in others for a in ("--cosigner", cards[other])],
        ]

    def join(who, wallet, code, *more, keys=1):
        return [
            "join", *setup(who, wallet, keys), "--coordinator", cards["Alice"],
            "--code", code, *more,
        ]

    def code_of(text):
        return next(
            (l.split(": ")[1] for l in text.splitlines() if l.startswith("Join code")), None
        )

    def unusable(who, wallet):
        """No command that uses the policy works."""
        for command in (
            ("address", "--policy-backed-up"), ("propose", "--to", "tmUnused"),
            ("sign", "--yes"), ("finalize",),
        ):
            refused = net.cosign(who, command[0], "--wallet", wallet, *command[1:], check=False)
            assert refused.returncode != 0, refused.stdout
            assert "will never use its policy" in refused.stderr or (
                "not acknowledged by" in refused.stderr
            ), refused.stderr

    # --- A card that does not match the fingerprint.
    wrong = list(setup("Alice", "Wrong card"))
    wrong[-1] = f"{directory / 'Mallory.card'}={cards['Carol'].split('=')[1]}"
    refused = net.cosign("Alice", "init", *wrong, "--no-wait", check=False)
    assert refused.returncode != 0 and "is NOT the card" in refused.stderr, refused.stderr
    ok("a card that does not match the fingerprint is refused")

    # --- A coordinator that replaces Bob's key batch with keys of Mallory.
    wallet = "Swapped"
    code = code_of(net.cosign("Alice", "init", *setup("Alice", wallet), "--no-wait").stdout)
    for who in ("Bob", "Carol"):
        net.cosign(who, *join(who, wallet, code, "--no-wait"))
    net.devtool(
        "Mallory", "bonsai", "multisig", "key-batch", "-i", directory / "Mallory.identity",
        "--name", "Bob", "--format", "binary", "--out", directory / "mallory.batch",
    )
    net.adversary("Alice", wallet, "swap-batch", "Bob", directory / "mallory.batch")
    for who in ("Bob", "Carol"):
        refused = net.cosign(
            who, "status", "--wallet", wallet, "--wait-ready", "--poll", "1", "--timeout", "60",
            check=False,
        )
        assert refused.returncode != 0 and "SETUP REFUSED" in refused.stderr, refused.stderr
        assert "is not the policy of the key batches" in refused.stderr, refused.stderr
        unusable(who, wallet)
    ok("a policy with a tampered key batch is refused by its owner and by the third cosigner")

    # --- A coordinator that gives Bob and Carol different policies, each consistent
    # with the batches that it sent to that cosigner.
    wallet = "Split"
    # The dead address keeps the honest first messages of Alice from going out.
    started = net.cosign("Alice", "init", *setup("Alice", wallet), "--no-wait", post=net.dead)
    code = code_of(started.stdout)
    for who in ("Bob", "Carol"):
        net.cosign(who, *join(who, wallet, code, "--no-wait"))
    net.devtool(
        "Alice", "bonsai", "multisig", "key-batch", "-i", directory / "Alice.identity",
        "--name", "Alice", "--format", "binary", "--out", directory / "second.batch",
    )
    net.adversary("Alice", wallet, "split-policy", directory / "second.batch")
    waiting = {
        who: net.start(
            who, "status", "--wallet", wallet, "--wait-ready", "--poll", "1", "--timeout", "120"
        )
        for who in ("Bob", "Carol")
    }
    said = ""
    for who, (process, log) in waiting.items():
        assert process.wait(TIMEOUT) != 0, log.read_text()
        said += log.read_text()
    assert "acknowledged a different policy" in said, said
    ids = {net.status(who, wallet)["policy_id"] for who in ("Bob", "Carol")}
    assert len(ids) == 2, ids
    for who in ("Bob", "Carol"):
        unusable(who, wallet)
    ok("policies that differ between cosigners are refused by both")

    # --- The real wallet. Alice waits; Bob's batch is first changed on the way.
    wallet = "Treasury"
    began = time.monotonic()
    alice, alice_log = net.start("Alice", "init", *setup("Alice", wallet, keys=2))
    until("the join code", lambda: code_of(alice_log.read_text()))
    code = code_of(alice_log.read_text())
    net.cosign("Bob", *join("Bob", wallet, code, "--no-wait", keys=2), post=net.dead)
    net.adversary("Bob", wallet, "tamper", "Alice", "KeyBatch")
    until(
        "the rejection of the changed batch",
        lambda: "the signature of Bob is invalid" in alice_log.read_text(),
    )
    assert "did not decrypt" in alice_log.read_text(), alice_log.read_text()
    ok("a key batch changed in transit is rejected: in the ciphertext, and in the content")
    bob, bob_log = net.start(
        "Bob", "status", "--wallet", wallet, "--wait-ready", "--poll", "1", "--timeout", "300"
    )
    carol, carol_log = net.start("Carol", *join("Carol", wallet, code, keys=2))
    for process, log in ((alice, alice_log), (bob, bob_log), (carol, carol_log)):
        assert process.wait(TIMEOUT) == 0, log.read_text()
    reports = {who: net.status(who, wallet) for who in COSIGNERS}
    assert all(r["phase"] == "active" for r in reports.values()), reports
    policy_id, = {r["policy_id"] for r in reports.values()}
    devtool_id, = {r["devtool_policy_id"] for r in reports.values()}
    ok(f"three concurrent processes set up a 2-of-3 wallet in {time.monotonic() - began:.0f} s")

    unsaved = net.cosign("Alice", "address", "--wallet", wallet, check=False)
    assert unsaved.returncode != 0 and "--policy-backed-up" in unsaved.stderr, unsaved.stderr
    address, = {
        net.cosign(who, "address", "--wallet", wallet, "--policy-backed-up")
        .stdout.strip().splitlines()[-1]
        for who in COSIGNERS
    }
    assert address.startswith("turegtest1"), address
    # devtool itself has the policy, under its own ID of the same bytes. The
    # protocol's policy hash is ZIP 48's, which devtool does not print yet.
    for who in COSIGNERS:
        assert devtool_id in net.devtool(who, "bonsai", "multisig", "list").stdout
    ok("all three show the same address")

    # --- Funding: an ordinary payment by Alice's devtool wallet, as in devtool's test.
    derived = net.devtool(
        "Alice", "derive-path", "-i", directory / "Alice.identity", "transparent",
        "m/44'/1'/0'/0/0",
    ).stdout
    recipient = next(
        l.split(": ")[1] for l in derived.splitlines() if l.startswith(" - P2PKH address: ")
    )
    net.rpc("generatetoaddress", 1, recipient)
    net.rpc("generate", 100)

    def at_tip():
        tip = net.rpc("getblockcount")
        net.regtest.wait_until_ready(
            net.lightwalletd,
            lambda: json.loads(net.devtool("Alice", "get-info", "-s", net.server).stdout)[
                "chain_tip_height"
            ] == tip,
        )
        return tip

    def sync():
        tip = at_tip()

        def scanned():
            done = net.devtool("Alice", "sync", "-s", net.server)
            return f"Latest block height is {tip}" in done.stdout + done.stderr

        net.regtest.wait_until_ready(net.lightwalletd, scanned)

    sync()
    net.devtool("Alice", "shield", "-i", directory / "Alice.identity", "-s", net.server)
    net.rpc("generate", 10)
    value, coins = 60_000_000, set()
    for _ in range(2):
        sync()
        txid = net.devtool(
            "Alice", "send", "-i", directory / "Alice.identity", "--address", address,
            "--value", str(value), "-s", net.server,
        ).stdout.strip().splitlines()[-1]
        block, = net.rpc("generate", 1)
        assert txid in net.rpc("getblock", block)["tx"]
        coin, = net.rpc("getrawtransaction", txid, 1)["pqvout"]
        assert coin["valueZat"] == value, coin
        coins.add((txid, coin["n"]))
        net.rpc("generate", 3)
    at_tip()
    ok(f"two payments of {value} zatoshis to the wallet are mined")

    # --- Bob proposes. A stranger and a replay try to interfere.
    proposed = net.cosign("Bob", "propose", "--wallet", wallet, "--to", recipient).stdout
    proposal = next(l.split(": ")[1] for l in proposed.splitlines() if l.startswith("Proposal"))
    unasked = net.cosign("Alice", "sign", "--wallet", wallet, check=False)
    assert unasked.returncode != 0 and "not a terminal" in unasked.stderr, unasked.stderr
    signed = net.cosign("Alice", "sign", "--wallet", wallet, "--yes").stdout
    assert f"zatoshis to {recipient}" in signed and "pays a fee of" in signed, signed
    ok("sign shows the payment and the fee, and signs only after a yes")

    net.adversary(
        "Mallory", wallet, "outsider", directory / "Bob.home", "Carol", "Bob"
    )
    net.adversary("Alice", wallet, "replay", "Carol", "SignedCopy")
    net.adversary("Bob", wallet, "replay", "Carol", "PcztProposal")
    report = net.status("Carol", wallet)
    rejected = "\n".join(report["rejected"])
    assert "is not a cosigner of this wallet" in rejected, rejected
    assert "the signature of Bob is invalid" in rejected, rejected
    ok("a signature from a non-member is rejected, also under a member's name")
    assert "replayed message" in rejected and "of Alice" in rejected, rejected
    only, = report["proposals"]
    assert only["id"] == proposal and only["signed_by"] == ["Alice"], report
    ok("replayed messages are rejected")

    early = net.cosign("Carol", "finalize", "--wallet", wallet, check=False)
    assert early.returncode != 0 and "1 of 2 signatures" in early.stderr, early.stderr
    ok("one signature does not make a transaction")

    # --- Carol signs, and Bob, who did not sign, finalizes.
    net.cosign("Carol", "sign", "--wallet", wallet, "--yes")
    final = net.cosign("Bob", "finalize", "--wallet", wallet).stdout
    txid = next(l.split(": ")[1] for l in final.splitlines() if l.startswith("Transaction ID"))
    block, = net.rpc("generate", 1)
    assert txid in net.rpc("getblock", block)["tx"], (txid, block)
    tx = net.rpc("getrawtransaction", txid, 1)
    assert {(c["txid"], c["vout"]) for c in tx["pqvin"]} == coins
    out, = tx["vout"]
    assert recipient in out["scriptPubKey"]["addresses"]
    fee = 2 * value - out["valueZat"]
    assert fee == 40_000, fee
    for who in COSIGNERS:
        report, = net.status(who, wallet)["proposals"]
        assert sorted(report["signed_by"]) == ["Alice", "Carol"], report
        assert report["broadcast"] == {"reported_by": "Bob", "txid": txid}, report
    ok(f"two of three cosigners spent two coins; fee {fee} zatoshis; mined as {txid}")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--deps", type=Path, default=ROOT / "deps")
    parser.add_argument("--target", type=Path, default=ROOT / "target" / "debug")
    args = parser.parse_args()
    args.deps, args.target = args.deps.resolve(strict=True), args.target.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="cosign-e2e-") as temporary:
        directory = Path(temporary)
        try:
            with ExitStack() as services:
                run(args, directory, services)
        except Exception:
            for log in sorted(directory.glob("*.log")):
                print(f"=== {log.name} ===\n" + "\n".join(log.read_text().splitlines()[-15:]))
            raise
    print(f"All {len(passed)} checks passed.")


if __name__ == "__main__":
    main()
