"""The life of a lean-account on a live chain, with the signatures of the device (or of the emulator).

    chain.py second  HELPER       deploys the second wallet code (HELPER: the Frame helper's address); prints its address
    chain.py config  OUT.json     writes the configuration the device session signs for (session.py --life --config)
    chain.py submit  FIXTURE.json sends what the session signed, one transaction after the other, and checks each

Environment: RPC_URL; LEAN_ACCOUNT (a checkout of lean-account, built: its proxy's creation code); FACTORY, WALLET
and SECOND (UniversalAccountFactory, the LeanAccountWith4337 to install, the one to move to); for `submit`
KEYSTORE and PASSWORD_FILE (a funded key: it relays the installation, funds the account and sends handleOps).
Optional: RECIPIENT (default: the funded key), AMOUNT_WEI, MAX_FEE, DAYS (the installation's validity).

Needs Foundry's `cast`. It sends real transactions: use a test chain and a throwaway key.
"""

import json
import os
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "tests"))
import lean_ref as L
import life_requests as R
import userop_ref as U

RPC = os.environ["RPC_URL"]
IMPLEMENTATION_SLOT = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"


def cast(*args, send=False):
    cmd = ["cast", *args, "--rpc-url", RPC]
    if send:
        cmd += ["--keystore", os.environ["KEYSTORE"], "--password-file", os.environ["PASSWORD_FILE"], "--json"]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit(f"cast {args[0]} {args[1] if len(args) > 1 else ''} failed:\n{r.stderr.strip()[-1500:]}")
    return r.stdout.strip()


def funder_address():
    r = subprocess.run(["cast", "wallet", "address", "--keystore", os.environ["KEYSTORE"], "--password-file",
                        os.environ["PASSWORD_FILE"]], capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit("cast wallet address failed: " + r.stderr.strip()[-300:])
    return r.stdout.strip()


def send(what, to, signature, *args, value=None, gas=None):
    extra = (["--value", str(value)] if value else []) + (["--gas-limit", str(gas)] if gas else [])
    out = json.loads(cast("send", to, *([signature, *args] if signature else []), *extra, send=True))
    ok = int(out["status"], 16) == 1
    print(f"  {what}: tx {out['transactionHash']} block {int(out['blockNumber'], 16)} gas {int(out['gasUsed'], 16):,}"
          f" {'ok' if ok else 'REVERTED'}", flush=True)
    if not ok:
        raise SystemExit(f"{what}: the transaction reverted")
    return out


def call(to, signature, *args):
    return cast("call", to, signature, *args)


def wait_for(condition, what, seconds=120):
    """A public endpoint can answer from nodes that are a block apart: a check is asked again until it holds."""
    deadline = time.time() + seconds
    while True:
        if condition():
            return
        if time.time() > deadline:
            raise SystemExit(f"{what}: not so after {seconds} s")
        time.sleep(3)


def tuple_list(signers):
    return "[" + ",".join(f"({R.x(v)},{R.x(k)})" for v, k in signers) + "]"


def op_tuple(op, signature):
    return ("[(" + ",".join([R.x(op["sender"]), str(op["nonce"]), R.x(op["initCode"]), R.x(op["callData"]),
                             R.x(op["accountGasLimits"]), str(op["preVerificationGas"]), R.x(op["gasFees"]),
                             R.x(op["paymasterAndData"]), signature]) + ")]")


def config(out):
    lean = Path(os.environ["LEAN_ACCOUNT"])
    factory, wallet, second = os.environ["FACTORY"], os.environ["WALLET"], os.environ["SECOND"]
    chain = int(cast("chain-id"))
    bootloader = call(factory, "initialImplementation()(address)")
    for name, address in (("factory", factory), ("wallet", wallet), ("second", second), ("bootloader", bootloader),
                          ("EntryPoint", R.x(U.ENTRY_POINT_V09)), ("ECDSA verifier", R.x(L.ECDSA_VERIFIER)),
                          ("leanSPHINCS verifier", R.x(L.LEAN_SPHINCS_VERIFIER))):
        if cast("code", address) in ("", "0x"):
            raise SystemExit(f"no code at the {name}, {address}, on chain {chain}")
    if call(wallet, "entryPoint()(address)").lower() != R.x(U.ENTRY_POINT_V09) \
            or call(second, "entryPoint()(address)").lower() != R.x(U.ENTRY_POINT_V09):
        raise SystemExit("a wallet does not name EntryPoint v0.9")
    # The proxy's init code hash: its creation code and its two constructor arguments (the bootloader, no data).
    creation = json.loads((lean / "out/ERC1967Proxy.sol/ERC1967Proxy.json").read_text())["bytecode"]["object"]
    proxy_hash = U.k(bytes.fromhex(creation[2:]) + U.word(bytes.fromhex(bootloader[2:])) + U.word(64) + U.word(0))
    # Checked against the factory itself, on a list of two signers.
    sample = L.signers(bytes(range(1, 21)), bytes(range(40)))
    mine = L.account_address(bytes.fromhex(factory[2:]), proxy_hash, sample, 0)
    theirs = call(factory, "getAddress((address,bytes)[],uint256)(address)", tuple_list(sample), "0")
    if R.x(mine) != theirs.lower():
        raise SystemExit(f"the account address computed here ({R.x(mine)}) is not the factory's ({theirs})")
    funder = funder_address() if "KEYSTORE" in os.environ else None
    cfg = dict(chain=chain, entryPoint=R.x(U.ENTRY_POINT_V09), factory=factory, proxyHash=R.x(proxy_hash),
               bootloader=bootloader, wallet=wallet, second=second,
               recipient=os.environ.get("RECIPIENT") or funder, deadline=int(time.time()) + 86400 * int(os.environ.get("DAYS", "7")),
               amountWei=int(os.environ.get("AMOUNT_WEI", 10**15)),
               # (generous: a chain that charges new state by the byte, EIP-8037, needs far more than Cancun)
               verificationGas=3_000_000, callGas=3_000_000,
               preVerificationGas=150_000, maxFee=int(os.environ.get("MAX_FEE", 10**9)), priorityFee=0, eoa=False)
    if not cfg["recipient"]:
        raise SystemExit("RECIPIENT or KEYSTORE must be set")
    Path(out).write_text(json.dumps(cfg, indent=1) + "\n")
    print(f"chain {chain}: factory {factory}, bootloader {bootloader}; the factory agrees on the account address\n{out} written")


def second(frame_helper):
    """Deploys another LeanAccountWith4337 (the code the life's update moves to), by the shared CREATE2 deployer with
    the salt 1, unless it is there already. Prints its address."""
    deployer = "0x4e59b44847b379578588920cA78FbF26c0B4956C"
    lean = Path(os.environ["LEAN_ACCOUNT"])
    creation = json.loads((lean / "out/LeanAccountWith4337.sol/LeanAccountWith4337.json").read_text())["bytecode"]["object"]
    init = bytes.fromhex(creation[2:]) + U.word(U.ENTRY_POINT_V09) + U.word(bytes.fromhex(frame_helper[2:]))
    salt = U.word(1)
    address = R.x(U.k(b"\xff" + bytes.fromhex(deployer[2:]) + salt + U.k(init))[12:])
    if cast("code", address) in ("", "0x"):
        out = json.loads(cast("send", deployer, R.x(salt + init), "--gas-limit", "45000000", send=True))
        print(f"  deployed: tx {out['transactionHash']} gas {int(out['gasUsed'], 16):,}", file=sys.stderr)
    if cast("code", address) in ("", "0x"):
        raise SystemExit("the second wallet was not deployed")
    print(address)


def submit(path):
    f = json.loads(Path(path).read_text())
    cfg = f["config"]
    if int(cast("chain-id")) != cfg["chain"]:
        raise SystemExit("the fixture is for another chain")
    owner, pk, account = bytes.fromhex(f["owner"][2:]), bytes.fromhex(f["publicKey"][2:]), f["account"]
    both, alone = L.signers(owner, pk), L.signers(None, pk)
    ops = R.operations(cfg, bytes.fromhex(account[2:]), alone)
    ep, factory, recipient = cfg["entryPoint"], cfg["factory"], cfg["recipient"]
    funder = funder_address()
    handle = "handleOps((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)[],address)"

    def nonce():
        return int(call(ep, "getNonce(address,uint192)(uint256)", account, "0").split()[0])

    def balance(who):
        return int(cast("balance", who))

    def signers():
        return call(account, "signers()((address,bytes)[])").lower()

    def run_op(name, signature):
        # An operation that already ran (an earlier run of this script stopped after it) is not sent again.
        n = ops[name]["nonce"]
        wait_for(lambda: nonce() >= n, f"{name}: the account's nonce is at least {n}")
        if nonce() > n:
            print(f"  {name}: already run (the account's nonce is past {n})")
            return
        send(name, ep, handle, op_tuple(ops[name], signature), funder, gas=14_000_000)
        wait_for(lambda: nonce() == n + 1, f"{name}: the account's nonce moved to {n + 1} (the operation ran)")

    print(f"account {account} on chain {cfg['chain']}, relayed and paid for by {funder}")
    def code_is(address):
        return lambda: cast("storage", account, IMPLEMENTATION_SLOT)[-40:].lower() == address[2:].lower()

    # 1. The installation, relayed: the proxy is made, its signers stored, the wallet installed.
    if cast("code", account) in ("", "0x"):
        send("install", factory, "createAndMigrateWithSig((address,bytes)[],uint256,address,bytes,uint256,bytes)",
             tuple_list(both), "0", cfg["wallet"], "0x", str(cfg["deadline"]), f["install"], gas=20_000_000)
        wait_for(code_is(cfg["wallet"]), "the wallet code after the installation")
        wait_for(lambda: R.x(owner) in signers() and R.x(pk) in signers(), "the account's two signers")
    else:
        print("  install: the account exists already (an earlier run of this script)")
    per_op = (cfg["verificationGas"] + cfg["callGas"] + cfg["preVerificationGas"]) * cfg["maxFee"]
    if balance(account) < per_op + cfg["amountWei"]:
        send("fund the account", account, None, value=4 * cfg["amountWei"] + 4 * per_op, gas=400_000)
        wait_for(lambda: balance(account) >= per_op + cfg["amountWei"], "the account's balance")
    # 2. A payment by both keys.
    run_op("pay", f["pay"])
    # 3. The list without ECDSA: proved, then adopted by the account.
    if nonce() <= ops["rotate"]["nonce"]:
        send("prove", account, "proveSigners4337((address,bytes)[],bytes[])", tuple_list(alone), f"[{f['prove']}]", gas=10_000_000)
        time.sleep(15)  # (the proof is in the chain before the operation that uses it is sent)
    run_op("rotate", f["rotate"])
    wait_for(lambda: R.x(owner) not in signers() and R.x(pk) in signers(), "the signers after the change")
    # 4. A payment by leanSPHINCS alone.
    run_op("payAlone", f["payAlone"])
    # 5. Other wallet code in a validation update: BL01 | the update's length | the update | the signatures.
    update = bytes.fromhex(cfg["second"][2:])
    run_op("update", R.x(b"BL01" + len(update).to_bytes(4, "big") + update + bytes.fromhex(f["update"][2:])))
    wait_for(code_is(cfg["second"]), "the wallet code after the update")
    # 6. A message of an application, checked by a call.
    magic = call(account, "isValidSignature(bytes32,bytes)(bytes4)", R.x(U.k(b"order")), f["order"])
    assert magic == "0x1626ba7e", magic
    print(f"  ERC-1271: isValidSignature answers {magic}")
    print(f"DONE: installed, paid by both keys, signers changed, paid by leanSPHINCS alone, code changed, message accepted\n"
          f"account {account}, update nonce {call(account, 'updateNonce()(uint256)')}, EntryPoint nonce {nonce()}")


if __name__ == "__main__":
    {"config": config, "submit": submit, "second": second}[sys.argv[1]](sys.argv[2])
