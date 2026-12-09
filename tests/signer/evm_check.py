#!/usr/bin/env python3
"""Signatures made by the app checked by the EVM verifier of lean-sphincs GENERATED FOR THIS VARIANT (hypertree
16 + 6 + 6), run with Foundry.

lean-sphincs at 3219d4a ships the verifier of 22 + 6 + 6 (evm/src/LeanSphincs.sol); its generator evm/gen.py is
generic in the layer heights. So, in a temporary directory (lean-sphincs itself is only read, through git: a
clone that has commit 3219d4a, at $LEAN_SPHINCS_REPO, default the directory lean-sphincs next to this
repository):

  1. `git archive 3219d4a evm scripts` of the lean-sphincs repository is unpacked;
  2. ONE line of its scripts/scheme.py is changed: LAYERS = (22, 6, 6) becomes LAYERS = (16, 6, 6). Nothing else
     is needed for evm/gen.py to import it (LIMITS, the lifetimes by reach, is read only by site_data());
  3. `evm/gen.py` writes the verifier and the generator's own Foundry test (its reference signer's signatures
     accepted; a bit of every byte, every bit of the key, the message and the counters, other lengths, wrong sums
     and wrong roots refused), and `evm/gen.py --measure` runs that test and records the gas;
  4. our signatures: each must verify (its gas is logged the way the generator's test measures it: a call to the
     verifier, the address warm), and each with one bit flipped in three places (anywhere, the top layer's
     counter, the last byte: a surrogate of the top path) must be refused.

    python3 -I tests/signer/evm_check.py [--cli tests/signer/build/lsf_cli] [record.json ...]

Signatures: every vector of tests/signer/vectors.json (which the C signer reproduces byte for byte); with --cli,
8 more made now by the C signer (lsf_cli) under vector key 1, for messages no vector has; and the device-mode
signatures in each given record (tests/emu/speculos_app.sh writes them, under a key from the device's random
generator, so they and their gas differ at every run; the record's path is in that script's last line). A
record of another app version (signatures of another length: app 0.5.0's are 5,826 bytes) is skipped with a
line; if records are given and none is of this variant, the script fails. Needs git, forge, solc 0.8.33 and a
Python with pycryptodome for evm/gen.py ($PY, default env/venv/bin/python). The page (sphincs.art, 144 multi
trees h28) gives 88,704 gas of execution and 5,892 bytes of calldata for verify(P, root, m, sig), at target sum
338; this variant keeps 3219d4a's 340 (6 chain steps fewer in a verification) and 3219d4a's call,
verify(P, root, m0, m1, sig), whose calldata is 5,924 bytes.
"""
import argparse
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
REPO = os.environ.get("LEAN_SPHINCS_REPO") or str(ROOT.parent / "lean-sphincs")
COMMIT = "3219d4a60eff6f85cf652e95063f60d66f98b703"
LAYERS_OLD = "LAYERS = (22, 6, 6)  # the heights of the layers, top first\n"
LAYERS_NEW = "LAYERS = (16, 6, 6)  # the heights of the layers, top first\n"
PAGE_GAS = 88704      # the page's execution gas (its data: target sum 338, 822 hash calls)
PAGE_CALLDATA = 5892  # the page's calldata, for verify(P, root, m, sig): 4 + 4 x 32 + 32 + 5,728
SIG_BYTES = 5718
DEVICE = "device-mode app under Speculos"
L2 = 18 + 3240 + 2 * (4 + 36 * 18) + (6 + 6) * 18     # offset of the top layer (its counter) in a signature


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cli", default=None, help="lsf_cli: 8 more signatures are made with it now")
    ap.add_argument("--keep", action="store_true", help="keep the temporary directory (printed)")
    ap.add_argument("records", nargs="*")
    args = ap.parse_args()
    py = os.environ.get("PY") or str(ROOT / "env" / "venv" / "bin" / "python")
    v = json.loads((ROOT / "tests" / "signer" / "vectors.json").read_text())
    assert v["layers"] == [6, 6, 16] and v["sig_bytes"] == 5718
    sigs = []
    for k in v["keys"]:
        for s in k["sigs"]:
            sigs.append(("vector", k["pk"], s["m"], s["sig"]))
    if args.cli:
        k = v["keys"][1]
        cli = subprocess.Popen([args.cli], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)

        def cmd(line):
            cli.stdin.write(line + "\n")
            cli.stdin.flush()
            return cli.stdout.readline().split()

        out = cmd("keygen %s %d 0" % (k["seed"], 1 << 30))
        assert out[0] == "pk" and out[1] == k["pk"], out[:2]
        for i in range(8):
            m = hashlib.sha256(b"evm check %d" % i).digest() + bytes([i, 0xEE, 0, 0xFF])
            out = cmd("sign %s %d 0" % (m.hex(), 1 << 30))
            assert out[0] == "sig", out[:2]
            sigs.append(("the C signer, now", k["pk"], m.hex(), out[1]))
        cli.stdin.close()
        cli.wait()
    used_records = 0
    for rec in args.records:
        got = json.loads(pathlib.Path(rec).read_text()).get("device_signatures", [])
        sizes = sorted({len(s["sig"]) // 2 for s in got})
        if sizes != [SIG_BYTES]:
            print("SKIPPED record %s: %s; this variant's signatures are %d bytes" % (
                rec, "its signatures are of %s bytes (another app version)" % sizes if sizes else "no device-mode signatures in it", SIG_BYTES))
            continue
        used_records += 1
        for s in got:
            sigs.append((DEVICE, s["pk"], s["m"], s["sig"]))
    if args.records and not used_records:
        print("FAIL  none of the %d records given holds device-mode signatures of this variant: pass the record whose path "
              "tests/emu/speculos_app.sh prints in its last line" % len(args.records))
        sys.exit(1)

    tmp = pathlib.Path(tempfile.mkdtemp(prefix="lsf-evm-"))
    ok = False
    try:
        ok = run(tmp, py, sigs)
    finally:
        if args.keep:
            print("kept: %s" % tmp)
        else:
            shutil.rmtree(tmp, ignore_errors=True)
    sys.exit(0 if ok else 1)


def upstream_function(source, name):
    """The text of the function `name` of the generator's test contract, from its `function` line to its closing
    brace (the first line that is a brace at the function's own indentation); None if it is not there."""
    m = re.search(r"^(    function %s\(.*?\n    \}\n)" % re.escape(name), source, re.S | re.M)
    return m.group(1) if m else None


def run(tmp, py, sigs):
    # 1. lean-sphincs at the commit, through git only
    r = subprocess.run(["git", "-C", REPO, "rev-parse", COMMIT + "^{commit}"], capture_output=True, text=True)
    if r.returncode != 0 or r.stdout.strip() != COMMIT:
        print("FAIL  no lean-sphincs repository with commit %s at %s: set LEAN_SPHINCS_REPO to a clone of it" % (COMMIT, REPO))
        return False
    tar = subprocess.run(["git", "-C", REPO, "archive", COMMIT, "evm", "scripts"], capture_output=True, check=True).stdout
    subprocess.run(["tar", "-x", "-C", str(tmp)], input=tar, check=True)
    evm = tmp / "evm"
    shipped = (evm / "src" / "LeanSphincs.sol").read_text()
    assert "layers of heights 22 + 6 + 6" in shipped
    # 2. the one change
    scheme = tmp / "scripts" / "scheme.py"
    text = scheme.read_text()
    assert text.count(LAYERS_OLD) == 1, "scripts/scheme.py: no LAYERS = (22, 6, 6) line"
    scheme.write_text(text.replace(LAYERS_OLD, LAYERS_NEW))
    # 3. the generator: the verifier, its own test and its gas
    env = dict(os.environ, PATH=str(pathlib.Path.home() / ".foundry" / "bin") + os.pathsep + os.environ.get("PATH", ""))
    r = subprocess.run([py, "-I", str(evm / "gen.py")], cwd=tmp, capture_output=True, text=True, env=env)
    print(r.stdout.strip() + r.stderr[-2000:])
    if r.returncode != 0:
        print("FAIL  evm/gen.py did not generate the verifier")
        return False
    sol = (evm / "src" / "LeanSphincs.sol").read_text()
    okgen = ("layers of heights 16 + 6 + 6 (top first), FORS 18x9; WOTS+C 36 chains of length 16, target sum 340" in sol
             and "Verifies a 5718-byte signature" in sol)
    print(("PASS  " if okgen else "FAIL  ") + "lean-sphincs evm/gen.py at 3219d4a with LAYERS = (16, 6, 6): a verifier of 5,718-byte signatures, "
          "layers 16 + 6 + 6, target sum 340 (sha256 %s)" % hashlib.sha256(sol.encode()).hexdigest()[:16])
    r = subprocess.run([py, "-I", str(evm / "gen.py"), "--measure"], cwd=tmp, capture_output=True, text=True, env=env)
    print(r.stdout.strip() + r.stderr[-2000:])
    okown = r.returncode == 0
    gas = json.loads((evm / "gas.json").read_text()) if okown else {}
    okown = okown and gas["layers"] == [16, 6, 6] and gas["signature_bytes"] == 5718
    print(("PASS  " if okown else "FAIL  ") + "the generator's own Foundry test of that verifier (its reference signatures accepted, tampered ones refused)"
          + (": %d hash calls, execution %d gas (its 4 signatures: %s), calldata %d bytes for verify(P, root, m0, m1, sig) "
             "(the page: %d for verify(P, root, m, sig))" % (gas["hash_calls"], gas["execution_gas"], gas["execution_gas_of_each_vector"],
                                                             gas["calldata_bytes"], PAGE_CALLDATA) if okown else ""))
    # 4. our signatures
    body = []
    for i, (what, pk, m, sig) in enumerate(sigs):
        assert len(pk) == 72 and len(m) == 72 and len(sig) == 2 * SIG_BYTES, (what, len(pk), len(m), len(sig))
        P, root = pk[:36].ljust(64, "0"), pk[36:].ljust(64, "0")
        m0, m1 = m[:64], m[64:].ljust(64, "0")
        key = f"bytes32(0x{P}), bytes32(0x{root}), bytes32(0x{m0}), bytes32(0x{m1})"
        flips = ""
        for at in ((i * 997) % 5718, L2 + 3, 5717):
            flip = bytearray.fromhex(sig)
            flip[at] ^= 0x10
            flips += f"""
        refused(abi.encodeCall(v.verify, ({key}, hex"{flip.hex()}")), "tampered accepted");"""
        body.append(f"""
    function test_{i}() public {{  // {what}
        bytes memory cd = abi.encodeCall(v.verify, ({key}, hex"{sig}"));
        (bool ok,) = run(cd);                      // warms the account
        require(ok, "valid signature refused");
        uint256 used;
        (ok, used) = run(cd);
        require(ok);
        emit log_named_uint("sig{i}: execution gas (call, warm)", used);{flips}
    }}""")
    theirs = (evm / "test" / "LeanSphincs.t.sol").read_text()
    helpers = [upstream_function(theirs, name) for name in ("run", "refused")]
    if None in helpers:
        print("FAIL  the generator's test file has no function `run` or no function `refused` to take: this script calls the verifier through them")
        return False
    (evm / "test" / "Device.t.sol").write_text("""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
import {LeanSphincs} from "../src/LeanSphincs.sol";
contract DeviceTest {
    event log_named_uint(string key, uint256 val);

    LeanSphincs v = new LeanSphincs();

    // The next two functions are the generator's own (its test/LeanSphincs.t.sol), taken from that file as it is.
""" + "\n".join(helpers) + "".join(body) + "\n}\n")
    r = subprocess.run(["forge", "test", "--offline", "-vv", "--match-path", "test/Device.t.sol"], cwd=evm, capture_output=True, text=True, env=env)
    print("\n".join(l for l in r.stdout.splitlines() if "Suite result" in l or "FAIL" in l), r.stderr[-2000:])
    used = {int(i): int(g) for i, g in re.findall(r"sig(\d+): execution gas \(call, warm\): (\d+)", r.stdout)}   # by signature
    okours = r.returncode == 0 and f"{len(sigs)} passed; 0 failed" in r.stdout and len(used) == len(sigs)
    kinds = {}
    for what, _, _, _ in sigs:
        kinds[what] = kinds.get(what, 0) + 1
    print(("PASS  " if okours else "FAIL  ") + "EVM verifier for 16 + 6 + 6 (generated by lean-sphincs evm/gen.py at 3219d4a): %d signatures accepted (%s), "
          "each refused with one bit flipped in 3 places" % (len(sigs), ", ".join("%d %s" % (n, w) for w, n in kinds.items())))
    if len(used) == len(sigs):
        # The vectors and the C signer's signatures are the same at every run; the device-mode ones are under a
        # random key and are not.
        fixed = [used[i] for i, s in enumerate(sigs) if s[0] != DEVICE]
        dev = [used[i] for i, s in enumerate(sigs) if s[0] == DEVICE]
        print("      execution gas (call, warm) of the %d signatures that are the same at every run: min %d, max %d, mean %.0f; "
              "the page gives %d at target sum 338 (this variant: 340, %d hash calls against the page's 822)"
              % (len(fixed), min(fixed), max(fixed), sum(fixed) / len(fixed), PAGE_GAS, gas.get("hash_calls", 0)))
        if dev:
            print("      of the %d device-mode signatures (a random key: other values at every run): %s" % (len(dev), " ".join(map(str, dev))))
    return okgen and okown and okours


if __name__ == "__main__":
    main()
