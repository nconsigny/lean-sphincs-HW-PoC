#!/usr/bin/env python3
"""Signatures made by the app checked by the EVM verifier of lean-sphincs AS IT IS at commit 898685d
(evm/src/LeanSphincs.sol: 18 + 5 + 5, FORS 16 x 10, target sum 340, 5,646-byte signatures), run with Foundry.

The app follows that commit's scheme, so nothing is generated or edited: in a temporary directory (lean-sphincs
itself is only read, through git: a clone that has the commit, at $LEAN_SPHINCS_REPO, default the directory
lean-sphincs next to this repository)

  1. `git archive <commit> evm scripts` of the lean-sphincs repository is unpacked; the verifier's SHA-256 must be
     the one recorded here (and the one that commit's evm/gas.json records);
  2. upstream's own Foundry test of it (evm/test/LeanSphincs.t.sol) is run: it accepts its 4 signatures and
     refuses changed ones (bits of the signature, of the key, of the message and of the counters; other lengths;
     wrong sums and wrong roots). Its gas is compared with what upstream recorded (evm/gas.json). Two of its signatures are also in
     tests/signer/vectors.json (the same seed and messages): they must be the same bytes;
  3. our signatures: each must verify (its gas is logged the way upstream's test measures it: a call to the
     verifier, the address warm), and each with one bit flipped in three places (anywhere, the top layer's
     counter, the last byte: the last surrogate of the top path) must be refused. The two helpers that make
     these calls (`run`, which measures the gas, and `refused`) are upstream's own: this script cuts them out of
     upstream's test file in the temporary directory. Nothing of them is kept in this repository.

    python3 -I tests/signer/evm_check.py [--cli tests/signer/build/lsf_cli] [record.json ...]

Signatures: every vector of tests/signer/vectors.json (which the C signer reproduces byte for byte); with --cli,
8 more made now by the C signer (lsf_cli) under vector key 1, for messages no vector has; and the device-mode
signatures in each given record (tests/emu/speculos_app.sh writes them, under a key from the device's random
generator, so they and their gas differ at every run; the record's path is in that script's last line). A
record of another app version (signatures of another length: app 0.6.0's are 5,718 bytes) is skipped with a
line; if records are given and none is of this app, the script fails. Needs git, forge ($FORGE, default the one
in ~/.foundry/bin or in PATH; upstream recorded its gas with forge 1.9.0) and solc 0.8.33. Upstream's figure is
82,219 gas of execution, the largest over a sample of 1,000 signatures (least 81,835, mean 82,031), and 5,860
bytes of calldata for verify(P, root, m0, m1, sig).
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
COMMIT = "898685d6bc61ae81c58ebc292aaf3f18c593302a"
VERIFIER_SHA256 = "48fb924fb3f10990d806cce451a58908f32fcb9cd179ba8b084c0aace871bead"    # evm/src/LeanSphincs.sol at that commit
UPSTREAM_GAS = 82219        # evm/gas.json at that commit: the largest of its vectors and of a sample of 1,000 signatures
SIG_BYTES = 5646
DEVICE = "device-mode app under Speculos"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cli", default=None, help="lsf_cli: 8 more signatures are made with it now")
    ap.add_argument("--keep", action="store_true", help="keep the temporary directory (printed)")
    ap.add_argument("records", nargs="*")
    args = ap.parse_args()
    v = json.loads((ROOT / "tests" / "signer" / "vectors.json").read_text())
    p = v["params"]
    assert p["commit"] == COMMIT and p["layers"] == [5, 5, 18] and p["sig_bytes"] == SIG_BYTES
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
            print("SKIPPED record %s: %s; this app's signatures are %d bytes" % (
                rec, "its signatures are of %s bytes (another app version)" % sizes if sizes else "no device-mode signatures in it", SIG_BYTES))
            continue
        used_records += 1
        for s in got:
            sigs.append((DEVICE, s["pk"], s["m"], s["sig"]))
    if args.records and not used_records:
        print("FAIL  none of the %d records given holds device-mode signatures of this app: pass the record whose path "
              "tests/emu/speculos_app.sh prints in its last line" % len(args.records))
        sys.exit(1)

    tmp = pathlib.Path(tempfile.mkdtemp(prefix="lsf-evm-"))
    ok = False
    try:
        ok = run(tmp, sigs, p["offsets"]["layers"][2])
    finally:
        if args.keep:
            print("kept: %s" % tmp)
        else:
            shutil.rmtree(tmp, ignore_errors=True)
    sys.exit(0 if ok else 1)


def upstream_function(source, name):
    """The text of the function `name` of upstream's test contract, from its `function` line to its closing brace
    (the first line that is a brace at the function's own indentation); None if it is not there."""
    m = re.search(r"^(    function %s\(.*?\n    \}\n)" % re.escape(name), source, re.S | re.M)
    return m.group(1) if m else None


def run(tmp, sigs, top_layer):
    # 1. lean-sphincs at the commit, through git only; nothing of it is changed
    r = subprocess.run(["git", "-C", REPO, "rev-parse", COMMIT + "^{commit}"], capture_output=True, text=True)
    if r.returncode != 0 or r.stdout.strip() != COMMIT:
        print("FAIL  no lean-sphincs repository with commit %s at %s: set LEAN_SPHINCS_REPO to a clone of it" % (COMMIT[:7], REPO))
        return False
    tar = subprocess.run(["git", "-C", REPO, "archive", COMMIT, "evm", "scripts"], capture_output=True, check=True).stdout
    subprocess.run(["tar", "-x", "-C", str(tmp)], input=tar, check=True)
    evm = tmp / "evm"
    sol = (evm / "src" / "LeanSphincs.sol").read_bytes()
    recorded = json.loads((evm / "gas.json").read_text())
    oksol = (hashlib.sha256(sol).hexdigest() == VERIFIER_SHA256 == recorded["verifier_sha256"]
             and b"layers of heights 18 + 5 + 5 (top first), FORS 16x10; WOTS+C 36 chains of length 16, target sum 340" in sol
             and b"Verifies a 5646-byte signature" in sol and recorded["execution_gas"] == UPSTREAM_GAS
             and recorded["layers"] == [18, 5, 5] and recorded["signature_bytes"] == SIG_BYTES)
    print(("PASS  " if oksol else "FAIL  ") + "the verifier of lean-sphincs %s, unchanged (evm/src/LeanSphincs.sol, sha256 %s...): 5,646-byte "
          "signatures, layers 18 + 5 + 5, FORS 16 x 10, target sum 340" % (COMMIT[:7], VERIFIER_SHA256[:16]))
    env = dict(os.environ, PATH=str(pathlib.Path.home() / ".foundry" / "bin") + os.pathsep + os.environ.get("PATH", ""))
    forge = os.environ.get("FORGE") or "forge"
    version = subprocess.run([forge, "--version"], capture_output=True, text=True, env=env).stdout.split("\n")[0].strip()
    # 2. upstream's own test of it
    r = subprocess.run([forge, "test", "--offline", "-vv", "--match-path", "test/LeanSphincs.t.sol"], cwd=evm, capture_output=True, text=True, env=env)
    own = [int(g) for g in re.findall(r"python_key\d_\d: execution gas \(call, warm\): (\d+)", r.stdout)]
    passed = re.search(r"(\d+) passed; 0 failed", r.stdout)
    okown = r.returncode == 0 and passed is not None and len(own) == 4
    if not okown:
        print(r.stdout[-3000:], r.stderr[-2000:])
    print(("PASS  " if okown else "FAIL  ") + "upstream's own Foundry test of it (%s; solc %s): %s tests passed, none failed (its signatures accepted, "
          "tampered ones refused)" % (version, recorded["solc"], passed.group(1) if passed else "?"))
    if okown:
        same = sorted(own) == sorted(recorded["execution_gas_of_each_vector"])
        print("      its 4 signatures: execution %s gas here; upstream recorded %s with forge %s: %s"
              % (sorted(own), sorted(recorded["execution_gas_of_each_vector"]), recorded["forge"], "the same" if same else "NOT the same"))
    theirs = (evm / "test" / "LeanSphincs.t.sol").read_text()
    shared = [i for i, s in enumerate(sigs) if s[0] == "vector" and s[3] in theirs]
    okshared = len(shared) == 2
    print(("PASS  " if okshared else "FAIL  ") + "%d of our vector signatures are, byte for byte, signatures of upstream's test file "
          "(the same seed and messages: its python_key0_0 and python_key0_1)" % len(shared))
    # 3. our signatures
    body = []
    for i, (what, pk, m, sig) in enumerate(sigs):
        assert len(pk) == 72 and len(m) == 72 and len(sig) == 2 * SIG_BYTES, (what, len(pk), len(m), len(sig))
        P, root = pk[:36].ljust(64, "0"), pk[36:].ljust(64, "0")
        m0, m1 = m[:64], m[64:].ljust(64, "0")
        key = f"bytes32(0x{P}), bytes32(0x{root}), bytes32(0x{m0}), bytes32(0x{m1})"
        flips = ""
        for at in ((i * 997) % SIG_BYTES, top_layer + 3, SIG_BYTES - 1):
            flip = bytearray.fromhex(sig)
            flip[at] ^= 0x10
            flips += f"""
        refused(abi.encodeCall(v.verify, ({key}, hex"{flip.hex()}")), "tampered accepted");"""
        body.append(f"""
    function test_{i}() public {{  // {what}
        bytes memory cd = abi.encodeCall(v.verify, ({key}, hex"{sig}"));
        (bool accepted, uint256 gasUsed) = run(cd);    // a first call: after it the verifier's address is warm
        require(accepted, "valid signature refused");
        (accepted, gasUsed) = run(cd);                 // the call whose gas is reported
        require(accepted, "valid signature refused at the second call");
        emit log_named_uint("sig{i}: calldata bytes", cd.length);
        emit log_named_uint("sig{i}: gas of the second call", gasUsed);{flips}
    }}""")
    helpers = [upstream_function(theirs, name) for name in ("run", "refused")]
    if None in helpers:
        print("FAIL  upstream's test file has no function `run` or no function `refused` to take: this script calls the verifier through them")
        return False
    (evm / "test" / "Device.t.sol").write_text("""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
import {LeanSphincs} from "../src/LeanSphincs.sol";
contract DeviceTest {
    // The verifier, under the name that the two functions taken from upstream's test use.
    LeanSphincs v = new LeanSphincs();

    // forge prints this event as "key: val".
    event log_named_uint(string key, uint256 val);

    // The next two functions are upstream's (test/LeanSphincs.t.sol), taken from that file as it is.
""" + "\n".join(helpers) + "".join(body) + "\n}\n")
    r = subprocess.run([forge, "test", "--offline", "-vv", "--match-path", "test/Device.t.sol"], cwd=evm, capture_output=True, text=True, env=env)
    print("\n".join(l for l in r.stdout.splitlines() if "Suite result" in l or "FAIL" in l), r.stderr[-2000:])
    used = {int(i): int(g) for i, g in re.findall(r"sig(\d+): gas of the second call: (\d+)", r.stdout)}   # by signature
    calldata = {int(g) for g in re.findall(r"sig\d+: calldata bytes: (\d+)", r.stdout)}
    okours = r.returncode == 0 and f"{len(sigs)} passed; 0 failed" in r.stdout and len(used) == len(sigs) and calldata == {recorded["calldata_bytes"]}
    kinds = {}
    for what, _, _, _ in sigs:
        kinds[what] = kinds.get(what, 0) + 1
    print(("PASS  " if okours else "FAIL  ") + "the EVM verifier of lean-sphincs %s: %d signatures of this app accepted (%s), each refused with one bit "
          "flipped in 3 places; calldata %s bytes" % (COMMIT[:7], len(sigs), ", ".join("%d %s" % (n, w) for w, n in kinds.items()),
                                                      "/".join(map(str, sorted(calldata)))))
    if len(used) == len(sigs):
        # The vectors and the C signer's signatures are the same at every run; the device-mode ones are under a
        # random key and are not.
        fixed = [used[i] for i, s in enumerate(sigs) if s[0] != DEVICE]
        dev = [used[i] for i, s in enumerate(sigs) if s[0] == DEVICE]
        sample = recorded["execution_gas_sample"]
        print("      execution gas (the second of two calls: the verifier's address is warm) of the %d signatures that are the same at every run: min %d, max %d, mean %.0f; "
              "upstream's figure is %d, the largest of its sample of %d signatures (least %d, mean %d)"
              % (len(fixed), min(fixed), max(fixed), sum(fixed) / len(fixed), UPSTREAM_GAS, sample["signatures"], sample["least"], sample["mean"]))
        if dev:
            print("      of the %d device-mode signatures (a random key: other values at every run): %s" % (len(dev), " ".join(map(str, dev))))
    return oksol and okown and okshared and okours


if __name__ == "__main__":
    main()
