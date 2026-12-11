"""The seed from a recovery phrase, end to end (doc/DESIGN.md 8.3, 12.3).

Stage 1 (the words to the 32-byte SK.seed) is recomputed on the host by the client's slip21_seed(), written from the
standards with hashlib and hmac and sharing no code with the app's seed.c; stage 2 (SK.seed to the key and the
signatures) is tests/signer/ref.py. The device's public key after GENERATE_KEY and one SIGN_TX signature must equal
the host's, byte for byte, for Speculos' default phrase, for "all" twelve times, and for the default phrase with the
passphrase TREZOR (Speculos takes no passphrase with a mnemonic: it is given the 64-byte BIP39 seed with "hex:").

slip21_seed()'s two standard parts are first checked against the standards' published vectors, written below:

- BIP39: the English vectors of the reference implementation that BIP-0039's "Test vectors" section names
  (https://github.com/trezor/python-mnemonic/blob/master/vectors.json, fetched 2026-12-11 at commit b57a5ad7;
  passphrase "TREZOR" for all): the mnemonic and the 64-byte seed of each.
- SLIP-0021: the "Example" of https://github.com/satoshilabs/slips/blob/master/slip-0021.md (fetched 2026-12-11 at
  commit d575f2d5): the BIP39 seed of "all" twelve times, the key of the master node and of its children.
"""

import re

import pytest

from application_client.leansphincs_command_sender import Errors, KeyState
from application_client.leansphincs_seed import (LABEL, SPECULOS_MNEMONIC, Reference, bip39_seed, expected_public_key,
                                                 seed_kdf, slip21_child, slip21_key, slip21_master, slip21_seed)

from .utils import ROOT, back_home, case_tx, check_signed, generate_key_on_screen, sign_tx

ALL12 = " ".join(["all"] * 12)

# BIP39, English, passphrase "TREZOR" (python-mnemonic vectors.json, b57a5ad7): (mnemonic, seed)
BIP39_TREZOR = [
    ("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
     "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e5349553"
     "1f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04"),
    ("legal winner thank year wave sausage worth useful legal winner thank yellow",
     "2e8905819b8723fe2c1d161860e5ee1830318dbf49a83bd451cfb8440c28bd6f"
     "a457fe1296106559a3c80937a1c1069be3a3a5bd381ee6260e8d9739fce1f607"),
    ("letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
     "d71de856f81a8acc65e6fc851a38d4d7ec216fd0796d0a6827a3ad6ed5511a30"
     "fa280f12eb2e47ed2ac03b5c462a0358d18d69fe4f985ec81778c1b370b652a8"),
    ("zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong",
     "ac27495480225222079d7be181583751e86f571027b0497b5b5d11218e0a8a13"
     "332572917f0f8e5a589620c6f15b11c61dee327651a14c34e18231052e48c069"),
    (("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon "
      "abandon abandon abandon abandon abandon agent"),
     "035895f2f481b1b0f01fcf8c289c794660b289981a78f8106447707fdd9666ca"
     "06da5a9a565181599b79f53b844d8a71dd9f439c52a3d7b3e8a79c906ac845fa"),
    (("legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful "
      "legal will"),
     "f2b94508732bcbacbcc020faefecfc89feafa6649a5491b8c952cede496c214a"
     "0c7b3c392d168748f2d4a612bada0753b52a1c7ac53c1e93abd5c6320b9e95dd"),
    (("letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor "
      "acoustic avoid letter always"),
     "107d7c02a5aa6f38c58083ff74f04c607c2d2c0ecc55501dadd72d025b751bc2"
     "7fe913ffb796f841c49b1d33b610cf0e91d3aa239027f5e99fe4ce9e5088cd65"),
    ("zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo when",
     "0cd6e5d827bb62eb8fc1e262254223817fd068a74b5b449cc2f667c3f1f985a7"
     "6379b43348d952e2265b4cd129090758b3e3c2c49103b5051aac2eaeb890a528"),
    (("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon "
      "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art"),
     "bda85446c68413707090a52022edd26a1c9462295029f2e60cd7c4f2bbd30971"
     "70af7a4d73245cafa9c3cca8d561a7c3de6f5d4a10be8ed2a5e608d68f92fcc8"),
    (("legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful "
      "legal winner thank year wave sausage worth title"),
     "bc09fca1804f7e69da93c2f2028eb238c227f2e9dda30cd63699232578480a40"
     "21b146ad717fbb7e451ce9eb835f43620bf5c514db0f8add49f5d121449d3e87"),
    (("letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor "
      "acoustic avoid letter advice cage absurd amount doctor acoustic bless"),
     "c0c519bd0e91a2ed54357d9d1ebef6f5af218a153624cf4f2da911a0ed8f7a09"
     "e2ef61af0aca007096df430022f7a2b6fb91661a9589097069720d015e4e982f"),
    ("zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote",
     "dd48c104698c30cfe2b6142103248622fb7bb0ff692eebb00089b32d22484e16"
     "13912f0a5b694407be899ffd31ed3992c456cdf60f5d4564b8ba3f05a69890ad"),
    ("ozone drill grab fiber curtain grace pudding thank cruise elder eight picnic",
     "274ddc525802f7c828d8ef7ddbcdc5304e87ac3535913611fbbfa986d0c9e547"
     "6c91689f9c8a54fd55bd38606aa6a8595ad213d4c9c9f9aca3fb217069a41028"),
    (("gravity machine north sort system female filter attitude volume fold club stay feature office "
      "ecology stable narrow fog"),
     "628c3827a8823298ee685db84f55caa34b5cc195a778e52d45f59bcf75aba68e"
     "4d7590e101dc414bc1bbd5737666fbbef35d1f1903953b66624f910feef245ac"),
    (("hamster diagram private dutch cause delay private meat slide toddler razor book happy fancy gospel "
      "tennis maple dilemma loan word shrug inflict delay length"),
     "64c87cde7e12ecf6704ab95bb1408bef047c22db4cc7491c4271d170a1b213d2"
     "0b385bc1588d9c7b38f1b39d415665b8a9030c9ec653d75e65f847d8fc1fc440"),
    ("scheme spot photo card baby mountain device kick cradle pact join borrow",
     "ea725895aaae8d4c1cf682c1bfd2d358d52ed9f0f0591131b559e2724bb234fc"
     "a05aa9c02c57407e04ee9dc3b454aa63fbff483a8b11de949624b9f1831a9612"),
    (("horn tenant knee talent sponsor spell gate clip pulse soap slush warm silver nephew swap uncle crack "
      "brave"),
     "fd579828af3da1d32544ce4db5c73d53fc8acc4ddb1e3b251a31179cdb71e853"
     "c56d2fcb11aed39898ce6c34b10b5382772db8796e52837b54468aeb312cfc3d"),
    (("panda eyebrow bullet gorilla call smoke muffin taste mesh discover soft ostrich alcohol speed nation "
      "flash devote level hobby quick inner drive ghost inside"),
     "72be8e052fc4919d2adf28d5306b5474b0069df35b02303de8c1729c9538dbb6"
     "fc2d731d5f832193cd9fb6aeecbc469594a70e3dd50811b5067f3b88b28c3e8d"),
    ("cat swing flag economy stadium alone churn speed unique patch report train",
     "deb5f45449e615feff5640f2e49f933ff51895de3b4381832b3139941c57b592"
     "05a42480c52175b6efcffaa58a2503887c1e8b363a707256bdd2b587b46541f5"),
    (("light rule cinnamon wrap drastic word pride squirrel upgrade then income fatal apart sustain crack "
      "supply proud access"),
     "4cbdff1ca2db800fd61cae72a57475fdc6bab03e441fd63f96dabd1f183ef5b7"
     "82925f00105f318309a7e9c3ea6967c7801e46c8a58082674c860a37b93eda02"),
    (("all hour make first leader extend hole alien behind guard gospel lava path output census museum "
      "junior mass reopen famous sing advance salt reform"),
     "26e975ec644423f4a4c4f4215ef09b4bd7ef924e85d1d17c4cf3f136c2863cf6"
     "df0a475045652c57eb5fb41513ca2a2d67722b77e954b4b3fc11f7590449191d"),
    ("vessel ladder alter error federal sibling chat ability sun glass valve picture",
     "2aaa9242daafcee6aa9d7269f17d4efe271e1b9a529178d7dc139cd18747090b"
     "f9d60295d0ce74309a78852a9caadf0af48aae1c6253839624076224374bc63f"),
    (("scissors invite lock maple supreme raw rapid void congress muscle digital elegant little brisk hair "
      "mango congress clump"),
     "7b4a10be9d98e6cba265566db7f136718e1398c71cb581e1b2f464cac1ceedf4"
     "f3e274dc270003c670ad8d02c4558b2f8e39edea2775c9e232c7cb798b069e88"),
    (("void come effort suffer camp survey warrior heavy shoot primary clutch crush open amazing screen "
      "patrol group space point ten exist slush involve unfold"),
     "01f5bced59dec48e362f2c45b5de68b9fd6c92c6634f44d6d40aab69056506f0"
     "e35524a518034ddc1192e1dacd32c1ed3eaa3c3b131c88ed8e7e54c49a5d0998"),
]

# SLIP-0021, "Example" (slip-0021.md, d575f2d5)
SLIP21_SEED = bytes.fromhex("c76c4ac4f4e4a00d6b274d5c39c700bb4a7ddc04fbc6f78e85ca75007b5b495f"
                            "74a9043eeb77bdd53aa6fc3a0e31462270316fa04b8c19114c8798706cd02ac8")
SLIP21_KEYS = [
    ([], "dbf12b44133eaab506a740f6565cc117228cbf1dd70635cfa8ddfdc9af734756"),
    ([b"SLIP-0021"], "1d065e3ac1bbe5c7fad32cf2305f7d709dc070d672044a19e610c77cdf33de0d"),
    ([b"SLIP-0021", b"Master encryption key"], "ea163130e35bbafdf5ddee97a17b39cef2be4b4f390180d65b54cf05c6a82fde"),
    ([b"SLIP-0021", b"Authentication key"], "47194e938ab24cc82bfa25f6486ed54bebe79c40ae2a5a32ea6db294d81861a6"),
]

# The known answers of doc/DESIGN.md 8.3 (label LEANSPHINCS, key index 0): BIP39 seed, k = node[32..64), SK.seed,
# P || root. A change in either stage, on either side, shows which stage moved.
KNOWN = {
    "default": dict(
        mnemonic=SPECULOS_MNEMONIC, passphrase="",
        bip39="b11997faff420a331bb4a4ffdc8bdc8ba7c01732a99a30d83dbbebd469666c84"
              "b47d09d3f5f472b3b9384ac634beba2a440ba36ec7661144132f35e206873564",
        k="d088c568499bbbca295bca0a134e22a869edb3c42c6a8aa499d1d3c7727c3548",
        sk_seed="481bb1ac5b775d7494a4286fb430fe5eb0c66933f8a22ae58bf9b76240e5b1bc",
        pk="8c088d8ece09ab03c8188d3189da52702d05e26dce145709c6087c6436f18179daf255a6"),
    "all12": dict(
        mnemonic=ALL12, passphrase="",
        bip39="c76c4ac4f4e4a00d6b274d5c39c700bb4a7ddc04fbc6f78e85ca75007b5b495f"
              "74a9043eeb77bdd53aa6fc3a0e31462270316fa04b8c19114c8798706cd02ac8",
        k="cb8ee882a8e5d7bb16476d1722be37afe6d5c1466746cf3b8f395336a75fbfee",
        sk_seed="cf0aec6c179d48aed1abcaa96f198fdd97ab0a65a93df38fdf28d94145fd0940",
        pk="bf50de867a6fae060c6d79f7322219f6eb7f97445bb9f916989e01a821df32b0963b2786"),
    "default_trezor": dict(
        mnemonic=SPECULOS_MNEMONIC, passphrase="TREZOR",
        bip39="d47553a2c95101d758a95e70b152fe812bd2e85a6446bf5a098fc95d8e8a59c8"
              "7326de495d9fccce1d45d78c8d1635ccb7731cc769e8a02119c04cfd3deaa938",
        k="6d185253e3a91238a34e2546af0a515f723090ef290d9657e80af683a9a8c684",
        sk_seed="376df2e57c595f95e86c49fdcc0c0510dcf5d4213a06cba5772620fb3f4ff18a",
        pk="4ec553fc27f2bbf9b7a6a162a1f5946bd7b613158965da544570a3ff62915046eba43e6a"),
}
# 8.3: the signature by ref.sign of m = 0, 1, ..., 35 under the first column's key, SHA-256
SIG_0_TO_35_SHA256 = "33e0852bf8463bdb0ce85b0c11bcfff6d3b85eaee1ea83aa3f9657595a2b8427"


def test_bip39_published_vectors():
    assert len(BIP39_TREZOR) == 24
    for mnemonic, seed in BIP39_TREZOR:
        assert bip39_seed(mnemonic, "TREZOR").hex() == seed, mnemonic


def test_slip21_published_vector():
    assert bip39_seed(ALL12) == SLIP21_SEED
    for path, key in SLIP21_KEYS:
        node = slip21_master(SLIP21_SEED)
        for label in path:
            node = slip21_child(node, label)
        assert slip21_key(node).hex() == key, path


def _seed_kdf_known_answers_of_unit_tests() -> list[bytes]:
    """The SK.seed of each row of unit-tests/app/test_seed.c's KAT table (WP3's known answer of seed_kdf)."""
    text = (ROOT / "unit-tests" / "app" / "test_seed.c").read_text()
    table = text[text.index("static const kat_t KAT[3]"):]
    table = table[:table.index("};")]
    arrays = [bytes(int(x, 16) for x in re.findall(r"0x([0-9a-f]{2})", a))
              for a in re.findall(r"\{(0x[^{}]*)\}", table)]
    assert len(arrays) == 6 and all(len(a) == 32 for a in arrays)
    return [arrays[1], arrays[3], arrays[5]]       # each row: k, then SK.seed


def test_known_answers_of_both_stages():
    unit = _seed_kdf_known_answers_of_unit_tests()
    for i, (name, kat) in enumerate(KNOWN.items()):
        seed64 = bip39_seed(kat["mnemonic"], kat["passphrase"])
        assert seed64.hex() == kat["bip39"], name
        k = slip21_key(slip21_child(slip21_master(seed64), LABEL))
        assert k.hex() == kat["k"], name
        assert seed_kdf(k).hex() == kat["sk_seed"] == slip21_seed(kat["mnemonic"], passphrase=kat["passphrase"]).hex()
        assert unit[i].hex() == kat["sk_seed"], f"{name}: unit-tests/app's known answer of seed_kdf"
        assert expected_public_key(kat["mnemonic"], kat["passphrase"]).hex() == kat["pk"], name
    import hashlib
    ref = Reference.of(bytes.fromhex(KNOWN["default"]["sk_seed"]))
    assert hashlib.sha256(ref.sign(bytes(range(36)))).hexdigest() == SIG_0_TO_35_SHA256
    # the passphrase changes the key
    assert KNOWN["default"]["pk"] != KNOWN["default_trezor"]["pk"]


@pytest.mark.parametrize("phrase", list(KNOWN))
def test_seed_from_a_recovery_phrase_end_to_end(emu, phrase, report):
    kat = KNOWN[phrase]
    seed = (f"hex:{bip39_seed(kat['mnemonic'], kat['passphrase']).hex()}" if kat["passphrase"]
            else kat["mnemonic"])
    sk_seed = slip21_seed(kat["mnemonic"], passphrase=kat["passphrase"])
    ref = Reference.of(sk_seed)
    assert ref.public_key.hex() == kat["pk"]
    with emu.start(seed=seed) as e:
        assert e.client.key_info().state == KeyState.NONE
        sw, pk, ticks = generate_key_on_screen(e)
        assert sw == Errors.SWO_SUCCESS
        assert pk == ref.public_key, f"device {pk.hex()}, host {ref.public_key.hex()}"
        r = e.client.get_public_key()
        assert (r.status, r.data) == (Errors.SWO_SUCCESS, ref.public_key)
        back_home(e)
        tx = case_tx("whole_and_tiny")
        out = sign_tx(e, tx.serialize(), ref)
        check_signed(out, tx.serialize(), ref)
        report(f"key generation {ticks} ticks after the consent; P || root {pk.hex()}")
