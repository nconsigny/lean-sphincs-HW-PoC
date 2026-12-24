//! A user operation of ERC-4337 (EntryPoint v0.9) for a lean-account: what the host sends, the hash the
//! EntryPoint computes, and the screens (doc/HYBRID.md).
//!
//! The call data is decoded strictly: one encoding for each list of calls, so that the screens determine the
//! bytes that are hashed. What the app cannot show in full is refused.

use crate::{Fields, INVALID};
use core::fmt::{self, Write};

/// The most the host can send for one operation.
pub const MAX_OP: usize = 2048;
/// The calls of one batch that the review can show.
pub const MAX_CALLS: usize = 4;
/// EntryPoint v0.9.
pub const ENTRY_POINT: [u8; 20] = [
    0x43, 0x37, 0x09, 0x00, 0x9B, 0x83, 0x30, 0xFD, 0xa3, 0x23, 0x11, 0xDF, 0x1C, 0x2A, 0xFA, 0x40, 0x2e, 0xD8,
    0xD0, 0x09,
];
const FIXED: usize = 1 + 8 + 20 + 20 + 4 * 32;
const EXECUTE: [u8; 4] = [0xe9, 0xae, 0x5c, 0x53]; // execute(bytes32,bytes), ERC-7821
const TRANSFER: [u8; 4] = [0xa9, 0x05, 0x9c, 0xbb]; // transfer(address,uint256), ERC-20
const PAYMASTER_SIG_MAGIC: [u8; 8] = [0x22, 0xe3, 0x25, 0xa2, 0x97, 0x43, 0x96, 0x56];

/// Keccak-256, a piece at a time.
#[derive(Default)]
pub struct Keccak {
    a: [u64; 25],
    at: usize, // bytes of the current block
}
impl Keccak {
    pub fn update(&mut self, bytes: &[u8]) {
        for byte in bytes {
            if let Some(lane) = self.a.get_mut(self.at / 8) {
                *lane ^= u64::from(*byte) << (8 * (self.at % 8));
            }
            self.at += 1;
            if self.at == 136 {
                self.a = crate::seed::keccak_f(self.a);
                self.at = 0;
            }
        }
    }
    pub fn finish(self) -> [u8; 32] {
        // The padding of the original Keccak: 0x01, zeros, 0x80 on the last byte of the block.
        let a = self.pad(0x01);
        let mut out = [0u8; 32];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = (a[i / 8] >> (8 * (i % 8))) as u8;
        }
        out
    }

    /// The first 40 bytes of SHAKE256 of what was absorbed (FIPS 202: the same sponge, padded with 0x1F).
    pub fn finish_shake256_40(self) -> [u8; 40] {
        let a = self.pad(0x1f);
        let mut out = [0u8; 40];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = (a[i / 8] >> (8 * (i % 8))) as u8;
        }
        out
    }

    fn pad(mut self, first: u64) -> [u64; 25] {
        if let Some(lane) = self.a.get_mut(self.at / 8) {
            *lane ^= first << (8 * (self.at % 8));
        }
        self.a[16] ^= 0x80u64 << 56;
        crate::seed::keccak_f(self.a)
    }
}

/// Keccak-256 of the parts, one after the other.
pub fn keccak256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Keccak::default();
    for part in parts {
        h.update(part);
    }
    h.finish()
}

/// The fields of an operation, borrowed from the bytes the host sent.
pub struct UserOp<'a> {
    pub chain_id: u64,
    pub entry_point: &'a [u8; 20],
    pub sender: &'a [u8; 20],
    pub nonce: &'a [u8; 32],
    pub gas_limits: &'a [u8; 32],
    pub pre_verification_gas: &'a [u8; 32],
    pub gas_fees: &'a [u8; 32],
    pub init_code: &'a [u8],
    pub call_data: &'a [u8],
    pub paymaster: &'a [u8],
}

fn take<'a, const N: usize>(rest: &mut &'a [u8]) -> Option<&'a [u8; N]> {
    let (head, tail) = rest.split_first_chunk::<N>()?;
    *rest = tail;
    Some(head)
}

fn take_bytes<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = usize::from(u16::from_be_bytes(*take::<2>(rest)?));
    let (head, tail) = rest.split_at_checked(len)?;
    *rest = tail;
    Some(head)
}

impl<'a> UserOp<'a> {
    /// The operation in `raw`: version 1, the chain ID (8 bytes), the EntryPoint, the sender, the nonce, the
    /// account gas limits, the pre-verification gas, the gas fees, then initCode, callData and
    /// paymasterAndData, each after its length on 2 bytes; nothing after.
    pub fn parse(raw: &'a [u8]) -> Option<Self> {
        let (op, rest) = Self::parse_prefix(raw, 1)?;
        rest.is_empty().then_some(op)
    }

    /// The same after the byte `kind`, and what follows the operation.
    pub fn parse_prefix(raw: &'a [u8], kind: u8) -> Option<(Self, &'a [u8])> {
        if raw.len() > MAX_OP || raw.len() < FIXED {
            return None;
        }
        let mut rest = raw;
        if take::<1>(&mut rest)? != &[kind] {
            return None;
        }
        let op = UserOp {
            chain_id: u64::from_be_bytes(*take::<8>(&mut rest)?),
            entry_point: take(&mut rest)?,
            sender: take(&mut rest)?,
            nonce: take(&mut rest)?,
            gas_limits: take(&mut rest)?,
            pre_verification_gas: take(&mut rest)?,
            gas_fees: take(&mut rest)?,
            init_code: take_bytes(&mut rest)?,
            call_data: take_bytes(&mut rest)?,
            paymaster: take_bytes(&mut rest)?,
        };
        Some((op, rest))
    }

    /// `userOpHash` as EntryPoint v0.9 computes it (EIP-712, domain "ERC4337" version "1").
    pub fn hash(&self) -> [u8; 32] {
        self.hash_with(&keccak256(&[self.init_code]))
    }

    /// The same with `init_hash` in the place of the hash of `initCode`: for an account that is an EOA with an
    /// EIP-7702 delegation, the EntryPoint hashes the delegate and what follows the marker.
    pub fn hash_with(&self, init_hash: &[u8; 32]) -> [u8; 32] {
        let zeros = [0u8; 24];
        let domain = keccak256(&[
            &keccak256(&[b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"]),
            &keccak256(&[b"ERC4337"]),
            &keccak256(&[b"1"]),
            &zeros,
            &self.chain_id.to_be_bytes(),
            &zeros[..12],
            self.entry_point,
        ]);
        let op = keccak256(&[
            &keccak256(&[
                b"PackedUserOperation(address sender,uint256 nonce,bytes initCode,bytes callData,",
                b"bytes32 accountGasLimits,uint256 preVerificationGas,bytes32 gasFees,bytes paymasterAndData)",
            ]),
            &zeros[..12],
            self.sender,
            self.nonce,
            init_hash,
            &keccak256(&[self.call_data]),
            self.gas_limits,
            self.pre_verification_gas,
            self.gas_fees,
            &keccak256(&[self.paymaster]),
        ]);
        keccak256(&[&[0x19, 0x01], &domain, &op])
    }
}

/// A 32-byte word that is a number below 2^96: wei amounts and gas figures that the screens can show.
fn small(word: &[u8; 32]) -> Option<u128> {
    let (high, low) = word.split_first_chunk::<20>()?;
    let low: &[u8; 12] = low.try_into().ok()?;
    if high != &[0u8; 20] {
        return None;
    }
    let mut wide = [0u8; 16];
    wide.get_mut(4..)?.copy_from_slice(low);
    Some(u128::from_be_bytes(wide))
}

/// The two 128-bit halves of a packed word.
fn halves(word: &[u8; 32]) -> Option<(u128, u128)> {
    let (high, low) = word.split_first_chunk::<16>()?;
    Some((u128::from_be_bytes(*high), u128::from_be_bytes(low.try_into().ok()?)))
}

/// A word that is an address: 12 zero bytes, then the address.
fn address(word: &[u8; 32]) -> Option<&[u8; 20]> {
    let (high, low) = word.split_first_chunk::<12>()?;
    (high == &[0u8; 12]).then_some(())?;
    low.try_into().ok()
}

fn word_at(data: &[u8], at: usize) -> Option<&[u8; 32]> {
    data.get(at..)?.first_chunk()
}

/// A word that is a length or an offset.
fn size_at(data: &[u8], at: usize) -> Option<usize> {
    usize::try_from(small(word_at(data, at)?)?).ok()
}

fn padded(len: usize) -> Option<usize> {
    len.checked_add(31).map(|n| n / 32 * 32)
}

/// One call of a batch.
pub struct Call<'a> {
    pub target: &'a [u8; 20],
    pub value: u128,
    pub data: &'a [u8],
}

/// The calls of `execute(bytes32 mode, bytes executionData)` in the atomic batch mode, where executionData is
/// `abi.encode((address,uint256,bytes)[])` in the one layout a standard encoder writes: every offset where it
/// is expected, every padding byte zero, nothing after. Anything else is not decoded.
pub fn calls<'a>(call_data: &'a [u8], out: &mut [Option<Call<'a>>; MAX_CALLS]) -> Option<usize> {
    let args = call_data.strip_prefix(&EXECUTE)?;
    let mode = word_at(args, 0)?;
    if mode.first() != Some(&1) || mode.get(1..)?.iter().any(|b| *b != 0) || size_at(args, 32)? != 64 {
        return None;
    }
    let len = size_at(args, 64)?;
    let body = args.get(96..)?;
    if body.len() != padded(len)? || body.get(len..)?.iter().any(|b| *b != 0) {
        return None;
    }
    let execution = body.get(..len)?;
    if size_at(execution, 0)? != 32 {
        return None;
    }
    let count = size_at(execution, 32)?;
    if count == 0 || count > MAX_CALLS {
        return None;
    }
    let array = execution.get(64..)?;
    let mut next = count.checked_mul(32)?; // where the next item must start, from the start of the offsets
    for (i, slot) in out.iter_mut().enumerate().take(count) {
        if size_at(array, i.checked_mul(32)?)? != next {
            return None;
        }
        let item = array.get(next..)?;
        let target = address(word_at(item, 0)?)?;
        let value = small(word_at(item, 32)?)?;
        if size_at(item, 64)? != 96 {
            return None;
        }
        let data_len = size_at(item, 96)?;
        let data_pad = padded(data_len)?;
        let data = item.get(128..)?.get(..data_pad)?;
        if data.get(data_len..)?.iter().any(|b| *b != 0) {
            return None;
        }
        *slot = Some(Call {
            target,
            value,
            data: data.get(..data_len)?,
        });
        next = next.checked_add(128)?.checked_add(data_pad)?;
    }
    (next == array.len()).then_some(count)
}

/// The text of a label buffer.
fn text(label: &crate::Text<16>) -> Result<&str, fmt::Error> {
    let end = label.0.iter().position(|b| *b == 0).ok_or(fmt::Error)?;
    core::str::from_utf8(label.0.get(..end).ok_or(fmt::Error)?).map_err(|_| fmt::Error)
}

fn hex<W: Write>(out: &mut W, bytes: &[u8]) -> fmt::Result {
    out.write_str("0x")?;
    for b in bytes {
        write!(out, "{b:02x}")?;
    }
    Ok(())
}

/// An amount of wei in ETH: 18 decimals, no trailing zero.
fn ether<W: Write>(out: &mut W, wei: u128) -> fmt::Result {
    const UNIT: u128 = 1_000_000_000_000_000_000;
    let mut frac = wei % UNIT;
    write!(out, "{}", wei / UNIT)?;
    if frac != 0 {
        let mut width = 18;
        while frac.is_multiple_of(10) {
            frac /= 10;
            width -= 1;
        }
        write!(out, ".{frac:0width$}")?;
    }
    out.write_str(" ETH")
}

// ---- signer lists ----

/// The two verifiers of lean-account's default lists (`DefaultVerifiers.sol` at c7b41de).
pub const ECDSA_VERIFIER: [u8; 20] = [
    0xA4, 0xD8, 0xb5, 0xE9, 0x51, 0x8A, 0xa5, 0x96, 0x9b, 0x71, 0x3b, 0xc2, 0xd2, 0xF6, 0x1a, 0xFA, 0x72, 0x85,
    0x7C, 0x7c,
];
pub const LEAN_SPHINCS_VERIFIER: [u8; 20] = [
    0x8B, 0x65, 0xd1, 0x54, 0xC1, 0x8d, 0x2C, 0x7c, 0x66, 0x57, 0xD9, 0x6a, 0xD4, 0x02, 0xAE, 0xB2, 0xf4, 0xF7,
    0x90, 0x91,
];
/// The signers of one list that the review can show.
pub const MAX_SIGNERS: usize = 4;

#[derive(Clone, Copy)]
pub struct Signer<'a> {
    pub verifier: &'a [u8; 20],
    pub key: &'a [u8],
}
pub type Signers<'a> = [Option<Signer<'a>>; MAX_SIGNERS];

/// The device's own keys: the leanSPHINCS public key, and the ECDSA owner address when the account has both
/// signers. They say which signatures an approval gives, and they are the initial signers of the account the
/// device installs.
pub struct Keys<'a> {
    /// The ECDSA owner address when the approval also signs with that key (an account of both signers).
    pub owner: Option<&'a [u8; 20]>,
    /// The device's ECDSA owner address, whichever signers the account has: to tell its own key in a list.
    pub device_owner: &'a [u8; 20],
    pub public_key: &'a [u8],
}

/// Where encoded bytes go: into a hash, or against the bytes they must equal.
trait Sink {
    fn put(&mut self, bytes: &[u8]);
}
impl Sink for Keccak {
    fn put(&mut self, bytes: &[u8]) {
        self.update(bytes);
    }
}
/// Compares what is encoded with `rest`, from its start.
struct Same<'a> {
    rest: &'a [u8],
    ok: bool,
}
impl Sink for Same<'_> {
    fn put(&mut self, bytes: &[u8]) {
        match self.rest.strip_prefix(bytes) {
            Some(rest) => self.rest = rest,
            None => self.ok = false,
        }
    }
}

fn put_size(out: &mut impl Sink, n: usize) {
    out.put(&[0u8; 24]);
    out.put(&(n as u64).to_be_bytes());
}

fn put_address(out: &mut impl Sink, a: &[u8; 20]) {
    out.put(&[0u8; 12]);
    out.put(a);
}

fn put_bytes(out: &mut impl Sink, b: &[u8]) {
    put_size(out, b.len());
    out.put(b);
    out.put(&[0u8; 32][..(32 - b.len() % 32) % 32]);
}

fn list<'s, 'a>(signers: &'s Signers<'a>) -> impl Iterator<Item = &'s Signer<'a>> {
    signers.iter().flatten()
}

/// `abi.encode` of a `Signer[]` without its leading offset: the length, the offsets, each `(address, bytes)`.
fn put_signers(out: &mut impl Sink, signers: &Signers) -> Option<usize> {
    let count = list(signers).count();
    put_size(out, count);
    let mut offset = count.checked_mul(32)?;
    let mut total = 32usize.checked_add(offset)?;
    for s in list(signers) {
        put_size(out, offset);
        let item = 96usize.checked_add(padded(s.key.len())?)?;
        offset = offset.checked_add(item)?;
        total = total.checked_add(item)?;
    }
    for s in list(signers) {
        put_address(out, s.verifier);
        put_size(out, 64);
        put_bytes(out, s.key);
    }
    Some(total)
}

/// A list as the host sends it: the count, then each verifier, the key's length on one byte, the key.
fn take_signers<'a>(rest: &mut &'a [u8]) -> Option<Signers<'a>> {
    let count = usize::from(take::<1>(rest)?[0]);
    if count == 0 || count > MAX_SIGNERS {
        return None;
    }
    let mut out: Signers = [None; MAX_SIGNERS];
    for slot in out.iter_mut().take(count) {
        let verifier = take::<20>(rest)?;
        let len = usize::from(take::<1>(rest)?[0]);
        let (key, tail) = rest.split_at_checked(len)?;
        *rest = tail;
        *slot = Some(Signer { verifier, key });
    }
    Some(out)
}

/// A `Signer[]` at the start of `data`, ABI-encoded without its leading offset, and the bytes it takes. Read
/// leniently here; the callers encode it again and require the same bytes.
fn abi_signers(data: &[u8]) -> Option<(Signers<'_>, usize)> {
    let count = size_at(data, 0)?;
    if count == 0 || count > MAX_SIGNERS {
        return None;
    }
    let body = data.get(32..)?;
    let mut out: Signers = [None; MAX_SIGNERS];
    let mut end = 0usize;
    for (i, slot) in out.iter_mut().enumerate().take(count) {
        let at = size_at(body, i.checked_mul(32)?)?;
        let item = body.get(at..)?;
        let verifier = address(word_at(item, 0)?)?;
        let len = size_at(item, 64)?;
        let key = item.get(96..)?.get(..len)?;
        *slot = Some(Signer { verifier, key });
        end = end.max(at.checked_add(96)?.checked_add(padded(len)?)?);
    }
    Some((out, 32usize.checked_add(end)?))
}

/// The hash a lean-account's typed data uses for a list: Keccak of the `Signer` struct hashes.
fn hash_signers(signers: &Signers) -> [u8; 32] {
    let type_hash = keccak256(&[b"Signer(address verifier,bytes key)"]);
    let mut h = Keccak::default();
    for s in list(signers) {
        h.update(&keccak256(&[&type_hash, &[0u8; 12], s.verifier, &keccak256(&[s.key])]));
    }
    h.finish()
}

/// EIP-712: the digest of `struct_hash` under the domain (name, version "1", chain, contract).
fn typed(name: &[u8], chain_id: u64, contract: &[u8; 20], struct_hash: &[u8; 32]) -> [u8; 32] {
    let domain = keccak256(&[
        &keccak256(&[b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"]),
        &keccak256(&[name]),
        &keccak256(&[b"1"]),
        &[0u8; 24],
        &chain_id.to_be_bytes(),
        &[0u8; 12],
        contract,
    ]);
    keccak256(&[&[0x19, 0x01], &domain, struct_hash])
}

// ---- the account's own calls ----

const MIGRATE: [u8; 4] = [0xc3, 0xfb, 0xb6, 0xfd]; // migrate(address,bytes)
const INITIALIZE_SPONSORED: [u8; 4] = [0xde, 0x10, 0xcf, 0xd6]; // initializeSponsored4337((address,bytes)[],bytes)
const SET_SIGNERS: [u8; 4] = [0xd6, 0x1d, 0x75, 0x5f]; // setSigners4337((address,bytes)[],bytes[])
const SET_SIGNERS_AND_MIGRATE: [u8; 4] = [0x9f, 0x20, 0xf0, 0xbc]; // setSignersAndMigrate4337(..,..,address,bytes)

/// A change of the account itself: other signers, other wallet code, or both.
#[derive(Default)]
pub struct Change<'a> {
    pub signers: Option<Signers<'a>>,
    pub code: Option<&'a [u8; 20]>,
}

/// `abi.encode(next, proofs)` with no proof (they are proved beforehand, `proveSigners4337`), at the start of
/// `data` and filling it: the list, or nothing if these are not exactly those bytes.
fn next_and_no_proofs(data: &[u8]) -> Option<Signers<'_>> {
    let (signers, len) = abi_signers(data.get(64..)?)?;
    let mut same = Same { rest: data, ok: true };
    put_size(&mut same, 64);
    put_size(&mut same, 64usize.checked_add(len)?);
    put_signers(&mut same, &signers)?;
    put_size(&mut same, 0);
    (same.ok && same.rest.is_empty()).then_some(signers)
}

impl<'a> Change<'a> {
    /// `setSigners4337(next, [])`: a call of the account to itself inside a batch.
    fn set_signers(data: &'a [u8]) -> Option<Self> {
        Some(Change {
            signers: Some(next_and_no_proofs(data.strip_prefix(&SET_SIGNERS)?)?),
            code: None,
        })
    }

    /// The whole call data of an operation that is `migrate(target, "")` or
    /// `setSignersAndMigrate4337(next, [], target, "")`.
    fn top_level(call_data: &'a [u8]) -> Option<Self> {
        if let Some(args) = call_data.strip_prefix(&MIGRATE) {
            let code = address(word_at(args, 0)?)?;
            let mut same = Same { rest: args, ok: true };
            put_address(&mut same, code);
            put_size(&mut same, 64);
            put_size(&mut same, 0);
            return (same.ok && same.rest.is_empty()).then_some(Change { signers: None, code: Some(code) });
        }
        let args = call_data.strip_prefix(&SET_SIGNERS_AND_MIGRATE)?;
        let code = address(word_at(args, 64)?)?;
        let (signers, len) = abi_signers(args.get(128..)?)?;
        let mut same = Same { rest: args, ok: true };
        put_size(&mut same, 128);
        put_size(&mut same, 128usize.checked_add(len)?);
        put_address(&mut same, code);
        put_size(&mut same, 160usize.checked_add(len)?);
        put_signers(&mut same, &signers)?;
        put_size(&mut same, 0);
        put_size(&mut same, 0);
        (same.ok && same.rest.is_empty()).then_some(Change { signers: Some(signers), code: Some(code) })
    }

    /// The update of a validation update: the new code (20 bytes, zero for none), then, for other signers,
    /// `abi.encode(next, [])`.
    fn update(bytes: &'a [u8]) -> Option<Self> {
        let (code, rest) = bytes.split_first_chunk::<20>()?;
        let code = (code != &[0u8; 20]).then_some(code);
        let signers = if rest.is_empty() { None } else { Some(next_and_no_proofs(rest)?) };
        (code.is_some() || signers.is_some()).then_some(Change { signers, code })
    }
}

/// Seconds since 1970 as a date and time, UTC: "2033-05-18 03:33 UTC".
fn date<W: Write>(out: &mut W, seconds: u64) -> fmt::Result {
    let days = seconds / 86_400;
    let (h, m) = (seconds % 86_400 / 3600, seconds % 3600 / 60);
    // The civil date of a day number (Howard Hinnant's algorithm), for days since 1970-01-01.
    let z = days.checked_add(719_468).ok_or(fmt::Error)?;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    write!(out, "{year:04}-{month:02}-{day:02} {h:02}:{m:02} UTC")
}

/// The number of screens and the 40-byte message leanSPHINCS signs (ECDSA signs its first 32 bytes).
type Shown = Result<(u8, [u8; 40]), fmt::Error>;

impl Fields {
    fn pair(&mut self, at: &mut usize, label: &str) -> Result<&mut crate::Text<44>, fmt::Error> {
        self.labels.get_mut(*at).ok_or(fmt::Error)?.write_str(label)?;
        let value = self.values.get_mut(*at).ok_or(fmt::Error)?;
        *at += 1;
        Ok(value)
    }

    /// A whole list of signers, as the account has it afterwards: first how many and of which kind ("1: PQ",
    /// "2: ECDSA + PQ"), then each one. A key of the device is named as such; another ECDSA key is shown as
    /// its address and another leanSPHINCS key (one key of 40 bytes) in its two halves. Only the two default
    /// verifiers, with keys of their sizes: another verifier is refused.
    fn show_signers(&mut self, at: &mut usize, signers: &Signers, keys: &Keys) -> fmt::Result {
        let pq = |s: &Signer| s.verifier == &LEAN_SPHINCS_VERIFIER && s.key.len() == 40;
        let ecdsa = |s: &Signer| s.verifier == &ECDSA_VERIFIER && s.key.len() == 20;
        let summary = self.pair(at, "Signers after")?;
        write!(summary, "{}: ", list(signers).count())?;
        for (i, s) in list(signers).enumerate() {
            if i > 0 {
                summary.write_str(" + ")?;
            }
            summary.write_str(if pq(s) {
                "PQ"
            } else if ecdsa(s) {
                "ECDSA"
            } else {
                return Err(fmt::Error);
            })?;
        }
        for (i, s) in list(signers).enumerate() {
            let n = i + 1;
            let mut label = crate::Text([0u8; 16]);
            if pq(s) && s.key == keys.public_key {
                write!(label, "Signer {n}")?;
                self.pair(at, text(&label)?)?.write_str("PQ, this device's key")?;
            } else if ecdsa(s) && s.key == keys.device_owner {
                write!(label, "Signer {n}")?;
                self.pair(at, text(&label)?)?.write_str("ECDSA, this device's key")?;
            } else if ecdsa(s) {
                write!(label, "Signer {n} ECDSA")?;
                hex(self.pair(at, text(&label)?)?, s.key)?;
            } else {
                let (seed, root) = s.key.split_at_checked(20).ok_or(fmt::Error)?;
                write!(label, "Signer {n} PQ 1/2")?;
                hex(self.pair(at, text(&label)?)?, seed)?;
                label = crate::Text([0u8; 16]);
                write!(label, "Signer {n} PQ 2/2")?;
                hex(self.pair(at, text(&label)?)?, root)?;
            }
        }
        Ok(())
    }

    fn show_change(&mut self, at: &mut usize, change: &Change, keys: &Keys) -> fmt::Result {
        self.pair(at, "Account change")?.write_str(match (&change.signers, &change.code) {
            (Some(_), Some(_)) => "New signers and code",
            (Some(_), None) => "New signers",
            (None, Some(_)) => "New wallet code",
            (None, None) => return Err(fmt::Error),
        })?;
        if let Some(signers) = &change.signers {
            self.show_signers(at, signers, keys)?;
        }
        if let Some(code) = change.code {
            hex(self.pair(at, "New code")?, code)?;
        }
        Ok(())
    }

    fn signed_by(&mut self, at: &mut usize, keys: &Keys) -> fmt::Result {
        self.pair(at, "Signed by")?.write_str(if keys.owner.is_some() {
            "ECDSA + leanSPHINCS"
        } else {
            "leanSPHINCS"
        })
    }

    /// The screens of the operation's fields: what it does, what it can cost, where, and its nonce.
    fn show_op(&mut self, at: &mut usize, op: &UserOp, may_be_empty: bool, keys: &Keys) -> fmt::Result {
        self.show_op_of(at, op, may_be_empty, true, keys)
    }

    /// `deploys`: an `initCode` that is not empty creates the account (not so for a delegated EOA).
    fn show_op_of(
        &mut self,
        at: &mut usize,
        op: &UserOp,
        may_be_empty: bool,
        deploys: bool,
        keys: &Keys,
    ) -> fmt::Result {
        if op.entry_point != &ENTRY_POINT {
            return Err(fmt::Error);
        }
        hex(self.pair(at, "Account")?, op.sender)?;
        let mut batch: [Option<Call>; MAX_CALLS] = [const { None }; MAX_CALLS];
        if op.call_data.is_empty() && may_be_empty {
            self.pair(at, "Call")?.write_str("None")?;
        } else if let Some(change) = Change::top_level(op.call_data) {
            self.show_change(at, &change, keys)?;
        } else {
            let count = calls(op.call_data, &mut batch).ok_or(fmt::Error)?;
            for call in batch.iter().take(count) {
                let call = call.as_ref().ok_or(fmt::Error)?;
                let own = call.target == op.sender || call.target == &[0u8; 20];
                if call.data.is_empty() {
                    ether(self.pair(at, "Send")?, call.value)?;
                    hex(self.pair(at, "To")?, call.target)?;
                } else if own {
                    // A call of the account to itself: only a change of its signers, and never with ETH.
                    if call.value != 0 {
                        return Err(fmt::Error);
                    }
                    self.show_change(at, &Change::set_signers(call.data).ok_or(fmt::Error)?, keys)?;
                } else {
                    // transfer(address to, uint256 amount) of a token, with no ETH: the amount in the token's
                    // smallest unit (the app knows no token's decimals).
                    let args = call.data.strip_prefix(&TRANSFER).ok_or(fmt::Error)?;
                    if args.len() != 64 || call.value != 0 {
                        return Err(fmt::Error);
                    }
                    let to = address(word_at(args, 0).ok_or(fmt::Error)?).ok_or(fmt::Error)?;
                    let amount = small(word_at(args, 32).ok_or(fmt::Error)?).ok_or(fmt::Error)?;
                    hex(self.pair(at, "Token")?, call.target)?;
                    write!(self.pair(at, "Units")?, "{amount}")?;
                    hex(self.pair(at, "To")?, to)?;
                }
            }
        }
        // The most the operation can cost: every gas limit at the maximum fee.
        let (verification, call_gas) = halves(op.gas_limits).ok_or(fmt::Error)?;
        let (_priority, max_fee) = halves(op.gas_fees).ok_or(fmt::Error)?;
        let mut gas = small(op.pre_verification_gas)
            .and_then(|g| g.checked_add(verification))
            .and_then(|g| g.checked_add(call_gas))
            .ok_or(fmt::Error)?;
        if !op.paymaster.is_empty() {
            // paymaster (20) | its verification gas (16) | its post-operation gas (16) | its data
            let head: &[u8; 52] = op.paymaster.first_chunk().ok_or(fmt::Error)?;
            if op.paymaster.ends_with(&PAYMASTER_SIG_MAGIC) {
                return Err(fmt::Error);
            }
            for part in [head.get(20..36), head.get(36..52)] {
                let part: [u8; 16] = part.and_then(|p| p.try_into().ok()).ok_or(fmt::Error)?;
                gas = gas.checked_add(u128::from_be_bytes(part)).ok_or(fmt::Error)?;
            }
        }
        let fees = gas.checked_mul(max_fee).filter(|f| *f < 1 << 96).ok_or(fmt::Error)?;
        ether(self.pair(at, "Max fees")?, fees)?;
        write!(self.pair(at, "Chain ID")?, "{}", op.chain_id)?;
        // The nonce: a 192-bit key, which a lean-account leaves at zero, and the sequence number.
        let (key, sequence) = op.nonce.split_first_chunk::<24>().ok_or(fmt::Error)?;
        if key != &[0u8; 24] {
            return Err(fmt::Error);
        }
        let sequence: [u8; 8] = sequence.try_into().map_err(|_| fmt::Error)?;
        write!(self.pair(at, "Nonce")?, "{}", u64::from_be_bytes(sequence))?;
        if !op.init_code.is_empty() && deploys {
            self.pair(at, "Deploys")?.write_str("New account")?;
        }
        if let Some(paymaster) = op.paymaster.first_chunk::<20>() {
            hex(self.pair(at, "Paymaster")?, paymaster)?;
        }
        Ok(())
    }

    /// Fills the screens for `raw` and gives their number and the 40-byte message to sign. The first byte says
    /// what `raw` is:
    ///
    /// (For 1 to 5 and 7 the message is the 32-byte digest and eight zero bytes.)
    ///
    /// 1. a user operation: `userOpHash`;
    /// 2. the installation of a wallet on the account of the device's own keys: the `Migrate` digest;
    /// 3. the proof of possession of a list of signers: the `SetSigners` digest;
    /// 4. a user operation with a validation update: the `ValidationUpdate` digest;
    /// 5. a message of an application (ERC-1271), of which only the hash is known: the `AccountMessage` digest;
    /// 6. a frame transaction (EIP-8141, the draft of pull request 12932): its 40-byte signature hash, which
    ///    leanSPHINCS signs whole and ECDSA by its first 32 bytes;
    /// 7. a user operation of an EOA with an EIP-7702 delegation: `userOpHash`, with the delegate in the place
    ///    of the marker.
    ///
    /// What the review cannot show in full is refused, and leaves no text.
    pub fn request(&mut self, raw: &[u8], keys: &Keys) -> Result<(u8, [u8; 40]), u16> {
        self.clear();
        let shown = match raw.first() {
            Some(1) => self.format_user_op(raw, keys),
            Some(2) => self.format_install(raw, keys),
            Some(3) => self.format_prove(raw, keys),
            Some(4) => self.format_update(raw, keys),
            Some(5) => self.format_message(raw, keys),
            Some(6) => self.format_frame_tx(raw, keys),
            Some(7) => self.format_delegated(raw, keys),
            _ => Err(fmt::Error),
        };
        shown.map_err(|_| {
            self.clear();
            INVALID
        })
    }

    /// The last screen, and the message of a 32-byte digest: the digest and eight zero bytes.
    fn done(&mut self, at: usize, keys: &Keys, digest: [u8; 32]) -> Shown {
        let mut message = [0u8; 40];
        message.get_mut(..32).ok_or(fmt::Error)?.copy_from_slice(&digest);
        self.done_with(at, keys, message)
    }

    fn done_with(&mut self, mut at: usize, keys: &Keys, message: [u8; 40]) -> Shown {
        self.signed_by(&mut at, keys)?;
        Ok((u8::try_from(at).map_err(|_| fmt::Error)?, message))
    }

    fn format_user_op(&mut self, raw: &[u8], keys: &Keys) -> Shown {
        let op = UserOp::parse(raw).ok_or(fmt::Error)?;
        if op.init_code.starts_with(&[0x77, 0x02]) {
            return Err(fmt::Error);
        }
        let mut at = 0usize;
        self.show_op(&mut at, &op, false, keys)?;
        self.done(at, keys, op.hash())
    }

    /// 02 | chain ID (8) | factory (20) | the proxy's init code hash (32) | the account's index (32) |
    /// bootloader (20) | the wallet code to install (20) | deadline (8, seconds). No setup data.
    ///
    /// The account is not sent: it is the CREATE2 address the factory gives the device's own keys at that
    /// index, so the digest is of that account and of no other.
    fn format_install(&mut self, raw: &[u8], keys: &Keys) -> Shown {
        let mut rest = raw.get(1..).ok_or(fmt::Error)?;
        let mut take_all = || -> Option<_> {
            Some((
                u64::from_be_bytes(*take::<8>(&mut rest)?),
                take::<20>(&mut rest)?,
                take::<32>(&mut rest)?,
                take::<32>(&mut rest)?,
                take::<20>(&mut rest)?,
                take::<20>(&mut rest)?,
                u64::from_be_bytes(*take::<8>(&mut rest)?),
            ))
        };
        let (chain_id, factory, proxy_hash, index, bootloader, code, deadline) = take_all().ok_or(fmt::Error)?;
        if !rest.is_empty() {
            return Err(fmt::Error);
        }
        let index_shown = small(index).and_then(|i| u64::try_from(i).ok()).ok_or(fmt::Error)?;
        // The initial signers: the device's keys under the default verifiers.
        let mut initial: Signers = [None; MAX_SIGNERS];
        let mut slots = initial.iter_mut();
        if let Some(owner) = keys.owner {
            *slots.next().ok_or(fmt::Error)? = Some(Signer { verifier: &ECDSA_VERIFIER, key: owner });
        }
        *slots.next().ok_or(fmt::Error)? = Some(Signer { verifier: &LEAN_SPHINCS_VERIFIER, key: keys.public_key });
        // salt = keccak256(abi.encode(initial, index)); account = keccak256(ff | factory | salt | hash)[12..]
        let mut salt = Keccak::default();
        put_size(&mut salt, 64);
        salt.update(index);
        put_signers(&mut salt, &initial).ok_or(fmt::Error)?;
        let created = keccak256(&[&[0xff], factory, &salt.finish(), proxy_hash]);
        let account: &[u8; 20] = created.last_chunk().ok_or(fmt::Error)?;
        let message = keccak256(&[
            &keccak256(&[b"Migrate(address bootloader,address implementation,bytes initData,uint256 deadline)"]),
            &[0u8; 12],
            bootloader,
            &[0u8; 12],
            code,
            &keccak256(&[]),
            &[0u8; 24],
            &deadline.to_be_bytes(),
        ]);
        let mut at = 0usize;
        self.pair(&mut at, "Action")?.write_str("Install wallet code")?;
        hex(self.pair(&mut at, "Your account")?, account)?;
        write!(self.pair(&mut at, "Account index")?, "{index_shown}")?;
        hex(self.pair(&mut at, "Wallet code")?, code)?;
        date(self.pair(&mut at, "Valid until")?, deadline)?;
        write!(self.pair(&mut at, "Chain ID")?, "{chain_id}")?;
        self.done(at, keys, typed(b"Bootloader", chain_id, account, &message))
    }

    /// 03 | chain ID (8) | account (20) | the list (count, then verifier, key length, key).
    fn format_prove(&mut self, raw: &[u8], keys: &Keys) -> Shown {
        let mut rest = raw.get(1..).ok_or(fmt::Error)?;
        let chain_id = u64::from_be_bytes(*take::<8>(&mut rest).ok_or(fmt::Error)?);
        let account = take::<20>(&mut rest).ok_or(fmt::Error)?;
        let signers = take_signers(&mut rest).ok_or(fmt::Error)?;
        if !rest.is_empty() {
            return Err(fmt::Error);
        }
        let mut at = 0usize;
        self.pair(&mut at, "Action")?.write_str("Prove a signer list")?;
        hex(self.pair(&mut at, "Account")?, account)?;
        self.show_signers(&mut at, &signers, keys)?;
        write!(self.pair(&mut at, "Chain ID")?, "{chain_id}")?;
        let message = keccak256(&[
            &keccak256(&[b"SetSigners(Signer[] signers)Signer(address verifier,bytes key)"]),
            &hash_signers(&signers),
        ]);
        self.done(at, keys, typed(b"LeanAccount", chain_id, account, &message))
    }

    /// 04 | the operation as in 01 | the wallet code in use (20) | the account's update nonce (8) | its current
    /// signers (as in 03) | the update, after its length on 2 bytes.
    fn format_update(&mut self, raw: &[u8], keys: &Keys) -> Shown {
        let (op, mut rest) = UserOp::parse_prefix(raw, 4).ok_or(fmt::Error)?;
        if op.init_code.starts_with(&[0x77, 0x02]) {
            return Err(fmt::Error);
        }
        let source = take::<20>(&mut rest).ok_or(fmt::Error)?;
        let nonce = take::<8>(&mut rest).ok_or(fmt::Error)?;
        let current = take_signers(&mut rest).ok_or(fmt::Error)?;
        let update = take_bytes(&mut rest).ok_or(fmt::Error)?;
        if !rest.is_empty() {
            return Err(fmt::Error);
        }
        let change = Change::update(update).ok_or(fmt::Error)?;
        let mut at = 0usize;
        self.pair(&mut at, "Action")?.write_str("Update, then operation")?;
        self.show_change(&mut at, &change, keys)?;
        self.show_op(&mut at, &op, true, keys)?;
        // state = keccak256(abi.encode(source, nonce, current))
        let mut state = Keccak::default();
        put_address(&mut state, source);
        state.update(&[0u8; 24]);
        state.update(nonce);
        put_size(&mut state, 96);
        put_signers(&mut state, &current).ok_or(fmt::Error)?;
        let message = keccak256(&[
            &keccak256(&[b"ValidationUpdate(bytes4 version,bytes32 state,bytes32 userOpHash,bytes execution)"]),
            b"BL01",
            &[0u8; 28],
            &state.finish(),
            &op.hash(),
            &keccak256(&[update]),
        ]);
        self.done(at, keys, typed(b"LeanAccount", op.chain_id, op.sender, &message))
    }

    /// 07 | the operation as in 01 | the delegate (20). The operation's `initCode` is the 20-byte marker
    /// `7702 00..00`, alone or followed by `initializeSponsored4337(signers, authorization)`: the first
    /// operation of the EOA, which stores its signers. The authorization is the EOA's own ECDSA signature of
    /// that setup: the device does not check it (the account does).
    fn format_delegated(&mut self, raw: &[u8], keys: &Keys) -> Shown {
        let (op, mut rest) = UserOp::parse_prefix(raw, 7).ok_or(fmt::Error)?;
        let delegate = take::<20>(&mut rest).ok_or(fmt::Error)?;
        if !rest.is_empty() {
            return Err(fmt::Error);
        }
        let (marker, setup) = op.init_code.split_first_chunk::<20>().ok_or(fmt::Error)?;
        if marker.first_chunk::<2>() != Some(&[0x77, 0x02]) || marker.get(2..).ok_or(fmt::Error)?.iter().any(|b| *b != 0) {
            return Err(fmt::Error);
        }
        let mut at = 0usize;
        self.pair(&mut at, "Action")?.write_str("Operation of your EOA")?;
        hex(self.pair(&mut at, "Runs the code")?, delegate)?;
        if !setup.is_empty() {
            // initializeSponsored4337(Signer[] signers, bytes authorization), in the one layout of its values
            let args = setup.strip_prefix(&INITIALIZE_SPONSORED).ok_or(fmt::Error)?;
            let (signers, len) = abi_signers(args.get(64..).ok_or(fmt::Error)?).ok_or(fmt::Error)?;
            let after = 64usize.checked_add(len).ok_or(fmt::Error)?;
            let auth_len = size_at(args, after).ok_or(fmt::Error)?;
            let auth = after
                .checked_add(32)
                .and_then(|from| args.get(from..))
                .and_then(|a| a.get(..auth_len))
                .ok_or(fmt::Error)?;
            let mut same = Same { rest: args, ok: true };
            put_size(&mut same, 64);
            put_size(&mut same, after);
            put_signers(&mut same, &signers).ok_or(fmt::Error)?;
            put_bytes(&mut same, auth);
            if !same.ok || !same.rest.is_empty() || auth_len != 65 {
                return Err(fmt::Error);
            }
            self.pair(&mut at, "Setup")?.write_str("Stores its signers")?;
            self.show_signers(&mut at, &signers, keys)?;
        }
        self.show_op_of(&mut at, &op, !setup.is_empty(), false, keys)?;
        let digest = op.hash_with(&keccak256(&[delegate, setup]));
        self.done(at, keys, digest)
    }

    /// 05 | chain ID (8) | account (20) | the application's hash (32). The device cannot show what the hash
    /// is of: the review says so.
    fn format_message(&mut self, raw: &[u8], keys: &Keys) -> Shown {
        let mut rest = raw.get(1..).ok_or(fmt::Error)?;
        let chain_id = u64::from_be_bytes(*take::<8>(&mut rest).ok_or(fmt::Error)?);
        let account = take::<20>(&mut rest).ok_or(fmt::Error)?;
        let hash = take::<32>(&mut rest).ok_or(fmt::Error)?;
        if !rest.is_empty() {
            return Err(fmt::Error);
        }
        let (first, second) = hash.split_at_checked(16).ok_or(fmt::Error)?;
        let mut at = 0usize;
        self.pair(&mut at, "Action")?.write_str("Sign a message hash")?;
        self.pair(&mut at, "Warning")?.write_str("Content not shown")?;
        hex(self.pair(&mut at, "Account")?, account)?;
        hex(self.pair(&mut at, "Hash 1/2")?, first)?;
        hex(self.pair(&mut at, "Hash 2/2")?, second)?;
        write!(self.pair(&mut at, "Chain ID")?, "{chain_id}")?;
        let message = keccak256(&[&keccak256(&[b"AccountMessage(bytes32 hash)"]), hash]);
        self.done(at, keys, typed(b"LeanAccount", chain_id, account, &message))
    }
}

// ---- frame transactions (EIP-8141 at ethereum/EIPs 9d3f9505, the revision hegota-devnet-1 pins) ----

/// RLP, read strictly: every length and every integer in its one shortest form.
#[derive(Clone, Copy)]
struct Rlp<'a>(&'a [u8]);
enum Item<'a> {
    Bytes(&'a [u8]),
    List(Rlp<'a>),
}
impl<'a> Rlp<'a> {
    fn item(&mut self) -> Option<Item<'a>> {
        let (first, rest) = self.0.split_first()?;
        let first = usize::from(*first);
        let (list, len, rest) = match first {
            0..=0x7f => {
                let (one, rest) = self.0.split_at_checked(1)?;
                self.0 = rest;
                return Some(Item::Bytes(one));
            }
            0x80..=0xb7 => (false, first - 0x80, rest),
            0xc0..=0xf7 => (true, first - 0xc0, rest),
            _ => {
                let size = if first < 0xc0 { first - 0xb7 } else { first - 0xf7 };
                let (len, rest) = rest.split_at_checked(size)?;
                // The long form: for 56 bytes or more, without a leading zero byte.
                if size > 4 || len.first() == Some(&0) {
                    return None;
                }
                let len = len.iter().fold(0usize, |n, b| n << 8 | usize::from(*b));
                if len < 56 {
                    return None;
                }
                (first >= 0xc0, len, rest)
            }
        };
        let (body, rest) = rest.split_at_checked(len)?;
        // One byte below 0x80 is its own encoding.
        if !list && len == 1 && body.first().is_some_and(|b| *b < 0x80) {
            return None;
        }
        self.0 = rest;
        Some(if list { Item::List(Rlp(body)) } else { Item::Bytes(body) })
    }
    fn bytes(&mut self) -> Option<&'a [u8]> {
        match self.item()? {
            Item::Bytes(b) => Some(b),
            Item::List(_) => None,
        }
    }
    fn list(&mut self) -> Option<Rlp<'a>> {
        match self.item()? {
            Item::List(l) => Some(l),
            Item::Bytes(_) => None,
        }
    }
    /// An unsigned integer below 2^96: at most 12 bytes, none of them a leading zero.
    fn uint(&mut self) -> Option<u128> {
        let b = self.bytes()?;
        if b.len() > 12 || b.first() == Some(&0) {
            return None;
        }
        Some(b.iter().fold(0u128, |n, x| n << 8 | u128::from(*x)))
    }
    fn end(&self) -> bool {
        self.0.is_empty()
    }
}

const SECP256K1_VERIFIER: [u8; 20] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x81, 0xa1];
const LEANSPHINCS_VERIFIER: [u8; 20] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x81, 0xa3];
const VERIFY_FRAME: [u8; 4] = [0x43, 0x34, 0x24, 0x1b]; // verifyFrame()
const FRAME_SET_SIGNERS: [u8; 4] = [0x2b, 0xe7, 0xfe, 0x01]; // setSigners((address,bytes)[])
const FRAME_SET_SIGNERS_AND_MIGRATE: [u8; 4] = [0x93, 0x77, 0x65, 0x1f]; // setSignersAndMigrate(..,address,bytes)

impl<'a> Change<'a> {
    /// A call of the account to itself in a SENDER frame: `setSigners(next)`, `migrate(target, "")` or
    /// `setSignersAndMigrate(next, target, "")`, in the one encoding of its values.
    fn frame_call(data: &'a [u8]) -> Option<Self> {
        if data.starts_with(&MIGRATE) {
            return Self::top_level(data);
        }
        if let Some(args) = data.strip_prefix(&FRAME_SET_SIGNERS) {
            let (signers, _) = abi_signers(args.get(32..)?)?;
            let mut same = Same { rest: args, ok: true };
            put_size(&mut same, 32);
            put_signers(&mut same, &signers)?;
            return (same.ok && same.rest.is_empty()).then_some(Change { signers: Some(signers), code: None });
        }
        let args = data.strip_prefix(&FRAME_SET_SIGNERS_AND_MIGRATE)?;
        let code = address(word_at(args, 32)?)?;
        let (signers, len) = abi_signers(args.get(96..)?)?;
        let mut same = Same { rest: args, ok: true };
        put_size(&mut same, 96);
        put_address(&mut same, code);
        put_size(&mut same, 96usize.checked_add(len)?);
        put_signers(&mut same, &signers)?;
        put_size(&mut same, 0);
        (same.ok && same.rest.is_empty()).then_some(Change { signers: Some(signers), code: Some(code) })
    }
}

impl Fields {
    /// 06 | the RLP of the transaction as it is hashed, without its type byte:
    /// `[chain_id, [], nonce, sender, frames, [max_fee, max_priority_fee_per_gas], []]`, each PROOF frame
    /// in its elided form: the flag 0x40, and for data the claim followed by the proof's length on 4 bytes.
    ///
    /// What is accepted: PROOF frames first, each of one of the two protocol verifiers over the signature hash
    /// (the claim's message is zeros), the device's own keys among them; VERIFY frames of the account itself
    /// (`verifyFrame()` or no data) or of another payer for the payment alone; SENDER frames that are
    /// payments, ERC-20 transfers or changes of the account. No DEFAULT frame, no blob, no other claim.
    fn format_frame_tx(&mut self, raw: &[u8], keys: &Keys) -> Shown {
        let payload = raw.get(1..).ok_or(fmt::Error)?;
        let mut outer = Rlp(payload);
        let mut tx = outer.list().ok_or(fmt::Error)?;
        if !outer.end() {
            return Err(fmt::Error);
        }
        let chain_id = tx.uint().and_then(|c| u64::try_from(c).ok()).ok_or(fmt::Error)?;
        if !tx.list().ok_or(fmt::Error)?.end() {
            return Err(fmt::Error); // nonce keys: reserved, empty
        }
        let nonce = tx.uint().and_then(|n| u64::try_from(n).ok()).ok_or(fmt::Error)?;
        let sender: &[u8; 20] = tx.bytes().and_then(|b| b.try_into().ok()).ok_or(fmt::Error)?;
        let mut frames = tx.list().ok_or(fmt::Error)?;
        let mut fees = tx.list().ok_or(fmt::Error)?;
        let max_fee = fees.uint().ok_or(fmt::Error)?;
        fees.uint().ok_or(fmt::Error)?;
        if !fees.end() || !tx.list().ok_or(fmt::Error)?.end() || !tx.end() {
            return Err(fmt::Error);
        }

        let mut at = 0usize;
        self.pair(&mut at, "Action")?.write_str("Frame transaction")?;
        hex(self.pair(&mut at, "Account")?, sender)?;
        let (mut proofs_over, mut own_ecdsa, mut own_pq, mut count) = (false, false, false, 0usize);
        while !frames.end() {
            count += 1;
            if count > 12 {
                return Err(fmt::Error);
            }
            let mut f = frames.list().ok_or(fmt::Error)?;
            let mode = f.uint().ok_or(fmt::Error)?;
            let flags = f.uint().ok_or(fmt::Error)?;
            let target = f.bytes().ok_or(fmt::Error)?;
            let mut limits = f.list().ok_or(fmt::Error)?;
            limits.uint().and_then(|g| u64::try_from(g).ok()).ok_or(fmt::Error)?;
            limits.uint().and_then(|g| u64::try_from(g).ok()).ok_or(fmt::Error)?;
            if !limits.end() {
                return Err(fmt::Error);
            }
            let value = f.uint().ok_or(fmt::Error)?;
            // The target: an address, or nothing for the sender itself.
            let own = target.is_empty() || target == sender;
            let target: &[u8; 20] = if target.is_empty() { sender } else { target.try_into().map_err(|_| fmt::Error)? };
            if mode == 3 {
                // A proof over the signature hash by one of the two protocol verifiers, as it is hashed: the flag
                // of an elided proof (0x40), and for data the claim followed by the proof's length on 4 bytes.
                let data = f.bytes().ok_or(fmt::Error)?;
                let (claim, length) = data.split_last_chunk::<4>().ok_or(fmt::Error)?;
                let proof_len = u32::from_be_bytes(*length);
                if proofs_over || flags != 0x40 || value != 0 || !f.end() {
                    return Err(fmt::Error);
                }
                if target == &SECP256K1_VERIFIER {
                    let rest = claim.strip_prefix(&[32, 32]).ok_or(fmt::Error)?;
                    let (key, message) = rest.split_first_chunk::<32>().ok_or(fmt::Error)?;
                    let owner = address(key).ok_or(fmt::Error)?;
                    if message != [0u8; 32] || proof_len != 65 {
                        return Err(fmt::Error);
                    }
                    own_ecdsa |= keys.owner == Some(owner);
                    hex(self.pair(&mut at, "ECDSA proof")?, owner)?;
                } else if target == &LEANSPHINCS_VERIFIER {
                    let rest = claim.strip_prefix(&[40, 40]).ok_or(fmt::Error)?;
                    let (key, message) = rest.split_first_chunk::<40>().ok_or(fmt::Error)?;
                    if message != [0u8; 40] || proof_len != 6772 {
                        return Err(fmt::Error);
                    }
                    own_pq |= keys.public_key == key;
                    let (seed, root) = key.split_at_checked(20).ok_or(fmt::Error)?;
                    hex(self.pair(&mut at, "PQ proof 1/2")?, seed)?;
                    hex(self.pair(&mut at, "PQ proof 2/2")?, root)?;
                } else {
                    return Err(fmt::Error);
                }
                continue;
            }
            proofs_over = true;
            let data = f.bytes().ok_or(fmt::Error)?;
            if !f.end() {
                return Err(fmt::Error);
            }
            match mode {
                1 => {
                    // Validation: the account approves (its own verifyFrame), or another account pays.
                    if value != 0 {
                        return Err(fmt::Error);
                    }
                    if own {
                        if !(data.is_empty() || data == VERIFY_FRAME) {
                            return Err(fmt::Error);
                        }
                        self.pair(&mut at, "Approves")?.write_str(match flags {
                            1 => "Payment",
                            2 => "Execution",
                            3 => "Execution and payment",
                            _ => return Err(fmt::Error),
                        })?;
                    } else {
                        if flags != 1 {
                            return Err(fmt::Error);
                        }
                        hex(self.pair(&mut at, "Paid by")?, target)?;
                    }
                }
                2 => {
                    // Execution as the account. Bit 2 of the flags: in one batch with the next frame.
                    if flags & !4 != 0 {
                        return Err(fmt::Error);
                    }
                    if data.is_empty() {
                        ether(self.pair(&mut at, "Send")?, value)?;
                        hex(self.pair(&mut at, "To")?, target)?;
                    } else if own {
                        if value != 0 {
                            return Err(fmt::Error);
                        }
                        self.show_change(&mut at, &Change::frame_call(data).ok_or(fmt::Error)?, keys)?;
                    } else {
                        let args = data.strip_prefix(&TRANSFER).ok_or(fmt::Error)?;
                        if args.len() != 64 || value != 0 {
                            return Err(fmt::Error);
                        }
                        let to = address(word_at(args, 0).ok_or(fmt::Error)?).ok_or(fmt::Error)?;
                        let amount = small(word_at(args, 32).ok_or(fmt::Error)?).ok_or(fmt::Error)?;
                        hex(self.pair(&mut at, "Token")?, target)?;
                        write!(self.pair(&mut at, "Units")?, "{amount}")?;
                        hex(self.pair(&mut at, "To")?, to)?;
                    }
                }
                _ => return Err(fmt::Error),
            }
        }
        // The device's own keys are among the proofs: what it signs is used.
        if !own_pq || (keys.owner.is_some() && !own_ecdsa) {
            return Err(fmt::Error);
        }
        ether(self.pair(&mut at, "Max fees")?, max_fee)?;
        write!(self.pair(&mut at, "Chain ID")?, "{chain_id}")?;
        write!(self.pair(&mut at, "Nonce")?, "{nonce}")?;
        let mut h = Keccak::default();
        h.update(&[6]);
        h.update(payload);
        self.done_with(at, keys, h.finish_shake256_40())
    }
}
