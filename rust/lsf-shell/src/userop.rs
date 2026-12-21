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

/// Keccak-256 of the parts, one after the other.
pub fn keccak256(parts: &[&[u8]]) -> [u8; 32] {
    let mut a = [0u64; 25];
    let mut at = 0usize; // bytes of the current block
    let absorb = |a: &mut [u64; 25], at: &mut usize, byte: u8| {
        if let Some(lane) = a.get_mut(*at / 8) {
            *lane ^= u64::from(byte) << (8 * (*at % 8));
        }
        *at += 1;
        if *at == 136 {
            *a = crate::seed::keccak_f(*a);
            *at = 0;
        }
    };
    for part in parts {
        for byte in *part {
            absorb(&mut a, &mut at, *byte);
        }
    }
    // The padding of the original Keccak: 0x01, zeros, 0x80 on the last byte of the block.
    if let Some(lane) = a.get_mut(at / 8) {
        *lane ^= 1u64 << (8 * (at % 8));
    }
    a[16] ^= 0x80u64 << 56;
    let a = crate::seed::keccak_f(a);
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = (a[i / 8] >> (8 * (i % 8))) as u8;
    }
    out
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
        if raw.len() > MAX_OP || raw.len() < FIXED {
            return None;
        }
        let mut rest = raw;
        if take::<1>(&mut rest)? != &[1] {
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
        rest.is_empty().then_some(op)
    }

    /// `userOpHash` as EntryPoint v0.9 computes it (EIP-712, domain "ERC4337" version "1").
    pub fn hash(&self) -> [u8; 32] {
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
            &keccak256(&[self.init_code]),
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

impl Fields {
    fn pair(&mut self, at: &mut usize, label: &str) -> Result<&mut crate::Text<44>, fmt::Error> {
        self.labels.get_mut(*at).ok_or(fmt::Error)?.write_str(label)?;
        let value = self.values.get_mut(*at).ok_or(fmt::Error)?;
        *at += 1;
        Ok(value)
    }

    /// Fills the screens for `raw` and gives their number and the operation's hash. An operation the review
    /// cannot show in full is refused: another EntryPoint, a nonce key, an EIP-7702 initCode, a paymaster
    /// signature, call data that is not a batch of plain payments and ERC-20 transfers.
    ///
    /// `hybrid` says which signers the account has, and so which signatures the approval gives: the ECDSA
    /// key and leanSPHINCS, or leanSPHINCS alone. The review says it ("Signed by").
    pub fn user_op(&mut self, raw: &[u8], hybrid: bool) -> Result<(u8, [u8; 32]), u16> {
        self.clear();
        self.format_user_op(raw, hybrid).map_err(|_| {
            self.clear();
            INVALID
        })
    }

    fn format_user_op(&mut self, raw: &[u8], hybrid: bool) -> Result<(u8, [u8; 32]), fmt::Error> {
        let op = UserOp::parse(raw).ok_or(fmt::Error)?;
        let mut at = 0usize;
        if op.entry_point != &ENTRY_POINT || op.init_code.starts_with(&[0x77, 0x02]) {
            return Err(fmt::Error);
        }
        hex(self.pair(&mut at, "Account")?, op.sender)?;
        let mut list: [Option<Call>; MAX_CALLS] = [const { None }; MAX_CALLS];
        let count = calls(op.call_data, &mut list).ok_or(fmt::Error)?;
        for call in list.iter().take(count) {
            let call = call.as_ref().ok_or(fmt::Error)?;
            if call.data.is_empty() {
                ether(self.pair(&mut at, "Send")?, call.value)?;
                hex(self.pair(&mut at, "To")?, call.target)?;
            } else {
                // transfer(address to, uint256 amount) of a token, with no ETH: the amount in the token's
                // smallest unit (the app knows no token's decimals).
                let args = call.data.strip_prefix(&TRANSFER).ok_or(fmt::Error)?;
                if args.len() != 64 || call.value != 0 {
                    return Err(fmt::Error);
                }
                let to = address(word_at(args, 0).ok_or(fmt::Error)?).ok_or(fmt::Error)?;
                let amount = small(word_at(args, 32).ok_or(fmt::Error)?).ok_or(fmt::Error)?;
                hex(self.pair(&mut at, "Token")?, call.target)?;
                write!(self.pair(&mut at, "Units")?, "{amount}")?;
                hex(self.pair(&mut at, "To")?, to)?;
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
        ether(self.pair(&mut at, "Max fees")?, fees)?;
        write!(self.pair(&mut at, "Chain ID")?, "{}", op.chain_id)?;
        // The nonce: a 192-bit key, which a lean-account leaves at zero, and the sequence number.
        let (key, sequence) = op.nonce.split_first_chunk::<24>().ok_or(fmt::Error)?;
        if key != &[0u8; 24] {
            return Err(fmt::Error);
        }
        let sequence: [u8; 8] = sequence.try_into().map_err(|_| fmt::Error)?;
        write!(self.pair(&mut at, "Nonce")?, "{}", u64::from_be_bytes(sequence))?;
        if !op.init_code.is_empty() {
            self.pair(&mut at, "Deploys")?.write_str("New account")?;
        }
        if let Some(paymaster) = op.paymaster.first_chunk::<20>() {
            hex(self.pair(&mut at, "Paymaster")?, paymaster)?;
        }
        self.pair(&mut at, "Signed by")?.write_str(if hybrid {
            "ECDSA + leanSPHINCS"
        } else {
            "leanSPHINCS"
        })?;
        Ok((u8::try_from(at).map_err(|_| fmt::Error)?, op.hash()))
    }
}
