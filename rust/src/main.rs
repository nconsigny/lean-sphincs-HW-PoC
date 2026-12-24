#![no_std]
#![no_main]

mod platform;
use hw::{MSG, PK, SIG};
use ledger_device_sdk::io::{init_comm, ApduHeader, Comm, Command, Event, Reply};
use leansphincs_requests::{Reception, LENGTH, MAX_CHUNK, ORDER};
use platform as hw;
use zeroize::Zeroize;

ledger_device_sdk::set_panic!(hw::panic_exit);
ledger_device_sdk::define_comm!(COMM);
const SUCCESS: u16 = 0x9000;
const FAULT: u16 = 0xb003;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Op {
    Idle,
    Consent(bool),
    Creating,
    PublicKey,
    Review,
    Prepared,
    Deferred,
    Failed,
    Signing,
}

struct App {
    op: Op,
    rx: Reception,
    message: [u8; MSG],
    check: [u8; MSG],
    pk: [u8; PK],
    credit: u8,
    bucket: u32,
    /// A user operation of a hybrid account (INS 0C): its bytes as they arrive, and, from the approval to the
    /// answer, the ECDSA signature of its hash.
    #[cfg(not(scheme_144))]
    rxop: Reception<{ leansphincs_requests::userop::MAX_OP }>,
    #[cfg(not(scheme_144))]
    ecdsa: Option<[u8; 65]>,
    #[cfg(not(scheme_144))]
    hybrid: bool,
    /// The review is of a user operation (INS 0C), with both signers or with leanSPHINCS alone.
    #[cfg(not(scheme_144))]
    operation: bool,
}

impl App {
    fn clear(&mut self) {
        self.message.zeroize();
        self.check.zeroize();
        self.pk.zeroize();
        self.rx.clear();
        #[cfg(not(scheme_144))]
        {
            self.rxop.clear();
            if let Some(sig) = self.ecdsa.as_mut() {
                sig.zeroize();
            }
            self.ecdsa = None;
            self.hybrid = false;
            self.operation = false;
        }
        self.bucket = 0;
        self.op = Op::Idle;
    }
    fn finish(&mut self, comm: &mut Comm, sw: u16, data: &[u8]) {
        let signed = self.op == Op::Signing && sw == SUCCESS && hw::released();
        let (sw, data) = if self.op == Op::Signing && sw == SUCCESS && !signed {
            (FAULT, &[][..])
        } else {
            (sw, data)
        };
        if !signed {
            hw::abort();
        }
        let sent = comm
            .begin_response()
            .extend(data)
            .and_then(|r| r.send(Reply(sw)))
            .is_ok();
        if !sent {
            hw::abort();
        }
        if signed && sent {
            self.credit = 2;
        }
        self.clear();
        hw::status(if sent { sw } else { FAULT }, signed);
    }
    fn command(&mut self, cmd: Command<'_>) {
        let Ok(h) = cmd.decode::<ApduHeader>() else {
            self.rx.clear();
            let _ = cmd.reply(&[], Reply(0x6d00));
            return;
        };
        let mut out = [0u8; MAX_CHUNK];
        let result = self.request(h, cmd.get_data(), &mut out);
        match result {
            Ok(Some(n)) => {
                let _ = cmd.reply(&out[..n], Reply(SUCCESS));
            }
            Ok(None) => {} // keep the response pending until the NBGL callback
            Err(sw) => {
                hw::abort();
                self.clear();
                let _ = cmd.reply(&[], Reply(sw));
            }
        }
    }
    fn request(
        &mut self,
        h: ApduHeader,
        data: &[u8],
        out: &mut [u8; MAX_CHUNK],
    ) -> Result<Option<usize>, u16> {
        if hw::locked() {
            return Err(0x6982);
        }
        if h.cla != 0xe0 {
            return Err(0x6e00);
        }
        // A chunk continues only the message of its own command.
        if h.ins != 6 {
            self.rx.clear();
        }
        #[cfg(not(scheme_144))]
        if h.ins != 12 {
            self.rxop.clear();
        }
        if h.ins != 6 && !(cfg!(not(scheme_144)) && h.ins == 12) {
            if !matches!(h.ins, 3..=5 | 8..=10) && !(cfg!(not(scheme_144)) && h.ins == 11) {
                return Err(0x6d00);
            }
            if h.p2 != 0 || !(h.p1 == 0 || h.ins == 8 || h.ins == 5 && h.p1 == 1) {
                return Err(ORDER);
            }
            if !data.is_empty() {
                return Err(LENGTH);
            }
        }
        let reply: &[u8] = match h.ins {
            3 => &[0, 9, 0],
            4 => hw::NAME.to_bytes(),
            5 if h.p1 == 1 => {
                self.pk = hw::public_key()?;
                hw::confirm_key(&self.pk)?;
                self.op = Op::PublicKey;
                return Ok(None);
            }
            5 => &hw::public_key()?,
            6 => {
                hw::abort();
                let Some(tx) = self.rx.push(h.p1, h.p2, data)? else {
                    return Ok(Some(0));
                };
                let (m, n) = hw::transaction(tx)?;
                self.rx.clear();
                if hw::key_state()? != 2 {
                    return Err(0xb007);
                }
                self.message = m;
                self.check = m.map(|b| !b);
                // Defer all message-dependent work until a review tick, with bounded retries.
                hw::show_review(n, self.preparing(), false)?;
                self.op = Op::Deferred;
                return Ok(None);
            }
            #[cfg(not(scheme_144))]
            11 => {
                out[..20].copy_from_slice(&hw::k1_address()?);
                return Ok(Some(20));
            }
            #[cfg(not(scheme_144))]
            12 => {
                // A user operation of a hybrid account: the same review and the same engine as INS 06; the
                // message is the operation's hash and eight zero bytes, and the approval also signs the hash
                // with the ECDSA key.
                // P2 of the last chunk says which signers the account has: 00 the ECDSA key and leanSPHINCS,
                // 01 leanSPHINCS alone (80, as for INS 06, on every chunk before the last).
                hw::abort();
                let hybrid = h.p2 != 1;
                let flag = if h.p2 == 1 { 0 } else { h.p2 };
                let Some(raw) = self.rxop.push(h.p1, flag, data)? else {
                    return Ok(Some(0));
                };
                // (A request is read with the device's keys: no key, no review.)
                if hw::key_state()? != 2 {
                    self.rxop.clear();
                    return Err(0xb007);
                }
                let (m, n) = hw::user_op(raw, hybrid)?;
                self.rxop.clear();
                self.message = m;
                self.check = m.map(|b| !b);
                hw::show_review(n, self.preparing(), true)?;
                self.hybrid = hybrid;
                self.operation = true;
                self.op = Op::Deferred;
                return Ok(None);
            }
            8 => return hw::read(h.p1, out).map(Some),
            9 => {
                hw::abort();
                let resume = match hw::key_state()? {
                    0 => false,
                    1 => true,
                    _ => return Err(0xb009),
                };
                hw::consent(resume);
                self.op = Op::Consent(resume);
                return Ok(None);
            }
            10 => &hw::info(),
            _ => return Err(0x6d00),
        };
        out[..reply.len()].copy_from_slice(reply);
        Ok(Some(reply.len()))
    }
    /// What a review that starts now says of its signature: prepared during the review, or not.
    fn preparing(&self) -> hw::Status {
        if (1..=2).contains(&self.credit) {
            hw::Status::Preparing(0)
        } else {
            hw::Status::OnApproval
        }
    }
    fn begin(&mut self) -> Result<(), u16> {
        match hw::start(&self.message)? {
            hw::MORE => Ok(()),
            -2 => Err(0xb001),
            -3 => Err(0xb002),
            _ => Err(FAULT),
        }
    }
    fn pump(&mut self, comm: &mut Comm, tick: bool, word: u32) -> Result<(), u16> {
        if hw::locked() {
            return Err(0x6982);
        }
        if word != 0 {
            if !hw::approved(word) {
                return Err(0x6985);
            }
            match self.op {
                Op::Consent(resume) => {
                    if hw::generate(resume)? != hw::MORE {
                        return Err(FAULT);
                    }
                    self.op = Op::Creating;
                    hw::show_progress(0, true);
                }
                Op::PublicKey => {
                    let pk = hw::public_key()?;
                    if self.pk != pk {
                        return Err(FAULT);
                    }
                    self.finish(comm, SUCCESS, &pk);
                    return Ok(());
                }
                Op::Review | Op::Prepared | Op::Deferred => {
                    if self.message.map(|b| !b) != self.check {
                        return Err(FAULT);
                    }
                    if self.op == Op::Deferred {
                        self.begin()?;
                    }
                    // A hybrid account: the ECDSA signature of the hash first, kept until both are released.
                    #[cfg(not(scheme_144))]
                    if self.hybrid {
                        let mut hash = [0u8; 32];
                        hash.copy_from_slice(&self.message[..32]);
                        self.ecdsa = Some(hw::k1_sign(&hash)?);
                    }
                    if !hw::approve(word, &self.message) {
                        return Err(FAULT);
                    }
                    self.op = Op::Signing;
                    hw::show_progress(0, false);
                }
                _ => return Err(FAULT),
            }
        } else if !tick {
            return Ok(());
        }
        // The bar at the bottom of every page of a review: drawn again at each tick, since a page that changes
        // erases it.
        match self.op {
            Op::Review => hw::progress_bar(hw::Status::Preparing(hw::progress(false) / 10)),
            Op::Prepared => hw::progress_bar(hw::Status::Ready),
            _ => {}
        }
        match self.op {
            Op::Deferred | Op::Review => {
                if self.op == Op::Deferred {
                    if !(1..=2).contains(&self.credit) {
                        return Ok(());
                    }
                    self.credit -= 1;
                    if self.begin().is_err() {
                        hw::abort();
                        self.op = Op::Failed;
                        return Ok(());
                    }
                    self.op = Op::Review;
                }
                self.op = match hw::step(false, 500) {
                    hw::MORE => {
                        // The review's last line follows the work, a tenth at a time.
                        hw::review_status(hw::Status::Preparing(hw::progress(false) / 100 * 10));
                        Op::Review
                    }
                    hw::WAIT => {
                        hw::review_status(hw::Status::Ready);
                        Op::Prepared
                    }
                    _ => {
                        hw::abort();
                        hw::review_status(hw::Status::OnApproval);
                        Op::Failed
                    }
                };
            }
            Op::Signing | Op::Creating => {
                let create = self.op == Op::Creating;
                match hw::step(create, 1700) {
                    hw::MORE => {
                        let next = hw::progress(create) / 100;
                        if next != self.bucket {
                            self.bucket = next;
                            hw::show_progress(next * 10, create);
                        }
                    }
                    hw::OK if create => {
                        let pk = hw::public_key()?;
                        self.finish(comm, SUCCESS, &pk);
                    }
                    #[cfg(not(scheme_144))]
                    hw::OK if hw::released() && self.hybrid => {
                        // The operation's hash, the ECDSA signature, the length of the leanSPHINCS signature.
                        let Some(ecdsa) = self.ecdsa else {
                            return Err(FAULT);
                        };
                        let mut out = [0; 32 + 65 + 2];
                        out[..32].copy_from_slice(&self.message[..32]);
                        out[32..97].copy_from_slice(&ecdsa);
                        out[97..].copy_from_slice(&(SIG as u16).to_be_bytes());
                        self.finish(comm, SUCCESS, &out);
                        out.zeroize();
                    }
                    #[cfg(not(scheme_144))]
                    hw::OK if hw::released() && self.operation => {
                        // An account with leanSPHINCS alone: the operation's hash, the signature's length.
                        let mut out = [0; 32 + 2];
                        out[..32].copy_from_slice(&self.message[..32]);
                        out[32..].copy_from_slice(&(SIG as u16).to_be_bytes());
                        self.finish(comm, SUCCESS, &out);
                    }
                    hw::OK if hw::released() => {
                        let mut out = [0; MSG + 2];
                        out[..MSG].copy_from_slice(&self.message);
                        out[MSG..].copy_from_slice(&(SIG as u16).to_be_bytes());
                        self.finish(comm, SUCCESS, &out);
                    }
                    _ => return Err(FAULT),
                }
            }
            _ => {}
        }
        Ok(())
    }
}

extern "C" fn app_body() {
    let comm = init_comm(&COMM);
    comm.set_expected_cla(0xe0);
    hw::init();
    hw::home();
    let mut app = App {
        op: Op::Idle,
        rx: Reception::default(),
        message: [0; MSG],
        check: [0; MSG],
        pk: [0; PK],
        credit: 2,
        bucket: 0,
        #[cfg(not(scheme_144))]
        rxop: Reception::default(),
        #[cfg(not(scheme_144))]
        ecdsa: None,
        #[cfg(not(scheme_144))]
        hybrid: false,
        #[cfg(not(scheme_144))]
        operation: false,
    };
    loop {
        let tick = match comm.next_event() {
            Event::Command(cmd) => {
                if app.op != Op::Idle {
                    hw::abort();
                    hw::exit()
                }
                hw::choice();
                app.command(cmd);
                continue;
            }
            Event::Ticker => true,
            _ => false,
        };
        if hw::quitting() {
            hw::exit()
        }
        let word = hw::choice();
        if app.op != Op::Idle {
            if let Err(sw) = app.pump(comm, tick, word) {
                app.finish(comm, sw, &[]);
            }
        } else if hw::locked() {
            app.clear();
            hw::abort();
        }
        if app.op == Op::Idle && hw::home_requested() {
            hw::home();
        }
    }
}
