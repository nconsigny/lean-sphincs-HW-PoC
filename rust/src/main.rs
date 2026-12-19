#![no_std]
#![no_main]

mod platform;
use hw::{MSG, PK, SIG};
use ledger_device_sdk::io::{init_comm, ApduHeader, Comm, Command, Event, Reply};
use lsf_shell::{Reception, LENGTH, MAX_CHUNK, ORDER};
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
}

impl App {
    fn clear(&mut self) {
        self.message.zeroize();
        self.check.zeroize();
        self.pk.zeroize();
        self.rx.clear();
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
        if h.ins != 6 {
            self.rx.clear();
            if !matches!(h.ins,3..=5|8..=10) {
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
                hw::show_review(n)?;
                // Defer all message-dependent work until a review tick, with bounded retries.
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
                    hw::MORE => Op::Review,
                    hw::WAIT => Op::Prepared,
                    _ => {
                        hw::abort();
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
