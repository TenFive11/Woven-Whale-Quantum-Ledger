//! The unanchored ADVANCE transition, a step-for-step port of the pinned witness handler.

use super::handler::{classify, fields_watermark, receipt, refuse, store_rule, Request, Store};
use crate::keyid::key_id_conforms;
use crate::pyjson::PyStr;

pub const WITNESS_PROTOCOL: i64 = 2;
pub const READ_CHUNK: usize = 4096;
pub const READ_CAP: usize = 65536;
pub const LOCK_VAL_MAX: usize = 4096;

#[derive(Clone, PartialEq, Debug)]
pub struct Watermark {
    pub height: i64,
    pub max_seq: i64,
    pub max_round: i64,
    pub lock_round: i64,
    pub lock_val: PyStr,
    pub op_digest: String,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Outcome {
    Receipt,
    Refusal(&'static str),
    Silence,
    OutOfScope,
    Excluded(&'static str),
}

#[derive(Clone, PartialEq, Debug)]
pub struct Step {
    pub outcome: Outcome,
    /// The stored watermark after the step: the prior one when nothing is stored.
    pub watermark_after: Option<Watermark>,
    pub signed_body: Option<Vec<u8>>,
    pub signature: Option<[u8; 64]>,
    pub response_line: Option<Vec<u8>>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ConfigError {
    KeyId,
}

pub struct WitnessConfig {
    pub(crate) witness_id: PyStr,
    pub(crate) bound_key_id: String,
    pub(crate) seed: [u8; 32],
}

impl WitnessConfig {
    pub fn new(witness_id: PyStr, bound_key_id: &str, seed: [u8; 32]) -> Result<WitnessConfig, ConfigError> {
        if !key_id_conforms(bound_key_id) {
            return Err(ConfigError::KeyId);
        }
        Ok(WitnessConfig { witness_id, bound_key_id: bound_key_id.to_string(), seed })
    }

    pub fn witness_id(&self) -> &PyStr {
        &self.witness_id
    }
}

/// What the reference reads: 4096-byte chunks until the buffer ends with a newline or holds
/// at least 65536 bytes, or the data runs out.
pub fn read_request(data: &[u8]) -> &[u8] {
    let mut end = 0;
    while end < data.len() && !data[..end].ends_with(b"\n") && end < READ_CAP {
        end = (end + READ_CHUNK).min(data.len());
    }
    &data[..end]
}

pub(crate) fn plain(outcome: Outcome, prior: Option<&Watermark>) -> Step {
    Step { outcome, watermark_after: prior.cloned(), signed_body: None, signature: None, response_line: None }
}

fn silent(prior: Option<&Watermark>) -> Step { plain(Outcome::Silence, prior) } // guard:silence

/// The composition the witness executable performs, with the database replaced by `prior`.
pub fn advance(cfg: &WitnessConfig, prior: Option<&Watermark>, data: &[u8]) -> Step {
    match classify(cfg, read_request(data)) {
        Request::Silence => silent(prior),
        Request::Excluded => plain(Outcome::Excluded("depth_cap"), prior),
        Request::Refusal(e) => refuse(e, prior),
        Request::Ping | Request::Query => plain(Outcome::OutOfScope, prior),
        Request::SeedOp => refuse("unknown_op", prior),
        Request::Advance(f) => match store_rule(prior, &f) {
            Err(e) => refuse(e, prior),
            Ok(Store::Replay) => receipt(cfg, prior.cloned().unwrap_or_else(|| unreachable!())),
            Ok(Store::Write) => receipt(cfg, fields_watermark(&f)),
        },
    }
}
