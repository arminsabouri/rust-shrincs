//! SHRINCS: a hybrid stateful/stateless hash-based signature scheme, as specified in
//! [shrincs-bip](https://github.com/SHRINCS/shrincs-bip).
//!
//! Experimental. Function names mirror the reference implementation in `impl/shrincs.py`.

pub mod address;
pub mod fors;
pub mod fxmss;
pub mod hash;
pub mod params;
mod shrincs;
pub mod slh_dsa;
pub mod utils;
pub mod wots;
pub mod xmss;

#[cfg(test)]
mod reference;

pub use shrincs::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The FXMSS structure has an unknown shape, a depth of zero, or a balanced
    /// depth above `BXMSS_MAX_DEPTH`.
    InvalidFxmssStructure,
    /// No WOTS+C counter yielded the required sum. Practically impossible.
    WotsCGrindExhausted,
    /// The context is longer than 255 bytes.
    ContextTooLong,
}
