//! SHRINCS: a hybrid stateful/stateless hash-based signature scheme, as specified in
//! [shrincs-bip](https://github.com/SHRINCS/shrincs-bip).
//!
//! Experimental. Function names mirror the reference implementation in `impl/shrincs.py`.

pub mod address;
pub mod hash;
pub mod params;
pub mod utils;
pub mod wots;

#[cfg(test)]
mod reference;
