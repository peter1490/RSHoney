//! Linux sensor runtime (compiled only on Linux).
//!
//! * [`sys`]: the audited `unsafe` wrappers (`AF_PACKET`, socket options).
//! * [`nft`]: the nftables netlink conversation that keeps decoy packets from the kernel.
//! * [`privileges`]: capability set and identity switch.
//! * [`runtime`]: the process and its event loop.
//! * `testtools` (feature `test-tools`): helpers for the Docker integration test.

pub mod nft;
pub mod privileges;
pub mod runtime;
pub mod sys;
#[cfg(feature = "test-tools")]
pub mod testtools;
