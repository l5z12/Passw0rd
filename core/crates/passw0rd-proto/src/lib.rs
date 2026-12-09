//! Protobuf message types shared by the Rust core and the C# shell.
//!
//! The schema lives in `proto/passw0rd/v1`. Messages must never carry long-lived secrets; those are
//! referenced through [`v1::SecretHandle`].

pub mod v1 {
    #![allow(clippy::all, missing_docs)]
    include!(concat!(env!("OUT_DIR"), "/passw0rd.v1.rs"));
}

pub use prost::Message;
