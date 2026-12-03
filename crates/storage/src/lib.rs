#![forbid(unsafe_code)]

mod attachments;

mod control_log;

mod mls_provider;

mod mls_state;

mod contact_metadata;
mod metadata;
mod record_integrity;

include!("lib/part_1.rs");
include!("lib/part_2.rs");
include!("lib/part_3.rs");
