#![forbid(unsafe_code)]

mod onion_binding;

pub mod pairwise_transport;

mod pending_admission;

mod pq_auth;

mod pq_transport;

mod privacy;

mod protocol;

mod socks5;

mod tor;

mod traffic_shaping;

include!("lib/part_1.rs");
include!("lib/part_2.rs");
include!("lib/part_3.rs");
include!("lib/part_4.rs");
include!("lib/part_5.rs");
include!("lib/part_6.rs");
include!("lib/part_7.rs");

#[cfg(test)]
mod tests {
    include!("lib/tests_1.rs");
    include!("lib/tests_2.rs");
}
