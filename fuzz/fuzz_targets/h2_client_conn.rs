#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| whitetext_fuzz::h2_client_conn(data));
