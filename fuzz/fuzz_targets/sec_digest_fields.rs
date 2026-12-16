#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| whitetext_fuzz::sec_digest_fields(data));
