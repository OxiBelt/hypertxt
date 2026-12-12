#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| hypertxt_fuzz::negotiation_fields(data));
