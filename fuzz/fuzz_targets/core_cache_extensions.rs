#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| whitetext_fuzz::core_cache_extensions(data));
