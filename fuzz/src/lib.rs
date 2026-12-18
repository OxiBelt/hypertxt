//! Fuzz harnesses for whitetext.
//!
//! Each public function here is the body of the fuzz target of the same name
//! in `fuzz_targets/`. Keeping the bodies in a library lets the pinned stable
//! toolchain type-check them and run them over the generated inputs of
//! [`seeds`] (`cargo test`), so the harnesses cannot rot between fuzzing
//! runs; only the instrumented binaries need a nightly toolchain.
//!
//! Every harness takes untrusted bytes and must return without panicking.
//! A panic (including a failed property check), an abort (for example an
//! allocation beyond the fuzzer's memory limit) or a timeout is a finding.
//! The harnesses check properties of what the library returns, not only
//! that it returns: round trips through the writers and encoders, results
//! that do not depend on how the input was split, and bounds on what a
//! peer can make a connection buffer.

pub mod input;
pub mod seeds;
mod seeds_dav;
mod seeds_drafts;
mod seeds_proxy;
mod seeds_webdav;

mod bhttp_message;
mod caldav;
mod caldav_scheduling;
mod capsule_stream;
mod carddav;
mod connect_ip_packets;
mod connect_tcp_stream;
mod core_alt_svc;
mod core_auth;
mod core_cache;
mod core_conditional;
mod core_encoding;
mod core_field;
mod core_incremental;
mod core_negotiation;
mod core_query;
mod core_range;
mod core_redirect;
mod core_semantics;
mod core_types;
mod core_uri;
mod draft_fields;
mod h1_chunked;
mod h1_conn;
mod h1_head;
mod h2_conn;
mod h2_frame;
mod header_fields;
mod hpack;
mod icalendar;
mod iri_origin;
mod json_formats;
mod masque_templates;
mod negotiation_fields;
mod proxy_fields;
mod sec_auth;
mod sec_digest_fields;
mod sec_ece;
mod sec_hoba;
mod sec_mutual;
mod sec_precis;
mod sec_scram;
mod sec_signatures;
mod upload_state;
mod uri_templates;
mod webdav_ext_eval;
mod webdav_ext_fields;
mod webdav_ext_xml;
mod webdav_fields;
mod webdav_sync;
mod webdav_xml;
mod ws_conn;
mod ws_frame;
mod ws_handshake;
mod ws_uri;

pub use bhttp_message::bhttp_message;
pub use caldav::caldav;
pub use caldav_scheduling::caldav_scheduling;
pub use capsule_stream::capsule_stream;
pub use carddav::carddav;
pub use connect_ip_packets::connect_ip_packets;
pub use connect_tcp_stream::connect_tcp_stream;
pub use core_alt_svc::core_alt_svc;
pub use core_auth::core_auth;
pub use core_cache::core_cache;
pub use core_conditional::core_conditional;
pub use core_encoding::core_encoding;
pub use core_field::core_field;
pub use core_incremental::core_incremental;
pub use core_negotiation::core_negotiation;
pub use core_query::core_query;
pub use core_range::core_range;
pub use core_redirect::core_redirect;
pub use core_semantics::core_semantics;
pub use core_types::core_types;
pub use core_uri::core_uri;
pub use draft_fields::draft_fields;
pub use h1_chunked::h1_chunked;
pub use h1_conn::{h1_client_conn, h1_server_conn};
pub use h1_head::{h1_request_head, h1_response_head};
pub use h2_conn::{h2_client_conn, h2_server_conn};
pub use h2_frame::h2_frame;
pub use header_fields::header_fields;
pub use hpack::hpack;
pub use icalendar::icalendar;
pub use iri_origin::iri_origin;
pub use json_formats::json_formats;
pub use masque_templates::masque_templates;
pub use negotiation_fields::negotiation_fields;
pub use proxy_fields::proxy_fields;
pub use sec_auth::sec_basic_bearer;
pub use sec_auth::sec_digest_auth;
pub use sec_digest_fields::sec_digest_fields;
pub use sec_ece::sec_ece;
pub use sec_hoba::sec_hoba;
pub use sec_mutual::sec_mutual;
pub use sec_mutual::sec_mutual_exchange;
pub use sec_precis::sec_precis;
pub use sec_scram::sec_scram;
pub use sec_signatures::sec_signatures;
pub use upload_state::upload_state;
pub use uri_templates::uri_templates;
pub use webdav_ext_eval::webdav_ext_eval;
pub use webdav_ext_fields::webdav_ext_fields;
pub use webdav_ext_xml::webdav_ext_xml;
pub use webdav_fields::webdav_fields;
pub use webdav_sync::webdav_sync;
pub use webdav_xml::webdav_xml;
pub use ws_conn::ws_conn;
pub use ws_frame::ws_frame;
pub use ws_handshake::ws_handshake;
pub use ws_uri::ws_uri;

use whitetext_h1::Limits;

/// HTTP/1.1 limits chosen by `selector`: the defaults for most values, or
/// small limits that the fuzzer can reach with short inputs.
fn h1_limits(selector: u8) -> Limits {
    let mut limits = Limits::DEFAULT;
    if selector & 0x80 != 0 {
        limits.max_head_size = usize::from(selector & 0x7f) * 8;
        limits.max_fields = usize::from(selector & 0x0f);
        limits.max_chunk_line = usize::from(selector & 0x3f);
    }
    limits
}

/// The pieces `data` is split into: the next byte of `sizes` gives the
/// length of each piece (0 stands for 256), and once `sizes` runs out the
/// rest of `data` is one piece.
fn split<'a>(mut data: &'a [u8], sizes: &[u8]) -> Vec<&'a [u8]> {
    let mut pieces = Vec::new();
    let mut sizes = sizes.iter();
    while !data.is_empty() {
        let n = match sizes.next() {
            Some(0) => 256,
            Some(&n) => usize::from(n),
            None => data.len(),
        };
        let (piece, rest) = data.split_at(n.min(data.len()));
        pieces.push(piece);
        data = rest;
    }
    pieces
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_covers_the_input() {
        let data: Vec<u8> = (0..=255).cycle().take(700).collect();
        for sizes in [&[][..], &[1, 2, 3], &[0, 0, 0, 0], &[5]] {
            let pieces = split(&data, sizes);
            assert_eq!(pieces.concat(), data);
            assert!(pieces.iter().all(|p| !p.is_empty()));
        }
    }

    #[test]
    fn every_harness_accepts_its_seeds_and_their_truncations() {
        for (name, harness, seeds) in seeds::TARGETS {
            let seeds = seeds();
            assert!(!seeds.is_empty(), "{name} has no seeds");
            for seed in &seeds {
                harness(seed);
                for cut in [0, 1, seed.len() / 2, seed.len().saturating_sub(1)] {
                    harness(&seed[..cut.min(seed.len())]);
                }
                // A few deterministic mutations.
                for i in (0..seed.len()).step_by(seed.len() / 8 + 1) {
                    let mut mutated = seed.clone();
                    mutated[i] ^= 0x5a;
                    harness(&mutated);
                }
            }
        }
    }
}
