//! `webdav_fields`: the WebDAV field values (RFC 4918 §10).
//!
//! The whole input is given to every parser. What a parser accepts,
//! written back, parses again to an equal value.

use whitetext_core::webdav::{
    Depth, IfHeader, SimpleRef, Timeout, dav_value, lock_token_value, overwrite_value, parse_dav,
    parse_destination, parse_lock_token, parse_overwrite,
};

/// The `webdav_fields` fuzz target.
pub fn webdav_fields(data: &[u8]) {
    if let Ok(depth) = Depth::parse(data) {
        assert_eq!(Depth::parse(depth.as_str().as_bytes()), Ok(depth));
    }
    if let Ok(list) = Timeout::parse_list(data) {
        let written = Timeout::list_to_string(&list);
        assert_eq!(
            Timeout::parse_list(written.as_bytes()),
            Ok(list),
            "{written}"
        );
    }
    if let Ok(overwrite) = parse_overwrite(data) {
        assert_eq!(
            parse_overwrite(overwrite_value(overwrite).as_bytes()),
            Ok(overwrite)
        );
    }
    if let Ok(reference) = SimpleRef::parse(data) {
        assert_eq!(reference.as_str().as_bytes(), data);
        assert_eq!(
            SimpleRef::parse(reference.to_string().as_bytes()),
            Ok(reference)
        );
    }
    if let Ok(destination) = parse_destination(data) {
        let written = destination.to_string();
        assert_eq!(parse_destination(written.as_bytes()), Ok(destination));
    }
    if let Ok(token) = parse_lock_token(data) {
        let written = lock_token_value(&token).expect("a read token can be written");
        assert_eq!(parse_lock_token(written.as_bytes()), Ok(token));
    }
    if let Ok(classes) = parse_dav(data) {
        let written = dav_value(&classes).expect("read classes can be written");
        assert_eq!(parse_dav(written.as_bytes()), Ok(classes), "{written}");
    }
    if let Ok(header) = IfHeader::parse(data) {
        let written = header.to_string();
        let again = IfHeader::parse(written.as_bytes()).expect("a written If parses");
        // Entity tags with obs-text are written lossily, as U+FFFD; the
        // writer is stable either way.
        if !written.contains('\u{fffd}') {
            assert_eq!(again, header, "{written}");
        }
        assert_eq!(again.to_string(), written);
    }
}
