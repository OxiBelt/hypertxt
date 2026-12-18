//! `POST` to add collection members (RFC 5995): a collection's own URI is
//! its Add-Member URI.

use std::io;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use whitetext_core::webdav::xml::{Element, Name};
use whitetext_core::webdav::{IfHeader, Write};
use whitetext_core::webdav_add_member::{
    ADD_MEMBER, add_member_element, decode_slug, slug_segment,
};

use super::path::{self, DavPath};
use super::prefer::Wanted;
use super::{Exchange, Found, Inner, io_error, status, unique};
use crate::{Body, HeaderName, HeaderValue, Response, StatusCode};

/// `DAV:supported-live-property-set` (RFC 3253 §3.1.4), which RFC 5995
/// §3.2.1 asks servers of `DAV:add-member` to report.
pub(super) const SUPPORTED_LIVE_PROPERTY_SET: Name = Name::dav("supported-live-property-set");

/// How many names derived from a `Slug` the server tries before it makes
/// one up.
const SLUG_TRIES: u32 = 100;

/// Whether `name` is a property of this module, which clients cannot
/// change.
pub(super) fn is_add_member_property(name: &Name) -> bool {
    *name == ADD_MEMBER || *name == SUPPORTED_LIVE_PROPERTY_SET
}

/// `DAV:add-member` of the collection `path`: its own URI.
pub(super) fn add_member_property(path: &DavPath) -> Element {
    add_member_element(&path.href(true))
}

/// `DAV:supported-live-property-set` listing `names`.
pub(super) fn supported_live_property_set(names: &[Name]) -> Element {
    let mut set = Element::new(SUPPORTED_LIVE_PROPERTY_SET);
    for name in names {
        let prop = Element::new(Name::dav("prop")).with_child(Element::new(name.clone()));
        set = set.with_child(Element::new(Name::dav("supported-live-property")).with_child(prop));
    }
    set
}

impl Inner {
    /// `POST` to a collection: stores the body as a new member, named
    /// after the `Slug` field when it makes a usable name that is free
    /// (with `-2`, `-3` and so on before its extension otherwise), or a
    /// name the server makes up, and answers 201 (Created) with its
    /// `Location`. `POST` to a file, or to a calendar or address book
    /// collection, gets 405 (Method Not Allowed); to a scheduling Outbox
    /// it is a busy time request (RFC 6638 §5). The member is linked to
    /// its name, so the file system must support hard links.
    pub(super) async fn add_member(
        &self,
        exchange: Exchange,
    ) -> Result<Response<Body>, Response<Body>> {
        #[cfg(feature = "caldav-scheduling")]
        if self.schedules() && self.scheduling().mailbox(&exchange.path).is_some() {
            return self.post(exchange).await;
        }
        let declared = exchange
            .head
            .headers
            .get(HeaderName::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok());
        if declared.is_some_and(|length| length > self.max_put) {
            return Err(status(StatusCode::CONTENT_TOO_LARGE));
        }
        match self.find(&exchange.path).await? {
            Found::Collection(_) => {}
            Found::File(_) => return Err(status(StatusCode::METHOD_NOT_ALLOWED)),
            _ => return Err(status(StatusCode::NOT_FOUND)),
        }
        // The objects of typed collections are checked as they are
        // stored, which a `POST` does not do.
        #[cfg(any(feature = "caldav", feature = "carddav"))]
        if self.typed_collections() && self.collection(&exchange.path).await?.is_some() {
            return Err(status(StatusCode::METHOD_NOT_ALLOWED));
        }
        // The locks of the collection cover its new members.
        let probe = exchange.path.join(&made_up_name());
        #[cfg(feature = "caldav-scheduling")]
        self.check_mailbox_write(&probe, false)?;
        let wanted = Wanted::of(&exchange.head, None);
        let conditions = self.check_if(&exchange).await?;
        let slug = exchange
            .single(HeaderName::SLUG)?
            .and_then(|value| decode_slug(value.as_bytes()))
            .and_then(|text| slug_name(&text));
        self.check_locks(conditions.as_ref(), &[(&probe, Write::Create)])?;
        let allowance = self.allowance_for(0, declared).await?;
        // The body goes to a staged file, which then gets a name by a
        // link that fails when the name is taken: a POST never replaces
        // another resource, and a failed one leaves no member behind.
        let staged = self.stage(&probe, exchange.body, allowance).await?;
        let member = self
            .link(
                &exchange.path,
                staged.path(),
                slug.as_deref(),
                conditions.as_ref(),
            )
            .await;
        staged.discard().await;
        let member = member?;
        // A new resource has no dead properties of an old one.
        self.dead().remove_tree(&member);
        self.record_changed(&member);
        let mut response = self.stored(&member, true, wanted).await;
        if let Ok(location) = HeaderValue::from_vec(member.href(false).into_bytes()) {
            response
                .headers_mut()
                .insert(HeaderName::LOCATION, location);
        }
        Ok(response)
    }

    /// Links `file` into the collection `path` under the first free name:
    /// the slug's, numbered, then names the server makes up. Names the
    /// file system refuses, such as ones too long, are passed over.
    async fn link(
        &self,
        path: &DavPath,
        file: &Path,
        slug: Option<&str>,
        conditions: Option<&IfHeader>,
    ) -> Result<DavPath, Response<Body>> {
        // The collection may have become a typed one, by a `MOVE` or
        // `COPY` onto it, since the request looked; its writes are held
        // while it is checked again and the member goes in.
        let _writing = self.hold_writes().await;
        #[cfg(any(feature = "caldav", feature = "carddav"))]
        if _writing.is_some() && self.collection(path).await?.is_some() {
            return Err(status(StatusCode::CONFLICT));
        }
        let from_slug = slug
            .into_iter()
            .flat_map(|slug| (1..=SLUG_TRIES).map(move |n| numbered(slug, n)));
        let made_up = std::iter::repeat_with(made_up_name).take(16);
        for name in from_slug.chain(made_up) {
            if !path::is_name(&name) {
                continue;
            }
            let member = path.join(&name);
            self.check_locks(conditions, &[(&member, Write::Create)])?;
            match tokio::fs::hard_link(file, member.file(&self.root)).await {
                Ok(()) => return Ok(member),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::AlreadyExists
                            | io::ErrorKind::InvalidFilename
                            | io::ErrorKind::InvalidInput
                    ) => {}
                Err(error) => return Err(io_error(error)),
            }
        }
        Err(status(StatusCode::CONFLICT))
    }
}

/// The file name a `Slug` suggests: its text without surrounding
/// whitespace, if it is one path segment the server may use.
fn slug_name(text: &str) -> Option<String> {
    // Refuses text that hides or reorders characters, and dot segments.
    slug_segment(text)?;
    let name = text.trim();
    path::is_name(name).then(|| name.to_owned())
}

/// `name` for the first try, then `name-n` with `name`'s extension after
/// it.
fn numbered(name: &str, n: u32) -> String {
    if n == 1 {
        return name.to_owned();
    }
    match name.rfind('.') {
        Some(dot) if dot > 0 => format!("{}-{n}{}", &name[..dot], &name[dot..]),
        _ => format!("{name}-{n}"),
    }
}

/// A name made up by the server: the time and a counter.
fn made_up_name() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    format!("{nanos:x}-{:x}", unique())
}

#[cfg(test)]
mod tests {
    use super::{numbered, slug_name};

    #[test]
    fn names_from_slugs() {
        assert_eq!(slug_name(" Report 1.txt ").as_deref(), Some("Report 1.txt"));
        assert_eq!(slug_name("a/b"), None);
        assert_eq!(slug_name(".."), None);
        assert_eq!(slug_name("a\u{202e}b"), None);
        assert_eq!(numbered("a.txt", 1), "a.txt");
        assert_eq!(numbered("a.txt", 2), "a-2.txt");
        assert_eq!(numbered(".profile", 3), ".profile-3");
        assert_eq!(numbered("notes", 2), "notes-2");
    }
}
