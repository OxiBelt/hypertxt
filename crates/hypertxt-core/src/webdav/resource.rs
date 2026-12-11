//! The common properties of a resource, read from a `PROPFIND` answer
//! (RFC 4918 §15).

use alloc::string::String;
use alloc::vec::Vec;

use super::multistatus::{MultiStatus, Outcome, Response};
use super::propfind::{PropFind, property};
use super::xml::{Element, Name};

/// A resource as a `PROPFIND` answer describes it: its URL and the live
/// properties of RFC 4918 that most clients use, with every property the
/// server returned with 200 (OK) in [`properties`](Self::properties).
///
/// Values are read as the server wrote them, without the whitespace
/// around them; a value that does not parse, such as a content length
/// that is not a number, is `None`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Resource {
    /// The `DAV:href` of the resource.
    pub href: String,
    /// Whether `DAV:resourcetype` holds `DAV:collection`.
    pub is_collection: bool,
    /// `DAV:getcontentlength`.
    pub content_length: Option<u64>,
    /// `DAV:getcontenttype`.
    pub content_type: Option<String>,
    /// `DAV:getetag`, an entity tag with its quotes.
    pub etag: Option<String>,
    /// `DAV:getlastmodified`, an HTTP date as written.
    pub last_modified: Option<String>,
    /// `DAV:creationdate`, an RFC 3339 date and time as written.
    pub creation_date: Option<String>,
    /// `DAV:displayname`.
    pub display_name: Option<String>,
    /// The properties returned with 200 (OK).
    pub properties: Vec<Element>,
}

impl Resource {
    /// The `PROPFIND` request for the properties a `Resource` reads.
    pub fn propfind() -> PropFind {
        PropFind::Prop(alloc::vec![
            property::RESOURCETYPE,
            property::GETCONTENTLENGTH,
            property::GETCONTENTTYPE,
            property::GETETAG,
            property::GETLASTMODIFIED,
            property::CREATIONDATE,
            property::DISPLAYNAME,
        ])
    }

    /// Reads one response of a `PROPFIND` answer; `None` for a response
    /// with a status instead of properties, such as 404 (Not Found) for
    /// a member that went away.
    pub fn from_response(response: &Response) -> Option<Self> {
        let Outcome::PropStat(propstats) = &response.outcome else {
            return None;
        };
        let href = response.hrefs.first()?.clone();
        let properties: Vec<Element> = propstats
            .iter()
            .filter(|propstat| propstat.status.as_u16() == 200)
            .flat_map(|propstat| propstat.properties.iter().cloned())
            .collect();
        let value = |name: &Name| -> Option<String> {
            let text = properties.iter().find(|p| p.name == *name)?.text();
            let text = text.trim_matches(|c| matches!(c, ' ' | '\t' | '\r' | '\n'));
            (!text.is_empty()).then(|| String::from(text))
        };
        Some(Self {
            is_collection: properties
                .iter()
                .find(|p| p.name == property::RESOURCETYPE)
                .is_some_and(|p| p.dav_child("collection").is_some()),
            content_length: value(&property::GETCONTENTLENGTH)
                .filter(|v| v.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|v| v.parse().ok()),
            content_type: value(&property::GETCONTENTTYPE),
            etag: value(&property::GETETAG),
            last_modified: value(&property::GETLASTMODIFIED),
            creation_date: value(&property::CREATIONDATE),
            display_name: value(&property::DISPLAYNAME),
            href,
            properties,
        })
    }

    /// Reads every response of a `PROPFIND` answer that carries
    /// properties.
    pub fn list(answer: &MultiStatus) -> Vec<Self> {
        answer
            .responses
            .iter()
            .filter_map(Self::from_response)
            .collect()
    }

    /// The property named `name`, if the server returned it with 200 (OK).
    pub fn property(&self, name: &Name) -> Option<&Element> {
        self.properties.iter().find(|p| p.name == *name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::webdav::xml::Limits;

    #[test]
    fn reads_a_propfind_answer() {
        // RFC 4918 §9.1.6, shortened, with a 404 propstat and a member
        // that went away.
        let body = br#"<?xml version="1.0" encoding="utf-8" ?>
<D:multistatus xmlns:D="DAV:" xmlns:R="http://ns.example.com/boxschema/">
  <D:response>
    <D:href>/container/</D:href>
    <D:propstat>
      <D:prop>
        <D:creationdate>1997-12-01T17:42:21-08:00</D:creationdate>
        <D:displayname>Example collection</D:displayname>
        <D:resourcetype><D:collection/></D:resourcetype>
        <R:bigbox/>
      </D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
    <D:propstat>
      <D:prop><D:getcontentlength/></D:prop>
      <D:status>HTTP/1.1 404 Not Found</D:status>
    </D:propstat>
  </D:response>
  <D:response>
    <D:href>/container/front.html</D:href>
    <D:propstat>
      <D:prop>
        <D:getcontentlength> 4525 </D:getcontentlength>
        <D:getcontenttype>text/html</D:getcontenttype>
        <D:getetag>"zzyzx"</D:getetag>
        <D:getlastmodified>Mon, 12 Jan 1998 09:25:56 GMT</D:getlastmodified>
        <D:resourcetype/>
      </D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
  </D:response>
  <D:response>
    <D:href>/container/gone</D:href>
    <D:status>HTTP/1.1 404 Not Found</D:status>
  </D:response>
</D:multistatus>"#;
        let answer = MultiStatus::parse(body, &Limits::DEFAULT).unwrap();
        let resources = Resource::list(&answer);
        assert_eq!(resources.len(), 2);
        let container = &resources[0];
        assert_eq!(container.href, "/container/");
        assert!(container.is_collection);
        assert_eq!(container.content_length, None);
        assert_eq!(
            container.display_name.as_deref(),
            Some("Example collection")
        );
        assert_eq!(
            container.creation_date.as_deref(),
            Some("1997-12-01T17:42:21-08:00")
        );
        let bigbox = Name::new("http://ns.example.com/boxschema/", "bigbox");
        assert!(container.property(&bigbox).is_some());
        assert!(container.property(&property::GETCONTENTLENGTH).is_none());
        let front = &resources[1];
        assert!(!front.is_collection);
        assert_eq!(front.content_length, Some(4525));
        assert_eq!(front.content_type.as_deref(), Some("text/html"));
        assert_eq!(front.etag.as_deref(), Some("\"zzyzx\""));
        assert_eq!(
            front.last_modified.as_deref(),
            Some("Mon, 12 Jan 1998 09:25:56 GMT")
        );
    }

    #[test]
    fn bad_lengths_are_none() {
        for bad in ["-1", "+1", "1e3", "99999999999999999999999"] {
            let body = alloc::format!(
                "<D:multistatus xmlns:D='DAV:'><D:response><D:href>/a</D:href>\
                 <D:propstat><D:prop><D:getcontentlength>{bad}</D:getcontentlength>\
                 </D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat>\
                 </D:response></D:multistatus>"
            );
            let answer = MultiStatus::parse(body.as_bytes(), &Limits::DEFAULT).unwrap();
            assert_eq!(Resource::list(&answer)[0].content_length, None, "{bad}");
        }
        assert!(matches!(Resource::propfind(), PropFind::Prop(names) if names.len() == 7));
    }
}
