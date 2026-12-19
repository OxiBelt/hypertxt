//! The steps of the WebDAV extensions (profile `extensions`, the whitetext
//! server's): extended `MKCOL` (RFC 5689), quotas (RFC 4331), `POST` to
//! collections (RFC 5995), the expand-property `REPORT` (RFC 3253 §3.8),
//! `SEARCH` (RFC 5323) and a minimal `PROPPATCH` (RFC 8144).

use whitetext::webdav::report::{ExpandItem, ExpandProperty};
use whitetext::webdav::xml::{self, Element, Name};
use whitetext::webdav::{DavError, Depth, PropFind, Resource};
use whitetext::webdav::{Outcome, PropPatch, property};
use whitetext::webdav_mkcol::{EXTENDED_MKCOL, ExtendedMkcol};
use whitetext::webdav_search::{BASICSEARCH_URI, BasicSearch};
use whitetext::{Body, HeaderName, HeaderValue, Method, Request, RequestHead, StatusCode, Uri};

use super::{CONTENT, Failure, NAMESPACE, Steps, fail};

/// The slug of the member the `post` step adds (`POST_SLUG` in
/// `tests/e2e/extensions.py`).
const POST_SLUG: &str = "note.txt";

impl Steps {
    /// Runs the steps of the extensions, writing the name of each that
    /// passed to `out`.
    pub(super) async fn extensions(&self, out: &mut Vec<&'static str>) -> Result<(), Failure> {
        let classes = self
            .dav
            .options(&self.base)
            .await
            .map_err(|error| fail("options-ext", error))?;
        let grammars = self
            .dav
            .search_grammars(&self.base)
            .await
            .map_err(|error| fail("options-ext", error))?;
        if !classes.contains(&EXTENDED_MKCOL) || !grammars.iter().any(|g| g == BASICSEARCH_URI) {
            return Err(fail(
                "options-ext",
                format!("classes {classes:?}, grammars {grammars:?}"),
            ));
        }
        out.push("options-ext");
        self.mkcol_extended().await?;
        out.push("mkcol-ext");
        self.quota().await?;
        out.push("propfind-quota");
        let added = self
            .dav
            .add_member(
                &self.base,
                "text/plain",
                Body::full(CONTENT),
                Some(POST_SLUG),
            )
            .await
            .map_err(|error| fail("post", error))?;
        if added != self.url(POST_SLUG) {
            return Err(fail("post", format!("added {added}")));
        }
        out.push("post");
        self.expect_content("get-posted", POST_SLUG).await?;
        out.push("get-posted");
        self.report().await?;
        out.push("report");
        self.search().await?;
        out.push("search");
        self.proppatch_minimal().await?;
        out.push("proppatch-minimal");
        Ok(())
    }

    /// Extended `MKCOL` of `ext/` with a display name.
    async fn mkcol_extended(&self) -> Result<(), Failure> {
        let step = "mkcol-ext";
        let request = ExtendedMkcol {
            properties: vec![
                Element::new(property::RESOURCETYPE)
                    .with_child(Element::new(Name::dav("collection"))),
                Element::new(property::DISPLAYNAME).with_text("Ext"),
            ],
        };
        self.dav
            .mkcol_extended(&self.url("ext/"), &request, None)
            .await
            .map_err(|error| fail(step, error))?;
        let found = self
            .dav
            .properties(&self.url("ext/"), &[property::DISPLAYNAME])
            .await
            .map_err(|error| fail(step, error))?;
        match found.first().map(Element::text).as_deref() {
            Some("Ext") => Ok(()),
            other => Err(fail(step, format!("display name {other:?}"))),
        }
    }

    /// The quota of `ext/`: a limit, and a usage that counts `a.txt`. The
    /// whitetext server reports the usage of its whole tree; RFC 4331
    /// would also let a server count only the collection's.
    async fn quota(&self) -> Result<(), Failure> {
        let step = "propfind-quota";
        let quota = self
            .dav
            .quota(&self.url("ext/"))
            .await
            .map_err(|error| fail(step, error))?;
        match quota {
            Some(quota) if quota.available.is_some() && quota.used >= CONTENT.len() as u64 => {
                Ok(())
            }
            other => Err(fail(step, format!("{other:?}"))),
        }
    }

    /// The expand-property report of `a.txt`: its length.
    async fn report(&self) -> Result<(), Failure> {
        let step = "report";
        let request = ExpandProperty(vec![ExpandItem::new(property::GETCONTENTLENGTH)]);
        let answer = self
            .dav
            .expand_property(&self.url("a.txt"), None, &request)
            .await
            .map_err(|error| fail(step, error))?;
        let length = answer
            .responses
            .first()
            .and_then(|response| match &response.outcome {
                Outcome::PropStat(propstats) => propstats
                    .iter()
                    .flat_map(|p| &p.properties)
                    .find(|p| p.name == property::GETCONTENTLENGTH)
                    .map(Element::text),
                Outcome::Status(_) => None,
            });
        if length != Some(CONTENT.len().to_string()) {
            return Err(fail(step, format!("length {length:?}")));
        }
        Ok(())
    }

    /// `SEARCH` of the collection for files of [`CONTENT`]'s length:
    /// `a.txt` and the posted member.
    async fn search(&self) -> Result<(), Failure> {
        let step = "search";
        let text = format!(
            r#"<D:basicsearch xmlns:D="DAV:">
              <D:select><D:prop><D:getcontentlength/></D:prop></D:select>
              <D:from><D:scope><D:href>.</D:href><D:depth>1</D:depth></D:scope></D:from>
              <D:where><D:eq><D:prop><D:getcontentlength/></D:prop>
                <D:literal>{}</D:literal></D:eq></D:where>
            </D:basicsearch>"#,
            CONTENT.len()
        );
        let element = xml::parse(text.as_bytes(), &xml::Limits::DEFAULT)
            .map_err(|error| fail(step, error))?;
        let query = BasicSearch::from_element(&element).map_err(|error| fail(step, error))?;
        let answer = self
            .dav
            .basic_search(&self.base, &query)
            .await
            .map_err(|error| fail(step, error))?;
        let mut names: Vec<&str> = answer
            .responses
            .iter()
            .filter_map(|response| response.hrefs.first())
            .filter_map(|href| href.rsplit('/').next())
            .collect();
        names.sort_unstable();
        if names != ["a.txt", POST_SLUG] {
            return Err(fail(step, format!("found {names:?}")));
        }
        Ok(())
    }

    /// `PROPPATCH` of `a.txt` with `Prefer: return=minimal` (RFC 8144
    /// §2.2): 204 (No Content) with `Preference-Applied`, and the property
    /// set. [`DavClient::proppatch_minimal`] would also accept a full
    /// multi-status, so the step sends the request itself.
    ///
    /// [`DavClient::proppatch_minimal`]: whitetext::webdav::DavClient::proppatch_minimal
    async fn proppatch_minimal(&self) -> Result<(), Failure> {
        let step = "proppatch-minimal";
        let shade = Element::new(Name::new(NAMESPACE, "shade")).with_text("dark");
        let body = PropPatch::to_element(&[PropPatch::Set(shade.clone())])
            .to_document()
            .map_err(|_| fail(step, "invalid property name"))?;
        let uri =
            Uri::from_bytes(self.url("a.txt").as_bytes()).map_err(|_| fail(step, "invalid URL"))?;
        let mut head = RequestHead::from_uri(Method::PROPPATCH, uri);
        head.headers.insert(
            HeaderName::CONTENT_TYPE,
            HeaderValue::from_static("application/xml; charset=utf-8"),
        );
        head.headers.insert(
            HeaderName::PREFER,
            HeaderValue::from_static("return=minimal"),
        );
        let response = self
            .client
            .request(Request::new(head, Body::full(body)))
            .await
            .map_err(|error| fail(step, DavError::Http(error)))?;
        let status = response.status();
        let version = response.head.version;
        let applied = response
            .head
            .headers
            .get_all(&HeaderName::PREFERENCE_APPLIED)
            .any(|value| value.as_bytes().eq_ignore_ascii_case(b"return=minimal"));
        if status != StatusCode::NO_CONTENT {
            return Err(fail(step, format!("{status}, expected 204")));
        }
        if version.as_str() != self.version {
            return Err(fail(step, format!("{version}, expected {}", self.version)));
        }
        if !applied {
            return Err(fail(step, "no Preference-Applied: return=minimal"));
        }
        let request = PropFind::Prop(vec![shade.name.clone()]);
        let answer = self
            .dav
            .propfind(&self.url("a.txt"), Depth::Zero, &request)
            .await
            .map_err(|error| fail(step, error))?;
        let value = Resource::list(&answer)
            .iter()
            .find_map(|resource| resource.property(&shade.name).map(Element::text));
        match value.as_deref() {
            Some("dark") => Ok(()),
            other => Err(fail(step, format!("shade {other:?}"))),
        }
    }
}
