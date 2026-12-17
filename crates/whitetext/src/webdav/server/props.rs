//! `PROPFIND` and `PROPPATCH` (RFC 4918 §9.1, §9.2).

use std::fs::Metadata;
use std::time::{SystemTime, UNIX_EPOCH};

use whitetext_core::webdav::report::{EXPAND_PROPERTY, SUPPORTED_REPORT_SET, SupportedReportSet};
use whitetext_core::webdav::xml::{Element, Name};
use whitetext_core::webdav::{
    Condition, Depth, MultiStatus, PropFind, PropPatch, PropStat, Response as DavResponse, Write,
    condition, property,
};

use super::path::DavPath;
use super::prefer::{self, Wanted};
use super::{Exchange, Found, Inner, error, etag, status, xml};
use crate::{Body, HeaderName, Response, StatusCode};

/// The live properties the server computes and clients cannot change,
/// besides those of [`Inner::on_request`].
const PROTECTED: [Name; 9] = [
    property::RESOURCETYPE,
    property::GETCONTENTLENGTH,
    property::GETLASTMODIFIED,
    property::GETETAG,
    property::CREATIONDATE,
    property::LOCKDISCOVERY,
    property::SUPPORTEDLOCK,
    property::RESOURCE_ID,
    property::PARENT_SET,
];

impl Inner {
    /// `PROPFIND` with depth 0 or 1; depth infinity is refused with
    /// `DAV:propfind-finite-depth` (§9.1).
    pub(super) async fn propfind(
        &self,
        exchange: Exchange,
    ) -> Result<Response<Body>, Response<Body>> {
        let depth = match exchange.single(HeaderName::DEPTH)? {
            Some(value) => {
                Depth::parse(value.as_bytes()).map_err(|_| status(StatusCode::BAD_REQUEST))?
            }
            None => Depth::Infinity,
        };
        if depth == Depth::Infinity {
            let condition = Condition::new(condition::PROPFIND_FINITE_DEPTH);
            return Err(error(StatusCode::FORBIDDEN, &[condition]));
        }
        let wanted = Wanted::of(&exchange.head, Some(depth));
        let found = self.find(&exchange.path).await?;
        if !found.exists() {
            return Err(status(StatusCode::NOT_FOUND));
        }
        self.check_if(&exchange).await?;
        let body = self.xml_body(exchange.body).await?;
        let request =
            PropFind::parse(&body, &self.limits).map_err(|_| status(StatusCode::BAD_REQUEST))?;
        let costly = self.costly(&request).await;
        let mut responses = Vec::new();
        if let Some(metadata) = found.metadata()
            && !wanted.noroot
        {
            responses.push(self.describe(&exchange.path, metadata, &request, &costly));
        }
        if depth == Depth::One && matches!(found, Found::Collection(_)) {
            for member in self.members(&exchange.path, true).await?.members {
                let path = exchange.path.join(&member.name);
                responses.push(self.describe(&path, &member.metadata, &request, &costly));
            }
        }
        let mut answer = MultiStatus {
            responses,
            description: None,
        };
        wanted.minimize(&mut answer);
        let mut response = multistatus(&answer)?;
        prefer::applied(&mut response, &prefer::applied_to_multistatus(wanted));
        Ok(response)
    }

    /// The response for one resource. Properties of `costly` not yet
    /// computed are computed here, blocking: an asynchronous caller
    /// computes them first ([`Inner::costly`]).
    pub(super) fn describe(
        &self,
        path: &DavPath,
        metadata: &Metadata,
        request: &PropFind,
        costly: &Costly,
    ) -> DavResponse {
        let mut live = live(metadata);
        live.extend(self.lock_properties(path));
        let dead = self.dead();
        let collection = metadata.is_dir();
        let mut found = Vec::new();
        let mut missing = Vec::new();
        match request {
            PropFind::PropName => {
                found.extend(live.iter().map(|p| Element::new(p.name.clone())));
                found.extend(
                    self.on_request_names(metadata)
                        .into_iter()
                        .map(Element::new),
                );
                found.extend(dead.get(path).map(|p| Element::new(p.name.clone())));
            }
            PropFind::AllProp { include } => {
                found.extend(live);
                found.extend(self.on_request(path, metadata, include, costly));
                found.extend(dead.get(path).cloned());
            }
            PropFind::Prop(names) => {
                let asked = self.on_request(path, metadata, names, costly);
                for name in names {
                    let value = live
                        .iter()
                        .chain(&asked)
                        .find(|p| p.name == *name)
                        .or_else(|| dead.find(path, name));
                    match value {
                        Some(value) => found.push(value.clone()),
                        None => missing.push(Element::new(name.clone())),
                    }
                }
            }
        }
        let mut propstats = Vec::new();
        if !found.is_empty() || missing.is_empty() {
            propstats.push(PropStat::new(found, StatusCode::OK));
        }
        if !missing.is_empty() {
            propstats.push(PropStat::new(missing, StatusCode::NOT_FOUND));
        }
        DavResponse::propstat(path.href(collection), propstats)
    }

    /// `PROPPATCH`: changes dead properties, all or none. Live properties
    /// are protected (§9.2, `DAV:cannot-modify-protected-property`).
    pub(super) async fn proppatch(
        &self,
        exchange: Exchange,
    ) -> Result<Response<Body>, Response<Body>> {
        let found = self.find(&exchange.path).await?;
        let Some(metadata) = found.metadata() else {
            return Err(status(StatusCode::NOT_FOUND));
        };
        let collection = metadata.is_dir();
        let wanted = Wanted::of(&exchange.head, None);
        let submitted = self.check_if(&exchange).await?;
        self.check_locks(submitted.as_ref(), &[(&exchange.path, Write::Content)])?;
        let path = exchange.path.clone();
        let body = self.xml_body(exchange.body).await?;
        let instructions =
            PropPatch::parse(&body, &self.limits).map_err(|_| status(StatusCode::BAD_REQUEST))?;
        let mut names: Vec<Name> = Vec::new();
        let mut changes = Vec::new();
        for instruction in instructions {
            let (name, value) = match instruction {
                PropPatch::Set(element) => (element.name.clone(), Some(element)),
                PropPatch::Remove(name) => (name, None),
            };
            // Each property once in the answer, though changed in order.
            if !names.contains(&name) {
                names.push(name.clone());
            }
            changes.push((name, value));
        }
        let protected: Vec<&Name> = names.iter().filter(|n| is_protected(n)).collect();
        let propstats = if !protected.is_empty() {
            let condition = Condition::new(condition::CANNOT_MODIFY_PROTECTED_PROPERTY);
            outcome(&names, &protected, StatusCode::FORBIDDEN, vec![condition])
        } else if self.dead().apply(&path, changes).is_err() {
            let all: Vec<&Name> = names.iter().collect();
            outcome(&names, &all, StatusCode::INSUFFICIENT_STORAGE, Vec::new())
        } else {
            outcome(&names, &[], StatusCode::OK, Vec::new())
        };
        let answer = MultiStatus {
            responses: vec![DavResponse::propstat(path.href(collection), propstats)],
            description: None,
        };
        if wanted.minimal_proppatch(&answer) {
            let mut response = status(StatusCode::NO_CONTENT);
            prefer::applied(&mut response, &[("return", Some("minimal"))]);
            return Ok(response);
        }
        multistatus(&answer)
    }
}

/// Whether clients cannot change the property `name`: it is a live one.
pub(super) fn is_protected(name: &Name) -> bool {
    PROTECTED.contains(name) || is_on_request(name)
}

/// The propstats of a change of the properties `names`, all or none: all
/// with 200 (OK) if nothing `failed`, else `failed` with `code` and
/// `conditions` and the others with 424 (Failed Dependency), since they
/// fail because these did (RFC 4918 §9.2.1).
pub(super) fn outcome(
    names: &[Name],
    failed: &[&Name],
    code: StatusCode,
    conditions: Vec<Condition>,
) -> Vec<PropStat> {
    if failed.is_empty() {
        let all = names.iter().map(|n| Element::new(n.clone())).collect();
        return vec![PropStat::new(all, StatusCode::OK)];
    }
    let mut stat = PropStat::new(
        failed.iter().map(|n| Element::new((*n).clone())).collect(),
        code,
    );
    stat.error = conditions;
    let mut propstats = vec![stat];
    let others: Vec<Element> = names
        .iter()
        .filter(|n| !failed.contains(n))
        .map(|n| Element::new(n.clone()))
        .collect();
    if !others.is_empty() {
        propstats.push(PropStat::new(others, StatusCode::FAILED_DEPENDENCY));
    }
    propstats
}

/// A 207 (Multi-Status) response with `answer`.
pub(super) fn multistatus(answer: &MultiStatus) -> Result<Response<Body>, Response<Body>> {
    match answer.to_element() {
        Ok(element) => Ok(xml(StatusCode::MULTI_STATUS, &element)),
        Err(_) => Err(status(StatusCode::INTERNAL_SERVER_ERROR)),
    }
}

/// Whether `name` is a live property of [`Inner::on_request`], which
/// clients cannot change.
fn is_on_request(name: &Name) -> bool {
    #[cfg(feature = "webdav-quota")]
    if super::quota::is_quota_property(name) {
        return true;
    }
    #[cfg(feature = "webdav-add-member")]
    if super::add_member::is_add_member_property(name) {
        return true;
    }
    #[cfg(feature = "webdav-search")]
    if *name == whitetext_core::webdav_search::SUPPORTED_QUERY_GRAMMAR_SET {
        return true;
    }
    *name == SUPPORTED_REPORT_SET
}

/// The values of live properties that cost a walk of the tree, computed
/// at most once for a request.
#[derive(Debug, Default)]
pub(super) struct Costly {
    /// The total size of the files of the tree, if it was walked:
    /// `None` inside for a tree too large to walk.
    #[cfg(feature = "webdav-quota")]
    pub(super) usage: std::sync::OnceLock<Option<u64>>,
}

impl Inner {
    /// The properties of [`Costly`] that `request` needs, computed off the
    /// runtime's threads.
    pub(super) async fn costly(&self, request: &PropFind) -> Costly {
        let costly = Costly::default();
        #[cfg(feature = "webdav-quota")]
        {
            let names = match request {
                PropFind::Prop(names) | PropFind::AllProp { include: names } => names.as_slice(),
                PropFind::PropName => &[],
            };
            if names.iter().any(super::quota::is_quota_property) {
                let _ = costly.usage.set(self.usage(false).await);
            }
        }
        #[cfg(not(feature = "webdav-quota"))]
        let _ = request;
        costly
    }

    /// The names of the live properties of a file or collection that
    /// `DAV:allprop` leaves out, as the RFCs that define them ask (RFC
    /// 3253 §3.1, RFC 4331 §2): they are reported when named, in
    /// `DAV:include` too, and by `DAV:propname`.
    fn on_request_names(&self, metadata: &Metadata) -> Vec<Name> {
        #[allow(unused_mut)]
        let mut names = vec![SUPPORTED_REPORT_SET];
        #[cfg(feature = "webdav-quota")]
        names.extend(self.quota_names(metadata));
        #[cfg(feature = "webdav-add-member")]
        {
            use super::add_member::SUPPORTED_LIVE_PROPERTY_SET;
            use whitetext_core::webdav_add_member::ADD_MEMBER;
            if metadata.is_dir() {
                names.push(ADD_MEMBER);
            }
            names.push(SUPPORTED_LIVE_PROPERTY_SET);
        }
        #[cfg(feature = "webdav-search")]
        if metadata.is_dir() {
            names.push(whitetext_core::webdav_search::SUPPORTED_QUERY_GRAMMAR_SET);
        }
        #[cfg(not(any(
            feature = "webdav-quota",
            feature = "webdav-add-member",
            feature = "webdav-search"
        )))]
        let _ = metadata;
        names
    }

    /// The values of the properties of [`Inner::on_request_names`] that
    /// are in `wanted`.
    fn on_request(
        &self,
        path: &DavPath,
        metadata: &Metadata,
        wanted: &[Name],
        costly: &Costly,
    ) -> Vec<Element> {
        let mut values = Vec::new();
        if wanted.contains(&SUPPORTED_REPORT_SET) {
            values.push(SupportedReportSet(vec![EXPAND_PROPERTY]).to_element());
        }
        #[cfg(feature = "webdav-quota")]
        values.extend(self.quota_properties(metadata, wanted, costly));
        #[cfg(not(feature = "webdav-quota"))]
        let _ = costly;
        #[cfg(feature = "webdav-add-member")]
        {
            use super::add_member::{
                SUPPORTED_LIVE_PROPERTY_SET, add_member_property, supported_live_property_set,
            };
            use whitetext_core::webdav_add_member::ADD_MEMBER;
            if metadata.is_dir() && wanted.contains(&ADD_MEMBER) {
                values.push(add_member_property(path));
            }
            if wanted.contains(&SUPPORTED_LIVE_PROPERTY_SET) {
                let mut names: Vec<Name> = live(metadata).iter().map(|p| p.name.clone()).collect();
                names.extend([property::LOCKDISCOVERY, property::SUPPORTEDLOCK]);
                names.extend(self.on_request_names(metadata));
                values.push(supported_live_property_set(&names));
            }
        }
        #[cfg(feature = "webdav-search")]
        {
            use whitetext_core::webdav_search::{
                BASICSEARCH, SUPPORTED_QUERY_GRAMMAR_SET, SupportedQueryGrammarSet,
            };
            if metadata.is_dir() && wanted.contains(&SUPPORTED_QUERY_GRAMMAR_SET) {
                values.push(SupportedQueryGrammarSet(vec![BASICSEARCH]).to_element());
            }
        }
        #[cfg(not(feature = "webdav-add-member"))]
        let _ = path;
        #[cfg(not(any(feature = "webdav-add-member", feature = "webdav-search")))]
        let _ = metadata;
        values
    }
}

/// The live properties of a file or collection.
fn live(metadata: &Metadata) -> Vec<Element> {
    let text = |name: Name, value: String| Element::new(name).with_text(value);
    let mut properties = Vec::new();
    let mut resourcetype = Element::new(property::RESOURCETYPE);
    if metadata.is_dir() {
        resourcetype = resourcetype.with_child(Element::new(Name::dav("collection")));
    } else {
        properties.push(text(property::GETCONTENTLENGTH, metadata.len().to_string()));
    }
    properties.push(resourcetype);
    properties.push(text(property::GETETAG, etag(metadata)));
    if let Ok(modified) = metadata.modified() {
        properties.push(text(
            property::GETLASTMODIFIED,
            crate::clock::from_system_time(modified).to_string(),
        ));
    }
    if let Ok(created) = metadata.created() {
        properties.push(text(property::CREATIONDATE, rfc3339(created)));
    }
    properties
}

/// Formats `time` as an RFC 3339 date and time in UTC, such as
/// `1994-11-06T08:49:37Z`, the form of WebDAV's `DAV:creationdate` (RFC
/// 4918 §15.1). Times before 1970 format as the epoch.
fn rfc3339(time: SystemTime) -> String {
    let secs = time.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let (year, month, day) = civil_from_days(secs / 86_400);
    let rem = secs % 86_400;
    let (hour, minute, second) = (rem / 3600, rem / 60 % 60, rem % 60);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// The proleptic Gregorian date of a day count from 1970-01-01 (Howard
/// Hinnant's `civil_from_days`).
fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::rfc3339;

    #[test]
    fn formats_rfc3339() {
        let at = |secs| rfc3339(UNIX_EPOCH + Duration::from_secs(secs));
        assert_eq!(at(0), "1970-01-01T00:00:00Z");
        assert_eq!(at(784_111_777), "1994-11-06T08:49:37Z");
        assert_eq!(at(951_782_400), "2000-02-29T00:00:00Z");
    }
}
