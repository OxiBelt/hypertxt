//! `PROPFIND` and `PROPPATCH` (RFC 4918 §9.1, §9.2).

use std::fs::Metadata;
use std::time::{SystemTime, UNIX_EPOCH};

use whitetext_core::webdav::xml::{Element, Name, Node};
use whitetext_core::webdav::{
    Condition, Depth, MultiStatus, Outcome, PropFind, PropPatch, PropStat, Response as DavResponse,
    Write, condition, property,
};

use super::live::{Facts, Live, Parents};
use super::path::DavPath;
use super::prefer::{self, Wanted};
use super::{Exchange, Found, Inner, Writing, error, etag, status, xml};
use crate::{Body, HeaderName, Response, StatusCode};

/// The live properties the server computes and clients cannot change.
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
        let found = self.find(&exchange.path).await?;
        if !found.exists() {
            return Err(status(StatusCode::NOT_FOUND));
        }
        self.check_if(&exchange).await?;
        let wanted = Wanted::of(&exchange.head, Some(depth));
        let body = self.xml_body(exchange.body).await?;
        let request =
            PropFind::parse(&body, &self.limits).map_err(|_| status(StatusCode::BAD_REQUEST))?;
        let mut responses = Vec::new();
        let mut parents = Parents::default();
        // The answer is built in memory: past its byte limit, 507.
        let mut bytes = 0usize;
        let mut charge = |response: &DavResponse| {
            bytes = bytes.saturating_add(response_size(response));
            match bytes > self.max_propfind_bytes {
                true => Err(status(StatusCode::INSUFFICIENT_STORAGE)),
                false => Ok(()),
            }
        };
        if let Some(metadata) = found.metadata()
            && !wanted.noroot
        {
            let response = self
                .describe(&exchange.path, metadata, &request, Vec::new(), &mut parents)
                .await?;
            charge(&response)?;
            responses.push(response);
        }
        if depth == Depth::One && matches!(found, Found::Collection(_)) {
            for member in self.members(&exchange.path, true).await?.members {
                let path = exchange.path.join(&member.name);
                let response = self
                    .describe_member(&path, &member.metadata, &request, &mut parents)
                    .await;
                charge(&response)?;
                responses.push(response);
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

    /// The response for one resource, with `extra`, properties a report
    /// computed, such as calendar data, when the request names them.
    pub(super) async fn describe(
        &self,
        path: &DavPath,
        metadata: &Metadata,
        request: &PropFind,
        extra: Vec<Element>,
        parents: &mut Parents,
    ) -> Result<DavResponse, Response<Body>> {
        let facts = self
            .facts(path, metadata.is_dir(), request, parents)
            .await?;
        Ok(self.describe_with(path, metadata, &facts, request, extra))
    }

    /// [`describe`](Self::describe) for a member of a listing: a member
    /// that cannot be described, such as a collection whose type file
    /// cannot be read, gets a response with the failure's status, so
    /// that it does not fail the listing.
    pub(super) async fn describe_member(
        &self,
        path: &DavPath,
        metadata: &Metadata,
        request: &PropFind,
        parents: &mut Parents,
    ) -> DavResponse {
        match self
            .describe(path, metadata, request, Vec::new(), parents)
            .await
        {
            Ok(response) => response,
            Err(failure) => {
                DavResponse::status(vec![path.href(metadata.is_dir())], failure.status())
            }
        }
    }

    /// [`describe`](Self::describe) with the facts known.
    pub(super) fn describe_with(
        &self,
        path: &DavPath,
        metadata: &Metadata,
        facts: &Facts,
        request: &PropFind,
        extra: Vec<Element>,
    ) -> DavResponse {
        let collection = metadata.is_dir();
        let mut live = Live {
            all: live(metadata),
            named: extra,
        };
        live.all.extend(self.lock_properties(path));
        self.extension_properties(path, collection, facts, request, &mut live);
        let dead = self.dead();
        let mut found = Vec::new();
        let mut missing = Vec::new();
        match request {
            PropFind::PropName => {
                let names = live.all.iter().chain(&live.named).chain(dead.get(path));
                found.extend(names.map(|p| Element::new(p.name.clone())));
            }
            PropFind::AllProp { include } => {
                // `DAV:include` names live properties left out of allprop.
                found.extend(live.all.iter().cloned());
                found.extend(dead.get(path).cloned());
                let included = live.named.iter().filter(|p| include.contains(&p.name));
                found.extend(included.cloned());
            }
            PropFind::Prop(names) => {
                for name in names {
                    let value = live.find(name).or_else(|| dead.find(path, name));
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
        mut exchange: Exchange,
    ) -> Result<Response<Body>, Response<Body>> {
        let body = self.xml_body(exchange.take_body()).await?;
        let wanted = Wanted::of(&exchange.head, None);
        // The properties of a collection may be kept in its type file,
        // which one request at a time changes: the writes are held from
        // before the checks.
        let mut writing: Writing = None;
        let collection = loop {
            let found = self.find(&exchange.path).await?;
            let Some(metadata) = found.metadata() else {
                return Err(status(StatusCode::NOT_FOUND));
            };
            if metadata.is_dir() && writing.is_none() {
                writing = self.hold_writes().await;
                if writing.is_some() {
                    continue;
                }
            }
            break metadata.is_dir();
        };
        let submitted = self.check_if(&exchange).await?;
        self.check_locks(submitted.as_ref(), &[(&exchange.path, Write::Content)])?;
        let path = exchange.path.clone();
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
        let protected: Vec<&Name> = names.iter().filter(|n| self.is_protected(n)).collect();
        let (failed, code, conditions) = if !protected.is_empty() {
            let condition = Condition::new(condition::CANNOT_MODIFY_PROTECTED_PROPERTY);
            (protected, StatusCode::FORBIDDEN, vec![condition])
        } else {
            match self.apply_patch(&path, collection, changes).await? {
                Ok(()) => (Vec::new(), StatusCode::OK, Vec::new()),
                Err(failure) => {
                    let failed = match &failure.names {
                        Some(failed) => names.iter().filter(|n| failed.contains(n)).collect(),
                        None => names.iter().collect(),
                    };
                    (failed, failure.code, failure.conditions)
                }
            }
        };
        let propstats = outcome(&names, &failed, code, conditions);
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

    /// Whether `name` is a protected live property.
    pub(super) fn is_protected(&self, name: &Name) -> bool {
        PROTECTED.contains(name) || self.extension_protects(name)
    }

    /// Applies the changes of a `PROPPATCH` to `path`, all or none: to
    /// the kept properties of a calendar or address book collection, on
    /// disk, and to dead properties. For a collection, the caller holds
    /// the writes.
    async fn apply_patch(
        &self,
        path: &DavPath,
        collection: bool,
        changes: Vec<(Name, Option<Element>)>,
    ) -> Result<Result<(), Failure>, Response<Body>> {
        let full = || Failure {
            names: None,
            code: StatusCode::INSUFFICIENT_STORAGE,
            conditions: Vec::new(),
        };
        #[cfg(any(feature = "caldav", feature = "carddav"))]
        if collection && let Some(mut typed) = self.collection(path).await? {
            let original = typed.clone();
            let mut dead = Vec::new();
            let mut kept = Vec::new();
            for (name, value) in changes {
                if !typed.kind.keeps(&name) {
                    dead.push((name, value));
                    continue;
                }
                if let Some(Err(broken)) = value.as_ref().map(|v| typed.kind.check(v)) {
                    return Ok(Err(Failure {
                        names: Some(vec![name]),
                        code: StatusCode::CONFLICT,
                        conditions: broken.into_iter().map(Condition::new).collect(),
                    }));
                }
                kept.push(name.clone());
                typed.set(&name, value);
            }
            if !kept.is_empty() {
                // Refused if the server could not read the file back.
                let Some(document) = self.storable(&typed) else {
                    return Ok(Err(Failure {
                        names: Some(kept),
                        code: StatusCode::INSUFFICIENT_STORAGE,
                        conditions: Vec::new(),
                    }));
                };
                self.write_collection(path, &document).await?;
            }
            if self.dead().apply(path, dead).is_err() {
                if !kept.is_empty()
                    && let Some(old) = self.storable(&original)
                {
                    let _ = self.write_collection(path, &old).await;
                }
                return Ok(Err(full()));
            }
            self.record_changed(path);
            return Ok(Ok(()));
        }
        let _ = collection;
        if self.dead().apply(path, changes).is_err() {
            return Ok(Err(full()));
        }
        self.record_changed(path);
        Ok(Ok(()))
    }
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

/// About how many bytes `response` takes in a multistatus body: its
/// hrefs, the names, attributes and text of its properties and
/// conditions, and a share for the markup around them, so that answers
/// built in memory can be bounded.
pub(super) fn response_size(response: &DavResponse) -> usize {
    let name = |name: &Name| 2 * name.local.len() + 8;
    let mut size = 128 + response.description.as_ref().map_or(0, String::len);
    size += response
        .hrefs
        .iter()
        .map(|href| href.len() + 16)
        .sum::<usize>();
    size += response.location.as_ref().map_or(0, String::len);
    let conditions = |conditions: &[Condition]| -> usize {
        conditions
            .iter()
            .map(|c| name(&c.name) + c.hrefs.iter().map(|h| h.len() + 16).sum::<usize>())
            .sum()
    };
    size += conditions(&response.error);
    let mut pending: Vec<&Element> = Vec::new();
    if let Outcome::PropStat(stats) = &response.outcome {
        for stat in stats {
            size += 96 + stat.description.as_ref().map_or(0, String::len);
            size += conditions(&stat.error);
            pending.extend(&stat.properties);
        }
    }
    // Without recursion: a property may be deep.
    while let Some(element) = pending.pop() {
        size = size.saturating_add(name(&element.name));
        for attribute in &element.attributes {
            size = size.saturating_add(name(&attribute.name) + attribute.value.len());
        }
        for child in &element.children {
            match child {
                Node::Element(child) => pending.push(child),
                Node::Text(text) => size = size.saturating_add(text.len()),
            }
        }
    }
    size
}

/// Why the changes of a `PROPPATCH` failed.
struct Failure {
    /// The properties that failed; `None` for all.
    names: Option<Vec<Name>>,
    code: StatusCode,
    conditions: Vec<Condition>,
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
