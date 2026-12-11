//! `PROPFIND` and `PROPPATCH` (RFC 4918 §9.1, §9.2).

use std::fs::Metadata;

use hypertxt_core::webdav::xml::{Element, Name};
use hypertxt_core::webdav::{
    Condition, Depth, MultiStatus, PropFind, PropPatch, PropStat, Response as DavResponse,
    condition, property,
};

use super::path::DavPath;
use super::{Exchange, Found, Inner, error, etag, status, xml};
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
        let body = self.xml_body(exchange.body).await?;
        let request =
            PropFind::parse(&body, &self.limits).map_err(|_| status(StatusCode::BAD_REQUEST))?;
        let mut responses = Vec::new();
        if let Some(metadata) = found.metadata() {
            responses.push(self.describe(&exchange.path, metadata, &request));
        }
        if depth == Depth::One && matches!(found, Found::Collection(_)) {
            for (name, _) in self.members(&exchange.path).await? {
                let member = exchange.path.join(&name);
                // A member that went away or turned into a link meanwhile.
                if let Ok(found) = self.find(&member).await
                    && let Some(metadata) = found.metadata()
                {
                    responses.push(self.describe(&member, metadata, &request));
                }
            }
        }
        let answer = MultiStatus {
            responses,
            description: None,
        };
        match answer.to_element() {
            Ok(element) => Ok(xml(StatusCode::MULTI_STATUS, &element)),
            Err(_) => Err(status(StatusCode::INTERNAL_SERVER_ERROR)),
        }
    }

    /// The response for one resource.
    fn describe(&self, path: &DavPath, metadata: &Metadata, request: &PropFind) -> DavResponse {
        let live = live(metadata);
        let dead = self.dead();
        let collection = metadata.is_dir();
        let mut found = Vec::new();
        let mut missing = Vec::new();
        match request {
            PropFind::PropName => {
                found.extend(live.iter().map(|p| Element::new(p.name.clone())));
                found.extend(dead.get(path).map(|p| Element::new(p.name.clone())));
            }
            PropFind::AllProp { .. } => {
                // `DAV:include` names only live properties left out of
                // allprop; the server has none.
                found.extend(live);
                found.extend(dead.get(path).cloned());
            }
            PropFind::Prop(names) => {
                for name in names {
                    let value = live
                        .iter()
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
        self.check_if(&exchange).await?;
        let path = exchange.path.clone();
        let body = self.xml_body(exchange.body).await?;
        let instructions =
            PropPatch::parse(&body, &self.limits).map_err(|_| status(StatusCode::BAD_REQUEST))?;
        let mut names = Vec::new();
        let mut changes = Vec::new();
        for instruction in instructions {
            match instruction {
                PropPatch::Set(element) => {
                    names.push(element.name.clone());
                    changes.push((element.name.clone(), Some(element)));
                }
                PropPatch::Remove(name) => {
                    names.push(name.clone());
                    changes.push((name, None));
                }
            }
        }
        let protected: Vec<&Name> = names.iter().filter(|n| PROTECTED.contains(n)).collect();
        let (failed, code, conditions) = if !protected.is_empty() {
            let condition = Condition::new(condition::CANNOT_MODIFY_PROTECTED_PROPERTY);
            (protected, StatusCode::FORBIDDEN, vec![condition])
        } else if self.dead().apply(&path, changes).is_err() {
            (
                names.iter().collect(),
                StatusCode::INSUFFICIENT_STORAGE,
                Vec::new(),
            )
        } else {
            (Vec::new(), StatusCode::OK, Vec::new())
        };
        let mut propstats = Vec::new();
        if failed.is_empty() {
            let all = names.iter().map(|n| Element::new(n.clone())).collect();
            propstats.push(PropStat::new(all, StatusCode::OK));
        } else {
            let mut stat = PropStat::new(
                failed.iter().map(|n| Element::new((*n).clone())).collect(),
                code,
            );
            stat.error = conditions;
            propstats.push(stat);
            // The others fail because these did (§9.2.1, 424).
            let others: Vec<Element> = names
                .iter()
                .filter(|n| !failed.contains(n))
                .map(|n| Element::new(n.clone()))
                .collect();
            if !others.is_empty() {
                propstats.push(PropStat::new(others, StatusCode::FAILED_DEPENDENCY));
            }
        }
        let answer = MultiStatus {
            responses: vec![DavResponse::propstat(path.href(collection), propstats)],
            description: None,
        };
        match answer.to_element() {
            Ok(element) => Ok(xml(StatusCode::MULTI_STATUS, &element)),
            Err(_) => Err(status(StatusCode::INTERNAL_SERVER_ERROR)),
        }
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
            crate::date::imf_fixdate(modified),
        ));
    }
    if let Ok(created) = metadata.created() {
        properties.push(text(property::CREATIONDATE, crate::date::rfc3339(created)));
    }
    properties
}
