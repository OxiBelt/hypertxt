//! `SEARCH` (RFC 5323) with the `DAV:basicsearch` grammar over the tree.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fs::Metadata;
use std::sync::Arc;

use whitetext_core::webdav::xml::{Element, Name};
use whitetext_core::webdav::{
    Condition, Depth, MultiStatus, Outcome, PropFind, Response as DavResponse,
};
use whitetext_core::webdav_search::{
    BASICSEARCH, BasicSearch, BasicSearchSchema, Candidate, OpDesc, Operand, PropDesc,
    SEARCH_GRAMMAR_SUPPORTED, SEARCH_SCOPE_VALID, SearchRequest, Select, Truth,
    query_schema_response,
};

use super::live::Parents;
use super::path::{Base, DavPath};
use super::props::multistatus;
use super::{Exchange, Found, Inner, error, status, xml};
use crate::{Body, Response, StatusCode};

/// The most resources a search reads; beyond them the answer is
/// truncated, with 507 (Insufficient Storage) for the search arbiter
/// (RFC 5323 §2.3.1).
pub(super) const MAX_CANDIDATES: usize = 100_000;

impl Inner {
    /// `SEARCH`: a `DAV:basicsearch` query over the scopes it names, or
    /// the query schema of `DAV:basicsearch`. Queries see the properties
    /// `DAV:allprop` reports.
    pub(super) async fn search(
        self: Arc<Self>,
        exchange: Exchange,
    ) -> Result<Response<Body>, Response<Body>> {
        let found = self.find(&exchange.path).await?;
        if !found.exists() {
            return Err(status(StatusCode::NOT_FOUND));
        }
        self.check_if(&exchange).await?;
        let arbiter = exchange.path.href(matches!(found, Found::Collection(_)));
        let base = Base::new(exchange.authority().as_deref(), &arbiter);
        let body = self.xml_body(exchange.body).await?;
        let request = SearchRequest::parse(&body, &self.limits)
            .map_err(|_| status(StatusCode::BAD_REQUEST))?;
        if request.grammar().name != BASICSEARCH {
            let condition = Condition::new(SEARCH_GRAMMAR_SUPPORTED);
            return Err(error(StatusCode::UNPROCESSABLE_CONTENT, &[condition]));
        }
        let SearchRequest::Search(grammar) = request else {
            let answer = query_schema_response(&arbiter, schema().to_element());
            return Ok(xml(StatusCode::MULTI_STATUS, &answer));
        };
        let query =
            BasicSearch::from_element(&grammar).map_err(|_| status(StatusCode::BAD_REQUEST))?;
        query
            .check()
            .map_err(|_| status(StatusCode::UNPROCESSABLE_CONTENT))?;
        let select = match &query.select {
            Select::AllProp => PropFind::AllProp {
                include: Vec::new(),
            },
            Select::Prop(names) => PropFind::Prop(names.clone()),
        };
        let (resources, truncated) = self.scan(&query, &base).await?;
        // Up to MAX_CANDIDATES resources to describe, test and sort: work
        // for a blocking thread, which waits on the runtime for the
        // descriptions.
        let inner = self.clone();
        let runtime = tokio::runtime::Handle::current();
        let answer = tokio::task::spawn_blocking(move || {
            inner.evaluate(&query, &select, resources, &runtime)
        })
        .await;
        let mut responses = match answer {
            Ok(answer) => answer?,
            Err(_) => return Err(status(StatusCode::INTERNAL_SERVER_ERROR)),
        };
        if truncated {
            responses.push(DavResponse::status(
                vec![arbiter],
                StatusCode::INSUFFICIENT_STORAGE,
            ));
        }
        multistatus(&MultiStatus {
            responses,
            description: None,
        })
    }

    /// The responses for the `resources` that match `query`, in its order
    /// and up to its limit, with the properties of `select`. Blocks.
    fn evaluate(
        &self,
        query: &BasicSearch,
        select: &PropFind,
        resources: Vec<(DavPath, Metadata)>,
        runtime: &tokio::runtime::Handle,
    ) -> Result<Vec<DavResponse>, Response<Body>> {
        let all = PropFind::AllProp {
            include: Vec::new(),
        };
        let mut parents = Parents::default();
        let mut describe = |path: &DavPath, metadata: &Metadata, request: &PropFind| {
            runtime.block_on(self.describe_member(path, metadata, request, &mut parents))
        };
        let mut matches = Vec::new();
        for (path, metadata) in resources {
            let response = describe(&path, &metadata, &all);
            let candidate = Resource::new(response, path, metadata);
            match query.evaluate(&candidate) {
                Ok(Truth::True) => matches.push(candidate),
                Ok(_) => {}
                Err(_) => return Err(status(StatusCode::UNPROCESSABLE_CONTENT)),
            }
        }
        query.sort(&mut matches);
        if let Some(limit) = query.limit {
            matches.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
        }
        Ok(matches
            .into_iter()
            .map(|m| match select {
                PropFind::AllProp { .. } => m.response,
                _ => describe(&m.path, &m.metadata, select),
            })
            .collect())
    }

    /// The resources in the scopes of `query`, each once and in scope
    /// order, up to [`MAX_CANDIDATES`]; whether there were more. A
    /// collection with more members than the server lists gets 507
    /// (Insufficient Storage), as for `PROPFIND`. A scope
    /// that is not a resource of this server gets 409 (Conflict) with
    /// `DAV:search-scope-valid`, and so does `DAV:include-versions`, since
    /// the server keeps no versions.
    async fn scan(
        &self,
        query: &BasicSearch,
        base: &Base,
    ) -> Result<(Vec<(DavPath, Metadata)>, bool), Response<Body>> {
        let mut seen = BTreeSet::new();
        let mut resources = Vec::new();
        // Resources queued so far, across scopes: no more than
        // MAX_CANDIDATES are ever held.
        let mut queued = 0usize;
        let mut truncated = false;
        for scope in &query.from {
            let invalid = |code| {
                let response = DavResponse::status(vec![scope.href.clone()], code);
                let mut condition = Element::new(SEARCH_SCOPE_VALID);
                if let Ok(element) = response.to_element() {
                    condition = condition.with_child(element);
                }
                let body = Element::new(Name::dav("error")).with_child(condition);
                xml(StatusCode::CONFLICT, &body)
            };
            if scope.include_versions {
                return Err(invalid(StatusCode::NOT_IMPLEMENTED));
            }
            let path = base
                .resolve(&scope.href)
                .ok_or_else(|| invalid(StatusCode::BAD_GATEWAY))?;
            let found = self.find(&path).await.map_err(|r| invalid(r.status()))?;
            let Some(metadata) = found.metadata().cloned() else {
                return Err(invalid(StatusCode::NOT_FOUND));
            };
            // Breadth first, so that a truncated answer holds the
            // resources nearest the scope.
            if queued == MAX_CANDIDATES {
                return Ok((resources, true));
            }
            queued += 1;
            let mut level = vec![(path, metadata)];
            let mut depth = 0u32;
            while !level.is_empty() {
                let mut next = Vec::new();
                for (path, metadata) in level {
                    let descend = metadata.is_dir()
                        && match scope.depth {
                            Depth::Zero => false,
                            Depth::One => depth == 0,
                            Depth::Infinity => true,
                        };
                    if !seen.insert(path.clone()) {
                        continue;
                    }
                    if descend && !truncated {
                        for member in self.members(&path, true).await?.members {
                            if queued == MAX_CANDIDATES {
                                truncated = true;
                                break;
                            }
                            queued += 1;
                            next.push((path.join(&member.name), member.metadata));
                        }
                    }
                    resources.push((path, metadata));
                }
                level = next;
                depth += 1;
            }
        }
        Ok((resources, truncated))
    }
}

/// A resource a query is evaluated against: its `DAV:allprop` answer.
struct Resource {
    response: DavResponse,
    path: DavPath,
    metadata: Metadata,
}

impl Resource {
    fn new(response: DavResponse, path: DavPath, metadata: Metadata) -> Self {
        Self {
            response,
            path,
            metadata,
        }
    }
}

impl Candidate for Resource {
    fn property(&self, name: &Name) -> Option<Cow<'_, Element>> {
        let Outcome::PropStat(propstats) = &self.response.outcome else {
            return None;
        };
        propstats
            .iter()
            .filter(|p| p.status == StatusCode::OK)
            .flat_map(|p| &p.properties)
            .find(|p| p.name == *name)
            .map(Cow::Borrowed)
    }

    fn is_collection(&self) -> bool {
        self.metadata.is_dir()
    }
}

/// The query schema of `DAV:basicsearch` on this server (RFC 5323 §5.19):
/// every property can be searched, selected and sorted, with the types of
/// the RFC 4918 properties that compare as numbers or dates.
fn schema() -> BasicSearchSchema {
    let xs = |local: &'static str| Name::new("http://www.w3.org/2001/XMLSchema", local);
    let typed = |names: Vec<Name>, datatype: Name| PropDesc {
        properties: names,
        datatype: Some(datatype),
        searchable: true,
        selectable: true,
        sortable: true,
        caseless: false,
    };
    use whitetext_core::webdav::property;
    let properties = vec![
        typed(vec![property::GETCONTENTLENGTH], xs("nonNegativeInteger")),
        typed(
            vec![property::GETLASTMODIFIED, property::CREATIONDATE],
            xs("dateTime"),
        ),
        PropDesc {
            searchable: true,
            selectable: true,
            sortable: true,
            ..PropDesc::default()
        },
    ];
    let compare = [Operand::Property, Operand::Literal];
    let mut operators: Vec<OpDesc> = ["eq", "lt", "lte", "gt", "gte", "like"]
        .into_iter()
        .map(|op| OpDesc::new(Name::dav(op), compare))
        .collect();
    operators.push(OpDesc::new(Name::dav("is-collection"), []));
    operators.push(OpDesc::new(Name::dav("is-defined"), [Operand::Property]));
    operators.push(OpDesc::new(
        Name::dav("language-defined"),
        [Operand::Property],
    ));
    operators.push(OpDesc::new(
        Name::dav("language-matches"),
        [Operand::Property, Operand::Literal],
    ));
    BasicSearchSchema {
        properties,
        operators,
    }
}
