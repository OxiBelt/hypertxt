//! `SEARCH` (RFC 5323): the request, `DAV:basicsearch`, its schema and
//! the grammars a resource supports.

use whitetext_core::StatusCode;
use whitetext_core::webdav::xml::{Element, Limits};
use whitetext_core::webdav_search::{
    BasicSearch, BasicSearchSchema, QuerySchema, SearchRequest, SupportedQueryGrammarSet,
    query_schema_response,
};

use super::{back, rooted};
use crate::webdav_xml::reread;

/// The element readers.
pub(super) fn elements(element: &Element) {
    basic_search(element);
    if let Ok(set) = SupportedQueryGrammarSet::from_element(element) {
        back(
            &set,
            &set.to_element(),
            SupportedQueryGrammarSet::from_element,
        );
    }
    if let Ok(schema) = BasicSearchSchema::from_element(element) {
        back(
            &schema,
            &schema.to_element(),
            BasicSearchSchema::from_element,
        );
    }
}

/// A `DAV:basicsearch`, as a query and as the scopes of a schema
/// discovery.
fn basic_search(element: &Element) {
    if let Ok(query) = BasicSearch::from_element(element) {
        assert!(!query.from.is_empty());
        back(&query, &query.to_element(), BasicSearch::from_element);
        // Discovery reads the same scopes from any basicsearch.
        assert_eq!(BasicSearch::discovery_scopes(element), Ok(query.from));
    }
    if let Ok(scopes) = BasicSearch::discovery_scopes(element) {
        assert!(!scopes.is_empty() && scopes.iter().all(|s| !s.href.is_empty()));
    }
}

/// The readers of documents: the request and the schema discovery answer.
pub(super) fn documents(tree: &Element, document: &[u8], limits: &Limits) {
    if (rooted(tree, "searchrequest") || rooted(tree, "query-schema-discovery"))
        && let Ok(request) = SearchRequest::parse(document, limits)
    {
        let read = |doc: &[u8]| SearchRequest::parse(doc, limits);
        reread(&request.to_element(), read, &request);
        basic_search(request.grammar());
    }
    if rooted(tree, "multistatus")
        && let Ok(schema) = QuerySchema::parse(document, limits)
        && schema.status == StatusCode::OK
        && let Some(element) = &schema.schema
    {
        // The writer answers with a schema and 200 (OK) only.
        let written = query_schema_response(&schema.href, element.clone());
        let read = |doc: &[u8]| QuerySchema::parse(doc, limits);
        reread(&written, read, &schema);
    }
}
