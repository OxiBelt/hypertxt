//! `SEARCH` (RFC 5323) on [`DavClient`].

use whitetext_core::webdav::MultiStatus;
use whitetext_core::webdav::xml::Element;
use whitetext_core::webdav_search::{
    BasicSearch, QuerySchema, SUPPORTED_QUERY_GRAMMAR_SET, SearchRequest, SupportedQueryGrammarSet,
    parse_dasl,
};

use super::{DavClient, DavError};
use crate::{HeaderMap, HeaderName, Method};

impl DavClient {
    /// The query grammars the search arbiter at `uri` supports, from the
    /// `DASL` fields of an `OPTIONS` response (RFC 5323 §3.2), such as
    /// [`BASICSEARCH_URI`](whitetext_core::webdav_search::BASICSEARCH_URI);
    /// empty for a resource that does not support `SEARCH`.
    pub async fn search_grammars(&self, uri: &str) -> Result<Vec<String>, DavError> {
        let response = self
            .send(Method::OPTIONS, uri, HeaderMap::new(), None)
            .await?;
        let response = self.expect(response, &[200, 204]).await?;
        let mut grammars = Vec::new();
        for value in response.headers().get_all(HeaderName::DASL) {
            let uris = parse_dasl(value.as_bytes()).map_err(|_| DavError::Invalid("DASL field"))?;
            grammars.extend(uris);
        }
        Ok(grammars)
    }

    /// The grammar elements of the search arbiter at `uri`, from its
    /// `DAV:supported-query-grammar-set` property (RFC 5323 §3.3); empty
    /// if the server does not report it.
    pub async fn supported_query_grammars(
        &self,
        uri: &str,
    ) -> Result<SupportedQueryGrammarSet, DavError> {
        let properties = self.properties(uri, &[SUPPORTED_QUERY_GRAMMAR_SET]).await?;
        match properties
            .iter()
            .find(|p| p.name == SUPPORTED_QUERY_GRAMMAR_SET)
        {
            Some(element) => Ok(SupportedQueryGrammarSet::from_element(element)?),
            None => Ok(SupportedQueryGrammarSet::default()),
        }
    }

    /// `SEARCH` (RFC 5323 §2) of the search arbiter at `uri` with the
    /// query `grammar`, the element of a query grammar: the 207
    /// (Multi-Status) answer, a response with properties for each match,
    /// possibly none. A server that stopped early, such as at a limit,
    /// adds a response for `uri` itself with 507 (Insufficient Storage)
    /// (§2.3.1), which the caller finds among the responses. A query the
    /// server refuses becomes [`DavError::Status`], such as 422
    /// (Unprocessable Entity) for an operator it does not support or 409
    /// (Conflict) with `DAV:search-scope-valid`
    /// ([`SEARCH_SCOPE_VALID`](whitetext_core::webdav_search::SEARCH_SCOPE_VALID)).
    pub async fn search(&self, uri: &str, grammar: &Element) -> Result<MultiStatus, DavError> {
        let request = SearchRequest::Search(grammar.clone());
        let response = self
            .send(
                Method::SEARCH,
                uri,
                HeaderMap::new(),
                Some(request.to_element()),
            )
            .await?;
        self.multistatus(response).await
    }

    /// [`DavClient::search`] with a `DAV:basicsearch` query (RFC 5323
    /// §5).
    pub async fn basic_search(
        &self,
        uri: &str,
        query: &BasicSearch,
    ) -> Result<MultiStatus, DavError> {
        self.search(uri, &query.to_element()).await
    }

    /// The query schema of `grammar`, an empty element naming a query
    /// grammar such as `DAV:basicsearch`, at the search arbiter `uri`: a
    /// `DAV:query-schema-discovery` request (RFC 5323 §4).
    pub async fn query_schema(
        &self,
        uri: &str,
        grammar: &Element,
    ) -> Result<QuerySchema, DavError> {
        let request = SearchRequest::QuerySchemaDiscovery(grammar.clone());
        let response = self
            .send(
                Method::SEARCH,
                uri,
                HeaderMap::new(),
                Some(request.to_element()),
            )
            .await?;
        let response = self.expect(response, &[207]).await?;
        let body = self.read(response).await?;
        Ok(QuerySchema::parse(&body, &self.limits)?)
    }
}
