//! The URI Templates of TCP proxies (draft-ietf-httpbis-connect-tcp-18
//! §3, §5.2).

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use core::fmt;

use super::{Target, TargetError};
pub use crate::masque::InvalidTemplate;
use crate::masque::ProxyTemplate;
use crate::uri::{Authority, Scheme, Uri};
use crate::uri_template::Variables;

/// The path of the registered default template (§5.2, §8.2), for clients
/// that know only the proxy's host and port.
pub const DEFAULT_PATH: &str = "/.well-known/masque/tcp/{target_host}/{target_port}/";

/// A TCP proxy's URI Template (§3), which must meet every requirement of
/// a UDP proxy's (RFC 9298 §2): level 3 or lower, absolute with a scheme,
/// an authority and a path that starts with `/`, variables only in the
/// path and the query, `target_host` and `target_port` among them, only
/// ASCII from 0x21 to 0x7E, and none of the `+`, `#`, `.`, `/` and `;`
/// operators.
///
/// A client [`expand`](Self::expand)s it to the URI of its request; a
/// proxy [`match_target`](Self::match_target)es the path and query of a
/// request against it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Template(ProxyTemplate);

impl Template {
    /// Parses and checks a template (§3).
    pub fn parse(template: &str) -> Result<Self, InvalidTemplate> {
        let template = ProxyTemplate::parse(template)?;
        if !template.has_variable("target_host") || !template.has_variable("target_port") {
            return Err(InvalidTemplate("no target_host or target_port"));
        }
        Ok(Self(template))
    }

    /// The registered default template of a proxy (§5.2):
    /// [`DEFAULT_PATH`] at `scheme` and `authority`.
    pub fn default_for(scheme: &Scheme, authority: &Authority) -> Result<Self, InvalidTemplate> {
        Self::parse(&alloc::format!(
            "{}://{}{DEFAULT_PATH}",
            scheme.as_str(),
            authority.as_str()
        ))
    }

    /// The template as given.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// The scheme of the proxy.
    pub fn scheme(&self) -> &Scheme {
        self.0.scheme()
    }

    /// The authority of the proxy.
    pub fn authority(&self) -> &Authority {
        self.0.authority()
    }

    /// The URI of a request for `target` (§3): the template expanded with
    /// `target_host` (an IPv6 address without brackets, its colons
    /// percent-encoded) and `target_port`. Other variables of the template
    /// stay undefined.
    pub fn expand(&self, target: &Target) -> Result<Uri, InvalidTemplate> {
        self.expand_with(target, &Variables::new())
    }

    /// Like [`expand`](Self::expand), with values for the template's other
    /// variables in `extra`; its `target_host` and `target_port` are
    /// ignored.
    pub fn expand_with(&self, target: &Target, extra: &Variables) -> Result<Uri, InvalidTemplate> {
        let mut vars = extra.clone();
        vars.set("target_host", target.host.to_variable());
        vars.set("target_port", target.port.to_string());
        self.0.expand(&vars)
    }

    /// The target of a request whose path and query are `path_and_query`:
    /// the values of `target_host` and `target_port` where the request
    /// matches the template, percent-decoded and checked as for UDP
    /// proxying (RFC 9298 §3). Fails with [`TargetError::NoMatch`] when
    /// the request does not match.
    pub fn match_target(&self, path_and_query: &str) -> Result<Target, TargetError> {
        let vars = self.match_variables(path_and_query)?;
        let host = vars.get("target_host").ok_or(TargetError::InvalidHost)?;
        let port = vars.get("target_port").ok_or(TargetError::InvalidPort)?;
        Target::from_variables(host, port)
    }

    /// The raw (percent-encoded) values of every variable of the template
    /// in a request whose path and query are `path_and_query`; undefined
    /// variables are missing. A value ends where the literal after its
    /// expression starts, so values that contain that literal do not
    /// match: separate expressions with `/`, as the default template does.
    pub fn match_variables(
        &self,
        path_and_query: &str,
    ) -> Result<BTreeMap<String, String>, TargetError> {
        self.0
            .match_variables(path_and_query, false)
            .ok_or(TargetError::NoMatch)
    }
}

impl fmt::Display for Template {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl core::str::FromStr for Template {
    type Err = InvalidTemplate;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}
