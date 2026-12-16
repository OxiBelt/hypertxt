//! The header-field scenarios of the Docker end-to-end tests.
//!
//! The peers' servers and the `whitetext-e2e` server answer `GET` of [`PATH`]
//! with the same response fields: `Link` (RFC 8288, with an RFC 8187 `title*`),
//! `Link-Template` (RFC 9652), `Content-Disposition` (RFC 6266), `Accept-CH`
//! (RFC 8942), `Deprecation` (RFC 9745) and `Sunset` (RFC 8594). The `fields`
//! command fetches them and prints what the `whitetext` parsers read from them,
//! one line per item, which the harness compares with `FIELDS_SUMMARY` in
//! `tests/e2e/e2e.py`; the harness compares the values that the `whitetext-e2e`
//! server writes with `FIELDS` there.

use std::fmt::Write as _;

use whitetext::client_hints::AcceptCh;
use whitetext::content_disposition::ContentDisposition;
use whitetext::date::HttpDate;
use whitetext::deprecation::Deprecation;
use whitetext::link::{self, Link};
use whitetext::link_template::{self, LinkTemplate};
use whitetext::sunset::Sunset;
use whitetext::uri_template::{UriTemplate, Variables};
use whitetext::{HeaderMap, HeaderName};

/// The path of the header-field scenarios.
pub(crate) const PATH: &str = "/fields";

/// The date of the `Deprecation` field: 2023-06-30T23:59:59Z.
const DEPRECATION: i64 = 1_688_169_599;
/// The date of the `Sunset` field: 2018-12-31T23:59:59Z, the example of
/// RFC 8594 §3.
const SUNSET: i64 = 1_546_300_799;

/// Adds the response fields of [`PATH`], written by the `whitetext`
/// serializers.
pub(crate) fn add(headers: &mut HeaderMap) -> Result<(), String> {
    let links = [
        Link::new("/chapter2")
            .and_then(|l| l.with_rel("next"))
            .and_then(|l| l.with_title_in("nächstes Kapitel", "de")),
        Link::new("https://example.com/api")
            .and_then(|l| l.with_rel("service-desc"))
            .and_then(|l| l.with_media_type("application/openapi+json")),
    ]
    .into_iter()
    .collect::<Result<Vec<_>, _>>()
    .map_err(|e| format!("link: {e}"))?;
    headers.append(HeaderName::LINK, link::to_header_value(&links));

    let template = UriTemplate::parse("/users/{username}")
        .map_err(|e| format!("uri template: {e}"))
        .and_then(|t| LinkTemplate::new(t).map_err(|e| format!("link template: {e}")))
        .and_then(|t| {
            t.with_rel("https://example.org/rel/user")
                .map_err(|e| format!("link template: {e}"))
        })?;
    let value = link_template::to_header_value(&[template]).ok_or("no link template")?;
    headers.append(HeaderName::LINK_TEMPLATE, value);

    let disposition = ContentDisposition::attachment().with_filename("€ rates.txt");
    headers.append(
        HeaderName::CONTENT_DISPOSITION,
        disposition.to_header_value(),
    );

    let hints = ["sec-ch-ua-platform", "sec-ch-ua-model"]
        .into_iter()
        .map(|h| HeaderName::from_bytes(h.as_bytes()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("accept-ch: {e}"))?;
    let accept_ch = AcceptCh::new(hints).map_err(|e| format!("accept-ch: {e}"))?;
    headers.append(
        HeaderName::ACCEPT_CH,
        accept_ch.to_header_value().ok_or("no client hints")?,
    );

    let deprecation = Deprecation::new(DEPRECATION).map_err(|e| format!("deprecation: {e}"))?;
    headers.append(HeaderName::DEPRECATION, deprecation.to_header_value());

    let sunset = HttpDate::from_unix_secs(SUNSET).ok_or("sunset date")?;
    headers.append(HeaderName::SUNSET, Sunset::new(sunset).to_header_value());
    Ok(())
}

/// What the `whitetext` parsers read from the response fields of
/// [`PATH`], one line per item.
pub(crate) fn summary(headers: &HeaderMap) -> Result<String, String> {
    let mut out = String::new();
    let values = |name: &HeaderName| {
        let name = String::from(name.as_str());
        headers.get_all(name).map(|v| v.as_bytes())
    };

    for l in Link::parse_lines(values(&HeaderName::LINK)) {
        let _ = write!(out, "link {} <{}>", l.rel().join(" "), l.target());
        for a in l.attributes() {
            let _ = write!(out, "; {}={:?}", a.name(), a.value());
            if let Some(language) = a.language() {
                let _ = write!(out, " ({language})");
            }
        }
        out.push('\n');
    }

    let templates = LinkTemplate::parse_lines(values(&HeaderName::LINK_TEMPLATE))
        .map_err(|e| format!("link-template: {e}"))?;
    let mut vars = Variables::new();
    vars.set("username", "alice");
    for t in &templates {
        let expanded = t
            .expand(&vars, 4096)
            .map_err(|e| format!("link-template: {e}"))?;
        let _ = writeln!(
            out,
            "link-template {} {} -> <{}>",
            t.rel().join(" "),
            t.template(),
            expanded.target()
        );
    }

    let mut dispositions = values(&HeaderName::CONTENT_DISPOSITION);
    let disposition = match (dispositions.next(), dispositions.next()) {
        (Some(value), None) => value,
        (None, _) => return Err("no content-disposition".into()),
        (Some(_), Some(_)) => return Err("repeated content-disposition".into()),
    };
    let disposition =
        ContentDisposition::parse(disposition).map_err(|e| format!("content-disposition: {e}"))?;
    let _ = writeln!(
        out,
        "content-disposition {} filename={:?} safe={:?}",
        disposition.disposition().as_str(),
        disposition.filename().unwrap_or(""),
        disposition.safe_filename().unwrap_or_default()
    );

    let accept_ch = AcceptCh::parse_lines(values(&HeaderName::ACCEPT_CH))
        .map_err(|e| format!("accept-ch: {e}"))?;
    let hints: Vec<&str> = accept_ch.hints().iter().map(HeaderName::as_str).collect();
    let _ = writeln!(out, "accept-ch {}", hints.join(" "));

    let deprecation = Deprecation::parse_lines(values(&HeaderName::DEPRECATION))
        .map_err(|e| format!("deprecation: {e}"))?;
    let _ = writeln!(out, "deprecation {}", deprecation.date());

    let sunset =
        Sunset::parse_lines(values(&HeaderName::SUNSET)).map_err(|e| format!("sunset: {e}"))?;
    let _ = writeln!(out, "sunset {sunset}");
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{add, summary};
    use whitetext::{HeaderMap, HeaderName, HeaderValue};

    /// `FIELDS` in `tests/e2e/e2e.py`, which the suites' servers send.
    const FIELDS: [(&str, &str); 6] = [
        (
            "link",
            "</chapter2>; rel=\"next\"; title*=UTF-8'de'n%C3%A4chstes%20Kapitel, \
             <https://example.com/api>; rel=\"service-desc\"; \
             type=\"application/openapi+json\"",
        ),
        (
            "link-template",
            "\"/users/{username}\";rel=\"https://example.org/rel/user\"",
        ),
        (
            "content-disposition",
            "attachment; filename=\"_ rates.txt\"; \
             filename*=UTF-8''%E2%82%AC%20rates.txt",
        ),
        ("accept-ch", "sec-ch-ua-platform, sec-ch-ua-model"),
        ("deprecation", "@1688169599"),
        ("sunset", "Mon, 31 Dec 2018 23:59:59 GMT"),
    ];

    /// `FIELDS_SUMMARY` in `tests/e2e/e2e.py`.
    const SUMMARY: &str = "\
        link next </chapter2>; title=\"nächstes Kapitel\" (de)\n\
        link service-desc <https://example.com/api>; \
        type=\"application/openapi+json\"\n\
        link-template https://example.org/rel/user /users/{username} \
        -> </users/alice>\n\
        content-disposition attachment filename=\"€ rates.txt\" \
        safe=\"€ rates.txt\"\n\
        accept-ch sec-ch-ua-platform sec-ch-ua-model\n\
        deprecation 1688169599\n\
        sunset Mon, 31 Dec 2018 23:59:59 GMT\n";

    #[test]
    fn the_server_writes_the_fields() {
        let mut headers = HeaderMap::default();
        assert_eq!(add(&mut headers), Ok(()));
        assert_eq!(headers.len(), FIELDS.len());
        for (name, value) in FIELDS {
            let values: Vec<&[u8]> = headers.get_all(name).map(|v| v.as_bytes()).collect();
            assert_eq!(values, [value.as_bytes()], "{name}");
        }
    }

    #[test]
    fn the_client_reads_the_fields() {
        let mut headers = HeaderMap::default();
        for (name, value) in FIELDS {
            headers.append(
                HeaderName::from_static(name),
                HeaderValue::from_static(value),
            );
        }
        assert_eq!(summary(&headers).as_deref(), Ok(SUMMARY));
    }

    #[test]
    fn the_client_refuses_a_repeated_disposition() {
        let mut headers = HeaderMap::default();
        assert_eq!(add(&mut headers), Ok(()));
        headers.append(
            HeaderName::CONTENT_DISPOSITION,
            HeaderValue::from_static("inline"),
        );
        assert_eq!(
            summary(&headers),
            Err(String::from("repeated content-disposition"))
        );
    }
}
