//! RFC 7089: Memento.

use alloc::string::String;
use alloc::vec::Vec;

use super::*;

const ORIGINAL_URI: &str = "http://a.example.org";
const WEB: &str = "http://arxiv.example.net/web/";

/// The TimeMap of RFC 7089 §5.1.1, with the URI-R of the example.
const FIGURE: &str = "<http://a.example.org>;rel=\"original\",\r\n\
<http://arxiv.example.net/timemap/http://a.example.org>\r\n\
  ; rel=\"self\";type=\"application/link-format\"\r\n\
  ; from=\"Tue, 20 Jun 2000 18:02:59 GMT\"\r\n\
  ; until=\"Wed, 09 Apr 2008 20:30:51 GMT\",\r\n\
<http://arxiv.example.net/timegate/http://a.example.org>\r\n\
  ; rel=\"timegate\",\r\n\
<http://arxiv.example.net/web/20000620180259/http://a.example.org>\r\n\
  ; rel=\"first memento\";datetime=\"Tue, 20 Jun 2000 18:02:59 GMT\"\r\n\
  ; license=\"http://creativecommons.org/licenses/by/4.0/\",\r\n\
<http://arxiv.example.net/web/20091027204954/http://a.example.org>\r\n\
   ; rel=\"last memento\";datetime=\"Tue, 27 Oct 2009 20:49:54 GMT\"\r\n\
   ; license=\"http://creativecommons.org/licenses/by/4.0/\",\r\n\
<http://arxiv.example.net/web/20000621011731/http://a.example.org>\r\n\
  ; rel=\"memento\";datetime=\"Wed, 21 Jun 2000 01:17:31 GMT\"\r\n\
  ; license=\"http://creativecommons.org/licenses/by/4.0/\",\r\n\
<http://arxiv.example.net/web/20000621044156/http://a.example.org>\r\n\
  ; rel=\"memento\";datetime=\"Wed, 21 Jun 2000 04:41:56 GMT\"\r\n\
  ; license=\"http://creativecommons.org/licenses/by/4.0/\"\r\n";

fn at(s: &str) -> HttpDate {
    parse_datetime(s.as_bytes()).unwrap()
}

fn memento(stamp: &str, datetime: &str) -> Memento {
    let mut uri = String::from(WEB);
    uri.push_str(stamp);
    uri.push('/');
    uri.push_str(ORIGINAL_URI);
    Memento::new(uri, at(datetime)).unwrap()
}

/// The Mementos of the figure, added out of order.
fn map() -> TimeMap {
    TimeMap::new(ORIGINAL_URI)
        .unwrap()
        .with_memento(memento("20091027204954", "Tue, 27 Oct 2009 20:49:54 GMT"))
        .with_memento(memento("20000620180259", "Tue, 20 Jun 2000 18:02:59 GMT"))
        .with_memento(memento("20000621044156", "Wed, 21 Jun 2000 04:41:56 GMT"))
        .with_memento(memento("20000621011731", "Wed, 21 Jun 2000 01:17:31 GMT"))
}

fn stamps(map: &TimeMap) -> Vec<&str> {
    map.mementos()
        .iter()
        .map(|m| &m.uri()[WEB.len()..WEB.len() + 14])
        .collect()
}

fn links(headers: &HeaderMap) -> Vec<Link> {
    Link::parse_lines(headers.get_all(HeaderName::LINK).map(HeaderValue::as_bytes))
}

#[test]
fn datetimes_are_strict_imf_fixdates() {
    let date = at("Thu, 31 May 2007 20:35:00 GMT");
    assert_eq!(
        date.to_header_value().as_bytes(),
        b"Thu, 31 May 2007 20:35:00 GMT"
    );
    for bad in [
        // Another form of HTTP-date (§2.1.1 allows only rfc1123-date).
        &b"Thursday, 31-May-07 20:35:00 GMT"[..],
        b"Thu May 31 20:35:00 2007",
        // Case, spacing, day of the week, zone.
        b"thu, 31 May 2007 20:35:00 GMT",
        b"Thu, 31 may 2007 20:35:00 GMT",
        b"Thu, 31 May 2007 20:35:00 gmt",
        b"Thu,  31 May 2007 20:35:00 GMT",
        b"Fri, 31 May 2007 20:35:00 GMT",
        b"Thu, 31 May 2007 20:35:00 UTC",
        b" Thu, 31 May 2007 20:35:00 GMT",
        b"",
    ] {
        assert_eq!(parse_datetime(bad), Err(InvalidMemento), "{bad:?}");
    }

    let mut headers = HeaderMap::new();
    assert_eq!(accept_datetime(&headers), None);
    ask(&mut headers, date);
    assert_eq!(accept_datetime(&headers), Some(Ok(date)));
    headers.append(
        HeaderName::ACCEPT_DATETIME,
        HeaderValue::from_static("Thu, 31 May 2007 20:35:00 GMT"),
    );
    // Two lines are not one datetime.
    assert_eq!(accept_datetime(&headers), Some(Err(InvalidMemento)));

    let mut response = HeaderMap::new();
    response.insert(
        HeaderName::MEMENTO_DATETIME,
        HeaderValue::from_static("Thu, 31 May 2007 20:35:00 GMT"),
    );
    assert_eq!(memento_datetime(&response), Some(Ok(date)));
}

#[test]
fn timemap_reads_writes_and_selects() {
    let parsed = TimeMap::parse(FIGURE.as_bytes()).unwrap();
    assert_eq!(
        parsed,
        map()
            .with_timegate("http://arxiv.example.net/timegate/http://a.example.org")
            .unwrap()
    );
    assert_eq!(parsed.original(), ORIGINAL_URI);
    assert_eq!(
        stamps(&parsed),
        [
            "20000620180259",
            "20000621011731",
            "20000621044156",
            "20091027204954"
        ]
    );

    let written = parsed.serialize(Some(
        "http://arxiv.example.net/timemap/http://a.example.org",
    ));
    let lines: Vec<&str> = written.split(",\n").collect();
    assert_eq!(lines.len(), 7);
    assert_eq!(lines[0], "<http://a.example.org>; rel=\"original\"");
    assert!(lines[1].contains("rel=\"self\""));
    assert!(lines[1].contains("from=\"Tue, 20 Jun 2000 18:02:59 GMT\""));
    assert!(lines[1].contains("until=\"Tue, 27 Oct 2009 20:49:54 GMT\""));
    assert!(lines[3].contains("rel=\"first memento\""));
    assert!(lines[4].contains("rel=\"memento\""));
    assert!(lines[6].contains("rel=\"last memento\""));
    assert_eq!(TimeMap::parse(written.as_bytes()).unwrap(), parsed);

    // §4.5.3: the closest, the earlier of two as close, the ends outside.
    let select = |s: &str| parsed.select(Some(at(s)));
    assert_eq!(select("Thu, 31 May 2007 20:35:00 GMT"), Some(3));
    assert_eq!(select("Mon, 01 Jan 1990 00:00:00 GMT"), Some(0));
    assert_eq!(select("Sat, 01 Jan 2050 00:00:00 GMT"), Some(3));
    assert_eq!(select("Wed, 21 Jun 2000 01:17:31 GMT"), Some(1));
    assert_eq!(select("Wed, 21 Jun 2000 01:17:32 GMT"), Some(1));
    assert_eq!(select("Wed, 21 Jun 2000 04:41:55 GMT"), Some(2));
    assert_eq!(parsed.select(None), Some(3));
    let tie = TimeMap::new(ORIGINAL_URI)
        .unwrap()
        .with_memento(memento("20000101000000", "Sat, 01 Jan 2000 00:00:00 GMT"))
        .with_memento(memento("20000101000010", "Sat, 01 Jan 2000 00:00:10 GMT"));
    assert_eq!(
        tie.select(Some(at("Sat, 01 Jan 2000 00:00:05 GMT"))),
        Some(0)
    );
    assert_eq!(TimeMap::new(ORIGINAL_URI).unwrap().select(None), None);

    // Exactly one `original`; anchored and undated Mementos left out.
    assert_eq!(
        TimeMap::parse(
            b"<http://b.example/>; rel=memento; datetime=\"Sat, 01 Jan 2000 00:00:00 GMT\""
        ),
        Err(InvalidMemento)
    );
    assert_eq!(
        TimeMap::parse(b"<a>; rel=original, <b>; rel=original"),
        Err(InvalidMemento)
    );
    let few = TimeMap::parse(
        b"<a>; rel=original, <m1>; rel=memento, \
          <m2>; rel=memento; datetime=\"Sat, 01 Jan 2000 00:00:00 GMT\"; anchor=\"x\", \
          <m3>; rel=memento; datetime=\"Sat, 01 Jan 2000 00:00:00 gmt\"",
    )
    .unwrap();
    assert!(few.mementos().is_empty());
    // Targets the parser takes but a link cannot hold again are left out.
    let odd = TimeMap::parse(
        b"<a>; rel=original, <g\"x>; rel=timegate, \
          <m\"x>; rel=memento; datetime=\"Sat, 01 Jan 2000 00:00:00 GMT\"",
    )
    .unwrap();
    assert!(odd.timegates().is_empty() && odd.mementos().is_empty());
    assert_eq!(TimeMap::parse(odd.serialize(None).as_bytes()), Ok(odd));
    assert_eq!(
        Memento::new("bad\r\n", at("Sat, 01 Jan 2000 00:00:00 GMT")),
        Err(InvalidMemento)
    );
    assert_eq!(TimeMap::new("<bad>").map(|_| ()), Err(InvalidMemento));
}

#[test]
fn timegate_answers_with_302_400_and_404() {
    let map = map();
    let timemap = "http://arxiv.example.net/timemap/http://a.example.org";

    let mut request = HeaderMap::new();
    ask(&mut request, at("Thu, 31 May 2007 20:35:00 GMT"));
    let head = timegate_redirect(&request, &map, Some(timemap));
    assert_eq!(head.status, StatusCode::FOUND);
    assert_eq!(
        head.headers.get(HeaderName::LOCATION).unwrap().as_bytes(),
        b"http://arxiv.example.net/web/20091027204954/http://a.example.org"
    );
    assert_eq!(
        head.headers.get(HeaderName::VARY).unwrap().as_bytes(),
        b"accept-datetime"
    );
    assert!(head.headers.get(HeaderName::MEMENTO_DATETIME).is_none());
    let sent = links(&head.headers);
    let rels: Vec<String> = sent.iter().map(|l| l.rel().join(" ")).collect();
    assert_eq!(
        rels,
        ["original", "timemap", "first memento", "last memento"]
    );
    assert_eq!(sent[1].media_type(), Some(LINK_FORMAT));
    assert_eq!(
        sent[1].attribute("from").unwrap().value(),
        "Tue, 20 Jun 2000 18:02:59 GMT"
    );

    // The chosen Memento between the first and the last.
    let mut early = HeaderMap::new();
    ask(&mut early, at("Wed, 21 Jun 2000 01:17:40 GMT"));
    let head = timegate_redirect(&early, &map, None);
    let rels: Vec<String> = links(&head.headers)
        .iter()
        .map(|l| l.rel().join(" "))
        .collect();
    assert_eq!(
        rels,
        ["original", "first memento", "memento", "last memento"]
    );
    assert!(
        head.headers
            .get(HeaderName::LOCATION)
            .unwrap()
            .as_bytes()
            .starts_with(b"http://arxiv.example.net/web/20000621011731/")
    );

    // Without Accept-Datetime: the most recent one.
    let head = timegate_redirect(&HeaderMap::new(), &map, None);
    assert!(
        head.headers
            .get(HeaderName::LOCATION)
            .unwrap()
            .as_bytes()
            .starts_with(b"http://arxiv.example.net/web/20091027204954/")
    );

    let mut invalid = HeaderMap::new();
    invalid.insert(
        HeaderName::ACCEPT_DATETIME,
        HeaderValue::from_static("2007-05-31T20:35:00Z"),
    );
    let head = timegate_redirect(&invalid, &map, None);
    assert_eq!(head.status, StatusCode::BAD_REQUEST);
    assert!(head.headers.get(HeaderName::LOCATION).is_none());
    assert_eq!(
        head.headers.get(HeaderName::VARY).unwrap().as_bytes(),
        b"accept-datetime"
    );

    let empty = TimeMap::new(ORIGINAL_URI).unwrap();
    let head = timegate_redirect(&request, &empty, Some(timemap));
    assert_eq!(head.status, StatusCode::NOT_FOUND);
    let sent = links(&head.headers);
    assert_eq!(sent.len(), 2);
    assert!(sent[1].attribute("from").is_none());

    // An existing Vary keeps its names and gets accept-datetime once.
    let mut head = ResponseHead::new(StatusCode::FOUND);
    head.headers.insert(
        HeaderName::VARY,
        HeaderValue::from_static("Accept-Encoding, Accept-Datetime"),
    );
    vary_on_datetime(&mut head.headers);
    assert_eq!(head.headers.get_all(HeaderName::VARY).count(), 1);
}

#[test]
fn memento_and_original_fields() {
    let map = map();
    let gate = "http://arxiv.example.net/timegate/http://a.example.org";
    let mut headers = HeaderMap::new();
    memento_fields(&mut headers, &map, 1, Some(gate), None);
    assert_eq!(
        headers
            .get(HeaderName::MEMENTO_DATETIME)
            .unwrap()
            .as_bytes(),
        b"Wed, 21 Jun 2000 01:17:31 GMT"
    );
    assert!(headers.get(HeaderName::VARY).is_none());
    let rels: Vec<String> = links(&headers).iter().map(|l| l.rel().join(" ")).collect();
    // The previous Memento is the first one.
    assert_eq!(
        rels,
        [
            "original",
            "timegate",
            "first prev memento",
            "next memento",
            "last memento"
        ]
    );

    let read = Links::from_headers(&headers);
    assert_eq!(read.datetime, Some(at("Wed, 21 Jun 2000 01:17:31 GMT")));
    assert_eq!(read.original.as_deref(), Some(ORIGINAL_URI));
    assert_eq!(read.timegates, [gate]);
    assert!(read.timemaps.is_empty());
    assert_eq!(read.mementos.len(), 3);
    assert_eq!(read.mementos[0], map.mementos()[0]);

    let mut nothing = HeaderMap::new();
    memento_fields(&mut nothing, &map, 4, Some(gate), None);
    assert!(nothing.is_empty());

    let links = original_links(Some(gate), Some("/timemap")).unwrap();
    assert_eq!(links.len(), 2);
    assert!(links[0].has_rel(TIMEGATE));
    assert_eq!(links[1].media_type(), Some(LINK_FORMAT));
    assert_eq!(original_links(Some("a b"), None), Err(InvalidMemento));
    assert!(original_links(None, None).unwrap().is_empty());
}

#[test]
fn links_need_one_original_and_no_anchor() {
    let mut headers = HeaderMap::new();
    headers.append(
        HeaderName::LINK,
        HeaderValue::from_static("<a>; rel=original, <b>; rel=original"),
    );
    headers.append(
        HeaderName::LINK,
        HeaderValue::from_static(
            "<g>; rel=\"timegate\"; anchor=\"elsewhere\", <t>; rel=\"timemap self\"",
        ),
    );
    headers.insert(
        HeaderName::MEMENTO_DATETIME,
        HeaderValue::from_static("not a date"),
    );
    let read = Links::from_headers(&headers);
    assert_eq!(read.original, None);
    assert!(read.timegates.is_empty());
    assert_eq!(read.timemaps, ["t"]);
    assert_eq!(read.datetime, None);
}
