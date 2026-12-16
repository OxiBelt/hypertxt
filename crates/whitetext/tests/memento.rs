//! Memento (RFC 7089) between the high-level client and server: an
//! Original Resource, its TimeGate, its TimeMap and its Mementos.

#![cfg(all(feature = "h1", feature = "memento"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use whitetext::client::Client;
use whitetext::date::HttpDate;
use whitetext::memento::{self, Memento, TimeMap};
use whitetext::server::{Server, timegate_response, timemap_response};
use whitetext::{
    Body, HeaderMap, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

const DATES: [&str; 3] = [
    "Tue, 20 Jun 2000 18:02:59 GMT",
    "Wed, 21 Jun 2000 01:17:31 GMT",
    "Tue, 27 Oct 2009 20:49:54 GMT",
];

fn at(s: &str) -> HttpDate {
    memento::parse_datetime(s.as_bytes()).unwrap()
}

fn text(head: ResponseHead, body: &str) -> Response<Body> {
    Response::new(head, Body::from(body.as_bytes().to_vec()))
}

/// Serves `/page` (the Original Resource), `/timegate`, `/timemap`,
/// `/web/N` (its Mementos) and `/plain`; returns the base URI.
async fn start() -> (String, Arc<TimeMap>) {
    let server = Server::builder().bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", server.local_addr().unwrap());
    let mut map = TimeMap::new(format!("{base}/page")).unwrap();
    for (i, date) in DATES.iter().enumerate() {
        map = map.with_memento(Memento::new(format!("{base}/web/{i}"), at(date)).unwrap());
    }
    let map = Arc::new(map.with_timegate(format!("{base}/timegate")).unwrap());
    let served = Arc::clone(&map);
    let (gate, timemap) = (format!("{base}/timegate"), format!("{base}/timemap"));
    tokio::spawn(server.serve(move |request: Request<Body>| {
        let (map, gate, timemap) = (Arc::clone(&served), gate.clone(), timemap.clone());
        async move {
            let path = request
                .head
                .path
                .as_ref()
                .map(|p| p.path().to_owned())
                .unwrap_or_default();
            let mut head = ResponseHead::new(StatusCode::OK);
            match path.as_str() {
                "/page" => {
                    let links = memento::original_links(Some(&gate), Some(&timemap)).unwrap();
                    head.headers
                        .append(HeaderName::LINK, whitetext::link::to_header_value(&links));
                    text(head, "now")
                }
                "/timegate" => timegate_response(&request.head, &map, Some(&timemap)),
                "/timemap" => timemap_response(&request.head, &map, Some(&timemap)),
                "/plain" => text(head, "plain"),
                "/https" => {
                    head.status = StatusCode::FOUND;
                    head.headers.append(
                        HeaderName::LOCATION,
                        HeaderValue::from_static("https://archive.invalid/web/1"),
                    );
                    text(head, "")
                }
                _ => match path
                    .strip_prefix("/web/")
                    .and_then(|i| i.parse::<usize>().ok())
                {
                    Some(i) if i < map.mementos().len() => {
                        memento::memento_fields(
                            &mut head.headers,
                            &map,
                            i,
                            Some(&gate),
                            Some(&timemap),
                        );
                        text(head, &format!("state {i}"))
                    }
                    _ => Response::new(ResponseHead::new(StatusCode::NOT_FOUND), Body::empty()),
                },
            }
        }
    }));
    (base, map)
}

async fn send(
    client: &Client,
    method: Method,
    uri: &str,
    fields: HeaderMap,
) -> (ResponseHead, Vec<u8>) {
    let mut head = RequestHead::from_uri(method, Uri::from_bytes(uri.as_bytes()).unwrap());
    head.headers = fields;
    let response = client
        .request(Request::new(head, Body::empty()))
        .await
        .unwrap();
    let (head, body) = response.into_parts();
    (head, body.collect().await.unwrap())
}

#[tokio::test]
async fn client_goes_from_original_through_timegate_to_memento() {
    let (base, map) = start().await;
    let client = Client::new();

    // §4.1: the Original Resource links to its TimeGate, whose 302 leads
    // to the Memento closest to the datetime.
    let found = client
        .get_memento(&format!("{base}/page"), at("Thu, 31 May 2007 20:35:00 GMT"))
        .await
        .unwrap();
    assert!(found.is_memento());
    assert_eq!(found.uri.path_and_query().path(), "/web/2");
    assert_eq!(found.links.datetime, Some(at(DATES[2])));
    assert_eq!(found.links.original.as_deref(), Some(map.original()));
    assert_eq!(found.links.timegates, [format!("{base}/timegate")]);
    assert_eq!(found.links.timemaps, [format!("{base}/timemap")]);
    assert_eq!(found.response.body.collect().await.unwrap(), b"state 2");

    // Straight to the TimeGate, before the first Memento.
    let first = client
        .get_memento(
            &format!("{base}/timegate"),
            at("Sat, 01 Jan 1994 00:00:00 GMT"),
        )
        .await
        .unwrap();
    assert_eq!(first.uri.path_and_query().path(), "/web/0");
    let rels: Vec<_> = first.links.mementos.iter().map(Memento::uri).collect();
    assert_eq!(
        rels,
        [
            format!("{base}/web/0"),
            format!("{base}/web/1"),
            format!("{base}/web/2")
        ]
    );

    // A resource without Memento links is the answer as it is.
    let plain = client
        .get_memento(&format!("{base}/plain"), at(DATES[0]))
        .await
        .unwrap();
    assert!(!plain.is_memento());
    assert_eq!(plain.uri.path_and_query().path(), "/plain");
    assert_eq!(plain.response.status(), StatusCode::OK);
}

#[tokio::test]
async fn timegate_answers_302_400_and_405() {
    let (base, _) = start().await;
    let client = Client::new();
    let gate = format!("{base}/timegate");

    let mut fields = HeaderMap::new();
    memento::ask(&mut fields, at("Wed, 21 Jun 2000 01:17:40 GMT"));
    let (head, body) = send(&client, Method::GET, &gate, fields).await;
    assert_eq!(head.status, StatusCode::FOUND);
    assert_eq!(
        head.headers.get(HeaderName::LOCATION).unwrap().as_bytes(),
        format!("{base}/web/1").as_bytes()
    );
    assert_eq!(
        head.headers.get(HeaderName::VARY).unwrap().as_bytes(),
        b"accept-datetime"
    );
    assert!(body.is_empty());

    let mut fields = HeaderMap::new();
    fields.insert(
        HeaderName::ACCEPT_DATETIME,
        HeaderValue::from_static("yesterday"),
    );
    let (head, _) = send(&client, Method::GET, &gate, fields).await;
    assert_eq!(head.status, StatusCode::BAD_REQUEST);

    let (head, _) = send(&client, Method::DELETE, &gate, HeaderMap::new()).await;
    assert_eq!(head.status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(
        head.headers.get(HeaderName::ALLOW).unwrap().as_bytes(),
        b"GET, HEAD"
    );
}

#[tokio::test]
async fn timemap_is_served_as_link_format() {
    let (base, map) = start().await;
    let client = Client::new();
    let uri = format!("{base}/timemap");

    let (head, body) = send(&client, Method::GET, &uri, HeaderMap::new()).await;
    assert_eq!(head.status, StatusCode::OK);
    assert_eq!(
        head.headers
            .get(HeaderName::CONTENT_TYPE)
            .unwrap()
            .as_bytes(),
        b"application/link-format"
    );
    assert_eq!(TimeMap::parse(&body).unwrap(), *map);
    let text = String::from_utf8(body).unwrap();
    assert!(text.contains("rel=\"self\""));
    assert!(text.contains(&format!("until=\"{}\"", DATES[2])));

    let (head, body) = send(&client, Method::HEAD, &uri, HeaderMap::new()).await;
    assert_eq!(head.status, StatusCode::OK);
    assert!(body.is_empty());
}

#[tokio::test]
async fn a_target_the_client_cannot_reach_ends_the_way() {
    let (base, _) = start().await;
    let client = Client::new();
    // `https` waits for TLS: the redirect is the answer, not an error.
    let found = client
        .get_memento(&format!("{base}/https"), at(DATES[0]))
        .await
        .unwrap();
    assert!(!found.is_memento());
    assert_eq!(found.response.status(), StatusCode::FOUND);
    assert_eq!(found.uri.path_and_query().path(), "/https");
}
