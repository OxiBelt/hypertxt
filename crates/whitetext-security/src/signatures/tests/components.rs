//! Component values and signature bases (RFC 9421 §2), without
//! cryptography.

use alloc::string::String;

use whitetext_core::sf::{BareItem, Item, Key, Token};
use whitetext_core::{Authority, Method, RequestHead, Scheme};

use super::super::*;
use super::{REQUEST_DIGEST, base, headers, request, response, section_2_4, test_request};

/// The signature base line of `id` in `message`, after `": "`.
fn value(message: &Message<'_>, id: ComponentId, config: &Config) -> Result<String, Error> {
    let params = SignatureParams::new([id]);
    let base = signature_base(message, &params, config)?;
    let line = base.lines().next().unwrap();
    let (_, value) = line.split_once(": ").unwrap();
    Ok(value.into())
}

fn field_line(message: &Message<'_>, name: &str) -> String {
    value(message, ComponentId::field(name), &Config::new()).unwrap()
}

fn derived(head: &RequestHead, component: Derived) -> Result<String, Error> {
    value(
        &head.into(),
        ComponentId::derived(component),
        &Config::new(),
    )
}

fn dict_config() -> Config {
    Config::new().with_structured_field("Example-Dict", StructuredType::Dictionary)
}

#[test]
fn http_fields_section_2_1() {
    let head = request(
        "GET",
        "/",
        &[
            ("Host", "www.example.com"),
            ("Date", "Tue, 20 Apr 2021 02:07:56 GMT"),
            ("X-OWS-Header", "   Leading and trailing whitespace.   "),
            // An HTTP/1.1 parser replaces obsolete line folding with a
            // space; `HeaderValue` cannot hold the CR LF.
            ("X-Obs-Fold-Header", "Obsolete     line folding."),
            ("Cache-Control", "max-age=60"),
            ("Cache-Control", "   must-revalidate"),
            ("Example-Dict", " a=1,    b=2;x=1;y=2,   c=(a   b   c)"),
            ("X-Empty-Header", ""),
        ],
    );
    let m = Message::from(&head);
    assert_eq!(field_line(&m, "host"), "www.example.com");
    assert_eq!(field_line(&m, "date"), "Tue, 20 Apr 2021 02:07:56 GMT");
    assert_eq!(
        field_line(&m, "x-ows-header"),
        "Leading and trailing whitespace."
    );
    assert_eq!(
        field_line(&m, "x-obs-fold-header"),
        "Obsolete     line folding."
    );
    assert_eq!(
        field_line(&m, "cache-control"),
        "max-age=60, must-revalidate"
    );
    assert_eq!(
        field_line(&m, "example-dict"),
        "a=1,    b=2;x=1;y=2,   c=(a   b   c)"
    );
    let params = SignatureParams::new([ComponentId::field("X-Empty-Header")]);
    let base = signature_base(&m, &params, &Config::new()).unwrap();
    assert!(base.starts_with("\"x-empty-header\": \n"), "{base}");
    // A name given in uppercase is lowercased.
    assert_eq!(ComponentId::field("Cache-Control").name(), "cache-control");
}

#[test]
fn strict_serialization_section_2_1_1() {
    let head = request(
        "GET",
        "/",
        &[("Example-Dict", " a=1,    b=2;x=1;y=2,   c=(a   b   c)")],
    );
    let m = Message::from(&head);
    let id = ComponentId::field("example-dict").with_sf();
    assert_eq!(
        value(&m, id.clone(), &dict_config()).unwrap(),
        "a=1, b=2;x=1;y=2, c=(a b c)"
    );
    // The type of the field must be known.
    assert!(matches!(
        value(&m, id.clone(), &Config::new()),
        Err(Error::InvalidValue { .. })
    ));
    // Several lines are combined before serialization.
    let head = request(
        "GET",
        "/",
        &[("Example-Dict", "a=1"), ("Example-Dict", "b=2,  a=3")],
    );
    assert_eq!(
        value(&(&head).into(), id.clone(), &dict_config()).unwrap(),
        "a=3, b=2"
    );
    // Built-in types: `priority` is a Dictionary, `cache-status` a List.
    let head = request(
        "GET",
        "/",
        &[("Priority", "u=1,   i"), ("Cache-Status", "a;hit,b")],
    );
    let m = Message::from(&head);
    let priority = ComponentId::field("priority").with_sf();
    assert_eq!(value(&m, priority, &Config::new()).unwrap(), "u=1, i");
    let status = ComponentId::field("cache-status").with_sf();
    assert_eq!(value(&m, status, &Config::new()).unwrap(), "a;hit, b");
    // A value that does not parse fails.
    let head = request("GET", "/", &[("Example-Dict", "a=(")]);
    assert!(matches!(
        value(&(&head).into(), id, &dict_config()),
        Err(Error::InvalidValue { .. })
    ));
    // An Item field.
    let config = Config::new().with_structured_field("x-item", StructuredType::Item);
    let head = request("GET", "/", &[("X-Item", "  \"a\";  b=1 ")]);
    let item = ComponentId::field("x-item").with_sf();
    assert_eq!(value(&(&head).into(), item, &config).unwrap(), "\"a\";b=1");
}

#[test]
fn dictionary_members_section_2_1_2() {
    let head = request(
        "GET",
        "/",
        &[("Example-Dict", " a=1, b=2;x=1;y=2, c=(a   b    c), d")],
    );
    let m = Message::from(&head);
    let key = |k: &str| {
        value(
            &m,
            ComponentId::field("example-dict").with_key(k),
            &dict_config(),
        )
    };
    assert_eq!(key("a").unwrap(), "1");
    assert_eq!(key("d").unwrap(), "?1");
    assert_eq!(key("b").unwrap(), "2;x=1;y=2");
    assert_eq!(key("c").unwrap(), "(a b c)");
    assert!(matches!(key("e"), Err(Error::MissingComponent { .. })));
    // Without a declared type, the field is read as a Dictionary.
    let id = ComponentId::field("example-dict").with_key("c");
    assert_eq!(value(&m, id, &Config::new()).unwrap(), "(a b c)");
    // A field of another known type fails.
    let head = request("GET", "/", &[("Cache-Status", "a=1")]);
    let id = ComponentId::field("cache-status").with_key("a");
    assert!(matches!(
        value(&(&head).into(), id, &Config::new()),
        Err(Error::InvalidValue { .. })
    ));
    // Both `key` and `sf` are allowed; `key` serializes strictly anyway.
    let id = ComponentId::field("example-dict").with_key("c").with_sf();
    assert_eq!(value(&m, id, &dict_config()).unwrap(), "(a b c)");
    // A malformed Dictionary fails.
    let head = request("GET", "/", &[("Example-Dict", "a=1, a b")]);
    let id = ComponentId::field("example-dict").with_key("a");
    assert!(matches!(
        value(&(&head).into(), id, &dict_config()),
        Err(Error::InvalidValue { .. })
    ));
    // The same field twice with different keys is fine.
    let params = SignatureParams::new([
        ComponentId::field("example-dict").with_key("a"),
        ComponentId::field("example-dict").with_key("d"),
        ComponentId::field("example-dict"),
    ]);
    let base = signature_base(&m, &params, &dict_config()).unwrap();
    assert!(base.starts_with(concat!(
        "\"example-dict\";key=\"a\": 1\n",
        "\"example-dict\";key=\"d\": ?1\n",
        "\"example-dict\": a=1, b=2;x=1;y=2, c=(a   b    c), d\n",
    )));
}

#[test]
fn binary_wrapped_fields_section_2_1_3() {
    let two = request(
        "GET",
        "/",
        &[
            ("Example-Header", "value, with, lots"),
            ("Example-Header", "of, commas"),
        ],
    );
    let one = request(
        "GET",
        "/",
        &[("Example-Header", "value, with, lots, of, commas")],
    );
    let bs = ComponentId::field("example-header").with_bs();
    let config = Config::new();
    assert_eq!(
        field_line(&(&two).into(), "example-header"),
        "value, with, lots, of, commas"
    );
    assert_eq!(
        field_line(&(&one).into(), "example-header"),
        "value, with, lots, of, commas"
    );
    assert_eq!(
        value(&(&two).into(), bs.clone(), &config).unwrap(),
        ":dmFsdWUsIHdpdGgsIGxvdHM=:, :b2YsIGNvbW1hcw==:"
    );
    assert_eq!(
        value(&(&one).into(), bs.clone(), &config).unwrap(),
        ":dmFsdWUsIHdpdGgsIGxvdHMsIG9mLCBjb21tYXM=:"
    );
    // `bs` carries bytes that a plain value cannot.
    let mut latin1 = request("GET", "/", &[]);
    latin1.headers.append(
        HeaderName::from_static("x-latin1"),
        whitetext_core::HeaderValue::from_bytes(b" caf\xe9 ").unwrap(),
    );
    let m = Message::from(&latin1);
    assert_eq!(
        value(&m, ComponentId::field("x-latin1").with_bs(), &config).unwrap(),
        ":Y2Fm6Q==:"
    );
    assert!(matches!(
        value(&m, ComponentId::field("x-latin1"), &config),
        Err(Error::InvalidValue { .. })
    ));
    // `bs` with `sf` or `key` is refused.
    for id in [bs.clone().with_sf(), bs.with_key("a")] {
        assert!(matches!(
            value(&(&one).into(), id, &dict_config()),
            Err(Error::InvalidComponent { .. })
        ));
    }
}

#[test]
fn trailer_fields_section_2_1_4() {
    let head = response(
        200,
        &[
            ("Content-Type", "text/plain"),
            ("Transfer-Encoding", "chunked"),
            ("Trailer", "Expires"),
        ],
    );
    let trailers = headers(&[("Expires", "Wed, 9 Nov 2022 07:28:00 GMT")]);
    let m: Message<'_> = ResponseContext::new(&head).with_trailers(&trailers).into();
    let params = SignatureParams::new([
        ComponentId::derived(Derived::Status),
        ComponentId::field("trailer"),
        ComponentId::field("expires").with_tr(),
    ]);
    let base = signature_base(&m, &params, &Config::new()).unwrap();
    assert!(base.starts_with(concat!(
        "\"@status\": 200\n",
        "\"trailer\": Expires\n",
        "\"expires\";tr: Wed, 9 Nov 2022 07:28:00 GMT\n",
    )));
    // The header and the trailer are distinct components.
    let header = ComponentId::field("expires");
    assert!(matches!(
        value(&m, header, &Config::new()),
        Err(Error::MissingComponent { .. })
    ));
    // Without trailers in the context, `tr` fails.
    let m = Message::from(&head);
    let tr = ComponentId::field("expires").with_tr();
    assert!(matches!(
        value(&m, tr, &Config::new()),
        Err(Error::MissingComponent { .. })
    ));
}

#[test]
fn derived_components_section_2_2() {
    let head = request("POST", "/path?param=value", &[("Host", "www.example.com")]);
    assert_eq!(derived(&head, Derived::Method).unwrap(), "POST");
    assert_eq!(
        derived(&head, Derived::Authority).unwrap(),
        "www.example.com"
    );
    assert_eq!(
        derived(&head, Derived::RequestTarget).unwrap(),
        "/path?param=value"
    );
    assert_eq!(derived(&head, Derived::Path).unwrap(), "/path");
    assert_eq!(derived(&head, Derived::Query).unwrap(), "?param=value");
    // The scheme is not in an HTTP/1.1 request head.
    assert!(matches!(
        derived(&head, Derived::Scheme),
        Err(Error::MissingComponent { .. })
    ));
    let https: Message<'_> = RequestContext::new(&head)
        .with_scheme(&Scheme::HTTPS)
        .into();
    let target = value(&https, Derived::TargetUri.into(), &Config::new()).unwrap();
    assert_eq!(target, "https://www.example.com/path?param=value");
    let http: Message<'_> = RequestContext::new(&head).with_scheme(&Scheme::HTTP).into();
    assert_eq!(
        value(&http, Derived::Scheme.into(), &Config::new()).unwrap(),
        "http"
    );
    // The method is case-sensitive and kept as is.
    let head = request("get", "/", &[("Host", "a")]);
    assert_eq!(derived(&head, Derived::Method).unwrap(), "get");
}

#[test]
fn request_target_section_2_2_5() {
    let head = request("GET", "/path?param=value", &[]);
    let absolute = "https://www.example.com/path?param=value";
    let m: Message<'_> = RequestContext::new(&head)
        .with_request_target(absolute)
        .into();
    assert_eq!(
        value(&m, Derived::RequestTarget.into(), &Config::new()).unwrap(),
        absolute
    );
    // CONNECT: the authority form.
    let mut connect = RequestHead::new(Method::CONNECT, whitetext_core::PathAndQuery::ROOT);
    connect.path = None;
    connect.authority = Some(Authority::try_from("www.example.com:80").unwrap());
    connect.headers = headers(&[("Host", "www.example.com")]);
    assert_eq!(
        derived(&connect, Derived::RequestTarget).unwrap(),
        "www.example.com:80"
    );
    // OPTIONS: the asterisk form.
    let options = request("OPTIONS", "*", &[("Host", "www.example.com")]);
    assert_eq!(derived(&options, Derived::RequestTarget).unwrap(), "*");
    // Their target URI has an empty path and no query.
    assert_eq!(derived(&options, Derived::Path).unwrap(), "/");
    assert_eq!(derived(&options, Derived::Query).unwrap(), "?");
    // A target with a control character is not a derived value.
    let m: Message<'_> = RequestContext::new(&head)
        .with_request_target("/a\nb")
        .into();
    assert!(matches!(
        value(&m, Derived::RequestTarget.into(), &Config::new()),
        Err(Error::InvalidValue { .. })
    ));
}

#[test]
fn authority_normalization_section_2_2_3() {
    let head = request("GET", "/", &[("Host", "WWW.Example.COM:443")]);
    let https: Message<'_> = RequestContext::new(&head)
        .with_scheme(&Scheme::HTTPS)
        .into();
    let authority = |m: &Message<'_>| value(m, Derived::Authority.into(), &Config::new());
    assert_eq!(authority(&https).unwrap(), "www.example.com");
    assert_eq!(
        value(&https, Derived::TargetUri.into(), &Config::new()).unwrap(),
        "https://www.example.com/"
    );
    // Without the scheme, the port stays; another port always does.
    assert_eq!(authority(&(&head).into()).unwrap(), "www.example.com:443");
    let http: Message<'_> = RequestContext::new(&head).with_scheme(&Scheme::HTTP).into();
    assert_eq!(authority(&http).unwrap(), "www.example.com:443");
    // The context's authority takes the place of `Host`.
    let proxy = Authority::try_from("Origin.Example:8080").unwrap();
    let m: Message<'_> = RequestContext::new(&head).with_authority(&proxy).into();
    assert_eq!(authority(&m).unwrap(), "origin.example:8080");
    // The head's authority (HTTP/2 `:authority`) is used before `Host`.
    let mut h2 = head.clone();
    h2.authority = Some(Authority::try_from("[2001:DB8::1]").unwrap());
    assert_eq!(derived(&h2, Derived::Authority).unwrap(), "[2001:db8::1]");
    // No authority, several `Host` fields, an invalid `Host`.
    let none = request("GET", "/", &[]);
    assert!(matches!(
        derived(&none, Derived::Authority),
        Err(Error::MissingComponent { .. })
    ));
    let two = request("GET", "/", &[("Host", "a"), ("Host", "b")]);
    assert!(matches!(
        derived(&two, Derived::Authority),
        Err(Error::InvalidValue { .. })
    ));
    let bad = request("GET", "/", &[("Host", "a b")]);
    assert!(matches!(
        derived(&bad, Derived::Authority),
        Err(Error::InvalidValue { .. })
    ));
}

#[test]
fn query_section_2_2_7() {
    let head = request("GET", "/path?param=value&foo=bar&baz=bat%2Dman", &[]);
    assert_eq!(
        derived(&head, Derived::Query).unwrap(),
        "?param=value&foo=bar&baz=bat%2Dman"
    );
    let head = request("POST", "/path?queryString", &[]);
    assert_eq!(derived(&head, Derived::Query).unwrap(), "?queryString");
    let head = request("POST", "/path", &[]);
    assert_eq!(derived(&head, Derived::Query).unwrap(), "?");
    assert_eq!(derived(&head, Derived::Path).unwrap(), "/path");
}

#[test]
fn query_parameters_section_2_2_8() {
    let head = request("GET", "/path?param=value&foo=bar&baz=batman&qux=", &[]);
    let m = Message::from(&head);
    let params = SignatureParams::new([
        ComponentId::query_param("baz"),
        ComponentId::query_param("qux"),
        ComponentId::query_param("param"),
    ]);
    let base = signature_base(&m, &params, &Config::new()).unwrap();
    assert!(base.starts_with(concat!(
        "\"@query-param\";name=\"baz\": batman\n",
        "\"@query-param\";name=\"qux\": \n",
        "\"@query-param\";name=\"param\": value\n",
    )));
    let head = request(
        "GET",
        concat!(
            "/parameters?var=this%20is%20a%20big%0Amultiline%20value&",
            "bar=with+plus+whitespace&fa%C3%A7ade%22%3A%20=something",
        ),
        &[
            ("Host", "www.example.com"),
            ("Date", "Tue, 20 Apr 2021 02:07:56 GMT"),
        ],
    );
    let m = Message::from(&head);
    let param = |name: &str| value(&m, ComponentId::query_param(name), &Config::new());
    assert_eq!(
        param("var").unwrap(),
        "this%20is%20a%20big%0Amultiline%20value"
    );
    assert_eq!(param("bar").unwrap(), "with%20plus%20whitespace");
    assert_eq!(param("fa%C3%A7ade%22%3A%20").unwrap(), "something");
    // The name is matched encoded: the decoded form is not found.
    assert!(param("façade\": ").is_err());
    let spaced = request("GET", "/p?a+b=1", &[]);
    let spaced = Message::from(&spaced);
    let param_of = |name: &str| value(&spaced, ComponentId::query_param(name), &Config::new());
    assert_eq!(param_of("a%20b").unwrap(), "1");
    assert!(matches!(
        param_of("a b"),
        Err(Error::MissingComponent { .. })
    ));
    assert!(matches!(
        param_of("a+b"),
        Err(Error::MissingComponent { .. })
    ));
    assert!(matches!(
        param("absent"),
        Err(Error::MissingComponent { .. })
    ));
    // A repeated name must not be signed.
    let head = request("GET", "/p?a=1&b=2&a=3", &[]);
    let id = ComponentId::query_param("a");
    assert!(matches!(
        value(&(&head).into(), id, &Config::new()),
        Err(Error::InvalidValue { .. })
    ));
    // Decoding: `+`, stray `%`, a name without `=`, and
    // re-encoding of `~` and `!`, which the form encoding escapes.
    let head = request("GET", "/p?x=%zz%4&y=%FF&z&w=a~b!c*d-e.f_g", &[]);
    let m = Message::from(&head);
    let param = |name: &str| value(&m, ComponentId::query_param(name), &Config::new());
    assert_eq!(param("x").unwrap(), "%25zz%254");
    assert_eq!(param("z").unwrap(), "");
    assert_eq!(param("w").unwrap(), "a%7Eb%21c*d-e.f_g");
    // The URL Standard would decode invalid UTF-8 to U+FFFD, so `%FF`,
    // `%FE` and `%EF%BF%BD` would sign alike: a parameter whose name or
    // value is not UTF-8 fails instead.
    assert!(matches!(param("y"), Err(Error::InvalidValue { .. })));
    let head = request("GET", "/p?a=%EF%BF%BD&%FF=1&b=%FE", &[]);
    let m = Message::from(&head);
    let param = |name: &str| value(&m, ComponentId::query_param(name), &Config::new());
    assert_eq!(param("a").unwrap(), "%EF%BF%BD");
    assert!(matches!(
        param("%EF%BF%BD"),
        Err(Error::InvalidValue { .. })
    ));
    assert!(matches!(param("b"), Err(Error::InvalidValue { .. })));
    // `@query-param` needs its name.
    let bare = ComponentId::derived(Derived::QueryParam);
    assert!(matches!(
        value(&m, bare, &Config::new()),
        Err(Error::InvalidComponent { .. })
    ));
}

#[test]
fn status_section_2_2_9() {
    let head = response(200, &[("Date", "Fri, 26 Mar 2010 00:05:00 GMT")]);
    let m = Message::from(&head);
    assert_eq!(
        value(&m, Derived::Status.into(), &Config::new()).unwrap(),
        "200"
    );
    // Not in a request, and not with `req`.
    let req = request("GET", "/", &[]);
    assert!(matches!(
        derived(&req, Derived::Status),
        Err(Error::InvalidComponent { .. })
    ));
    let id = ComponentId::derived(Derived::Status).with_req();
    assert!(matches!(
        value(&m, id, &Config::new()),
        Err(Error::InvalidComponent { .. })
    ));
}

#[test]
fn signature_params_section_2_3() {
    let params = SignatureParams::new([
        ComponentId::derived(Derived::TargetUri),
        ComponentId::derived(Derived::Authority),
        ComponentId::field("date"),
        ComponentId::field("cache-control"),
    ])
    .with_keyid("test-key-rsa-pss")
    .with_alg(Algorithm::RsaPssSha512)
    .with_created(1618884475)
    .with_expires(1618884775);
    assert_eq!(
        params.serialize().unwrap(),
        concat!(
            "(\"@target-uri\" \"@authority\" \"date\" \"cache-control\")",
            ";keyid=\"test-key-rsa-pss\";alg=\"rsa-pss-sha512\"",
            ";created=1618884475;expires=1618884775",
        )
    );
    assert_eq!(params.created(), Some(1618884475));
    assert_eq!(params.expires(), Some(1618884775));
    assert_eq!(params.keyid(), Some("test-key-rsa-pss"));
    assert_eq!(params.algorithm(), Ok(Some(Algorithm::RsaPssSha512)));
    assert_eq!(params.nonce(), None);
    assert_eq!(params.tag(), None);
    // Setting a parameter again keeps its place.
    let again = params.clone().with_keyid("other");
    assert_eq!(again.params().get_index(0).unwrap().0.as_str(), "keyid");
    assert_eq!(again.keyid(), Some("other"));
    // Every registered parameter name is a valid Key.
    let all = SignatureParams::new([])
        .with_created(1)
        .with_expires(2)
        .with_nonce("n")
        .with_alg(Algorithm::Ed25519)
        .with_keyid("k")
        .with_tag("t");
    assert_eq!(all.params().len(), 6);
    assert_eq!(
        all.serialize().unwrap(),
        "();created=1;expires=2;nonce=\"n\";alg=\"ed25519\";keyid=\"k\";tag=\"t\""
    );
    let flags = ComponentId::field("a")
        .with_sf()
        .with_key("k")
        .with_bs()
        .with_tr()
        .with_req();
    assert_eq!(flags.params().len(), 5);
    assert_eq!(ComponentId::query_param("q").params().len(), 1);
}

/// The response digest line of RFC 9421 §2.4.
const RESPONSE_503_DIGEST: &str = concat!(
    "\"content-digest\": sha-512=:0Y6iCBzGg5rZtoXS95Ijz03mslf6KAMCloESHObf",
    "wnHJDbkkWWQz6PhhU9kxsTbARtY2PTBOzq24uJFpHsMuAg==:",
);

#[test]
fn request_components_in_a_response_section_2_4() {
    let (resp, req) = section_2_4();
    let m: Message<'_> = ResponseContext::new(&resp)
        .with_request(RequestContext::new(&req))
        .into();
    let params = SignatureParams::new([
        Derived::Status.into(),
        ComponentId::field("content-digest"),
        ComponentId::field("content-type"),
        ComponentId::derived(Derived::Authority).with_req(),
        ComponentId::derived(Derived::Method).with_req(),
        ComponentId::derived(Derived::Path).with_req(),
        ComponentId::field("content-digest").with_req(),
    ])
    .with_created(1618884479)
    .with_keyid("test-key-ecc-p256");
    let expected = base(&[
        "\"@status\": 503",
        RESPONSE_503_DIGEST,
        "\"content-type\": application/json",
        "\"@authority\";req: example.com",
        "\"@method\";req: POST",
        "\"@path\";req: /foo",
        &alloc::format!("\"content-digest\";req: {REQUEST_DIGEST}"),
        concat!(
            "\"@signature-params\": (\"@status\" \"content-digest\" \"content-type\" ",
            "\"@authority\";req \"@method\";req \"@path\";req \"content-digest\";req)",
            ";created=1618884479;keyid=\"test-key-ecc-p256\"",
        ),
    ]);
    assert_eq!(
        signature_base(&m, &params, &Config::new()).unwrap(),
        expected
    );

    let params = SignatureParams::new([
        Derived::Status.into(),
        ComponentId::field("content-digest"),
        ComponentId::field("content-type"),
        ComponentId::derived(Derived::Authority).with_req(),
        ComponentId::derived(Derived::Method).with_req(),
        ComponentId::derived(Derived::Path).with_req(),
        ComponentId::derived(Derived::Query).with_req(),
        ComponentId::field("content-digest").with_req(),
        ComponentId::field("content-type").with_req(),
        ComponentId::field("content-length").with_req(),
    ])
    .with_created(1618884479)
    .with_keyid("test-key-ecc-p256");
    let expected = base(&[
        "\"@status\": 503",
        RESPONSE_503_DIGEST,
        "\"content-type\": application/json",
        "\"@authority\";req: example.com",
        "\"@method\";req: POST",
        "\"@path\";req: /foo",
        "\"@query\";req: ?param=Value&Pet=dog",
        &alloc::format!("\"content-digest\";req: {REQUEST_DIGEST}"),
        "\"content-type\";req: application/json",
        "\"content-length\";req: 18",
        concat!(
            "\"@signature-params\": (\"@status\" \"content-digest\" \"content-type\" ",
            "\"@authority\";req \"@method\";req \"@path\";req \"@query\";req ",
            "\"content-digest\";req \"content-type\";req \"content-length\";req)",
            ";created=1618884479;keyid=\"test-key-ecc-p256\"",
        ),
    ]);
    assert_eq!(
        signature_base(&m, &params, &Config::new()).unwrap(),
        expected
    );

    // `req` in a request, `req` without the request, a request component
    // of a response without `req`.
    let id = ComponentId::derived(Derived::Method).with_req();
    assert!(matches!(
        value(&(&req).into(), id.clone(), &Config::new()),
        Err(Error::InvalidComponent { .. })
    ));
    let field = ComponentId::field("date").with_req();
    assert!(matches!(
        value(&(&req).into(), field.clone(), &Config::new()),
        Err(Error::InvalidComponent { .. })
    ));
    let alone = Message::from(&resp);
    assert!(matches!(
        value(&alone, id, &Config::new()),
        Err(Error::MissingComponent { .. })
    ));
    assert!(matches!(
        value(&alone, field, &Config::new()),
        Err(Error::MissingComponent { .. })
    ));
    assert!(matches!(
        value(&m, Derived::Method.into(), &Config::new()),
        Err(Error::InvalidComponent { .. })
    ));
}

#[test]
fn signature_base_figure_1_section_2_5() {
    let head = test_request();
    let params = SignatureParams::new([
        Derived::Method.into(),
        Derived::Authority.into(),
        Derived::Path.into(),
        ComponentId::field("content-digest"),
        ComponentId::field("content-length"),
        ComponentId::field("content-type"),
    ])
    .with_created(1618884473)
    .with_keyid("test-key-rsa-pss");
    let expected = base(&[
        "\"@method\": POST",
        "\"@authority\": example.com",
        "\"@path\": /foo",
        &alloc::format!("\"content-digest\": {REQUEST_DIGEST}"),
        "\"content-length\": 18",
        "\"content-type\": application/json",
        concat!(
            "\"@signature-params\": (\"@method\" \"@authority\" \"@path\" ",
            "\"content-digest\" \"content-length\" \"content-type\")",
            ";created=1618884473;keyid=\"test-key-rsa-pss\"",
        ),
    ]);
    let base = signature_base(&(&head).into(), &params, &Config::new()).unwrap();
    assert_eq!(base, expected);
}

#[test]
fn duplicates_and_identifiers() {
    let (resp, req) = section_2_4();
    let m: Message<'_> = ResponseContext::new(&resp)
        .with_request(RequestContext::new(&req))
        .into();
    let config = Config::new().with_structured_field("content-digest", StructuredType::Dictionary);
    // The same identifier twice, with its parameters in another order.
    let params = SignatureParams::new([
        ComponentId::field("content-digest").with_sf().with_req(),
        ComponentId::field("content-type"),
        ComponentId::field("content-digest").with_req().with_sf(),
    ]);
    assert!(matches!(
        signature_base(&m, &params, &config),
        Err(Error::DuplicateComponent(_))
    ));
    // Same name, different parameters: distinct.
    let params = SignatureParams::new([
        ComponentId::field("content-digest"),
        ComponentId::field("content-digest").with_req(),
        ComponentId::field("content-digest").with_sf(),
    ]);
    signature_base(&m, &params, &config).unwrap();
    assert_eq!(
        ComponentId::field("a").with_sf().with_req(),
        ComponentId::field("a").with_req().with_sf()
    );
    assert_ne!(ComponentId::field("a").with_sf(), ComponentId::field("a"));
    assert_ne!(ComponentId::query_param("a"), ComponentId::query_param("b"));
    // Invalid identifiers, refused when the base is created.
    let head = test_request();
    let invalid = [
        ComponentId::derived(Derived::Method).with_sf(),
        ComponentId::derived(Derived::Method).with_tr(),
        ComponentId::field("@unknown"),
        ComponentId::field("@signature-params"),
        ComponentId::field("bad name"),
        ComponentId::field(""),
    ];
    for id in invalid {
        let params = SignatureParams::new([id.clone()]);
        let result = signature_base(&(&head).into(), &params, &Config::new());
        assert!(
            matches!(result, Err(Error::InvalidComponent { .. })),
            "{id}: {result:?}"
        );
    }
    assert_eq!(Derived::ALL.len(), 9);
    for d in Derived::ALL {
        assert_eq!(Derived::from_name(d.name()), Some(d));
        assert_eq!(ComponentId::from(d).derived_component(), Some(d));
    }
    assert_eq!(Derived::from_name("@Method"), None);
    // Parameters only an Item can carry.
    let key = |k: &str| Key::new(k).unwrap();
    let invalid = [
        Item::new(BareItem::String("date".into()))
            .with_param(key("name"), BareItem::String("x".into())),
        Item::new(BareItem::String("date".into())).with_param(key("foo"), true),
        Item::new(BareItem::String("date".into())).with_param(key("sf"), false),
        Item::new(BareItem::String("date".into())).with_param(key("sf"), 1),
        Item::new(BareItem::String("date".into())).with_param(key("key"), 1),
        Item::new(BareItem::String("@query-param".into())),
        Item::new(BareItem::String("@status".into())).with_param(key("req"), true),
    ];
    for item in invalid {
        let result = ComponentId::from_item(&item);
        assert!(
            matches!(result, Err(Error::InvalidComponent { .. })),
            "{result:?}"
        );
    }
    let token = Item::new(BareItem::Token(Token::new("date").unwrap()));
    assert!(matches!(
        ComponentId::from_item(&token),
        Err(Error::InvalidParams(_))
    ));
    let item = Item::new(BareItem::String("@query-param".into()))
        .with_param(key("name"), BareItem::String("a".into()));
    let id = ComponentId::from_item(&item).unwrap();
    assert_eq!(id, ComponentId::query_param("a"));
    assert_eq!(id.to_item(), item);
}
