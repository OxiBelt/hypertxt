//! Tests of the storage model (§5.7) and the retrieval algorithm (§5.8.3).

use alloc::string::String;
use alloc::vec::Vec;

use super::*;
use crate::date::HttpDate;
use crate::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};

const NOW: i64 = 1_700_000_000;

fn at(secs: i64) -> HttpDate {
    HttpDate::from_unix_secs(secs).unwrap()
}

fn now() -> HttpDate {
    at(NOW)
}

fn set(jar: &mut Jar, line: &str, context: &Context<'_>) -> Result<(), Ignored> {
    let cookie = SetCookie::parse(line.as_bytes()).expect("parses");
    jar.store(&cookie, context, now())
}

fn get(jar: &mut Jar, context: &Context<'_>) -> String {
    jar.cookie_string(context, now())
        .map(|s| String::from_utf8(s).unwrap())
        .unwrap_or_default()
}

fn http(host: &'static str, path: &'static str) -> Context<'static> {
    Context::new(host, path)
}

#[test]
fn host_only_and_domain_cookies() {
    let mut jar = Jar::new();
    let www = http("www.example.com", "/");
    set(&mut jar, "host=1", &www).unwrap();
    set(&mut jar, "dom=2; Domain=example.com", &www).unwrap();
    set(&mut jar, "dot=3; Domain=.EXAMPLE.com", &www).unwrap();
    assert_eq!(get(&mut jar, &www), "host=1; dom=2; dot=3");
    assert_eq!(get(&mut jar, &http("example.com", "/")), "dom=2; dot=3");
    assert_eq!(
        get(&mut jar, &http("a.www.example.com", "/")),
        "dom=2; dot=3"
    );
    assert_eq!(get(&mut jar, &http("example.org", "/")), "");
    let host_only = jar.iter().find(|c| c.name() == b"host").unwrap();
    assert!(host_only.is_host_only());
    assert_eq!(host_only.domain(), "www.example.com");
}

#[test]
fn refuses_foreign_and_public_suffix_domains() {
    let mut jar = Jar::new();
    let www = http("www.example.com", "/");
    assert_eq!(
        set(&mut jar, "a=1; Domain=example.org", &www),
        Err(Ignored::Domain)
    );
    assert_eq!(
        set(&mut jar, "a=1; Domain=sub.www.example.com", &www),
        Err(Ignored::Domain)
    );
    assert_eq!(
        set(&mut jar, "a=1; Domain=com", &www),
        Err(Ignored::PublicSuffix)
    );
    assert_eq!(
        set(&mut jar, "a=1; Domain=exämple.com", &www),
        Err(Ignored::Domain)
    );
    // A public suffix that is the host itself makes a host-only cookie.
    let localhost = http("localhost", "/");
    set(&mut jar, "a=1; Domain=localhost", &localhost).unwrap();
    assert!(jar.iter().next().unwrap().is_host_only());
    // A custom list.
    let mut jar = Jar::new().with_public_suffixes(|d: &str| d == "co.uk" || !d.contains('.'));
    let shop = http("shop.example.co.uk", "/");
    assert_eq!(
        set(&mut jar, "a=1; Domain=co.uk", &shop),
        Err(Ignored::PublicSuffix)
    );
    set(&mut jar, "a=1; Domain=example.co.uk", &shop).unwrap();
    // Without any list, even `com` is accepted.
    let mut jar = Jar::new().without_public_suffixes();
    set(&mut jar, "a=1; Domain=com", &www).unwrap();
    assert_eq!(get(&mut jar, &http("other.com", "/")), "a=1");
}

#[test]
fn ip_hosts_get_no_subdomain_cookies() {
    let mut jar = Jar::new();
    let ip = http("192.0.2.1", "/");
    set(&mut jar, "a=1", &ip).unwrap();
    set(&mut jar, "b=2; Domain=192.0.2.1", &ip).unwrap();
    assert_eq!(
        set(&mut jar, "c=3; Domain=0.2.1", &ip),
        Err(Ignored::Domain)
    );
    assert_eq!(get(&mut jar, &ip), "a=1; b=2");
    let v6 = http("[2001:DB8::1]", "/");
    set(&mut jar, "v6=1", &v6).unwrap();
    assert_eq!(get(&mut jar, &http("2001:db8::1", "/")), "v6=1");
}

#[test]
fn refuses_hosts_that_do_not_canonicalize() {
    let mut jar = Jar::new();
    assert_eq!(
        set(&mut jar, "a=1", &http("ex_ample.com", "/")),
        Err(Ignored::Host)
    );
    assert_eq!(jar.cookie_string(&http("ex_ample.com", "/"), now()), None);
}

#[test]
fn default_and_explicit_paths() {
    let mut jar = Jar::new();
    let page = http("example.com", "/docs/web/page");
    set(&mut jar, "default=1", &page).unwrap();
    set(&mut jar, "root=2; Path=/", &page).unwrap();
    set(&mut jar, "relative=3; Path=docs", &page).unwrap();
    set(&mut jar, "empty=4; Path=", &page).unwrap();
    let paths: Vec<_> = jar
        .iter()
        .map(|c| (c.name().to_vec(), c.path().to_vec()))
        .collect();
    assert!(paths.contains(&(b"default".to_vec(), b"/docs/web".to_vec())));
    assert!(paths.contains(&(b"root".to_vec(), b"/".to_vec())));
    assert!(paths.contains(&(b"relative".to_vec(), b"/docs/web".to_vec())));
    assert!(paths.contains(&(b"empty".to_vec(), b"/docs/web".to_vec())));
    assert_eq!(get(&mut jar, &http("example.com", "/docs")), "root=2");
    assert_eq!(
        get(&mut jar, &http("example.com", "/docs/web/x")),
        "default=1; relative=3; empty=4; root=2"
    );
}

#[test]
fn orders_by_path_length_then_creation() {
    let mut jar = Jar::new();
    let root = http("example.com", "/");
    set(&mut jar, "b=1; Path=/", &root).unwrap();
    set(&mut jar, "a=2; Path=/x", &root).unwrap();
    set(&mut jar, "c=3; Path=/", &root).unwrap();
    // Replacing keeps the creation time, and so the place.
    set(&mut jar, "b=4; Path=/", &root).unwrap();
    assert_eq!(get(&mut jar, &http("example.com", "/x/y")), "a=2; b=4; c=3");
}

#[test]
fn expiry_and_removal() {
    let mut jar = Jar::new();
    let root = http("example.com", "/");
    set(&mut jar, "session=1", &root).unwrap();
    set(&mut jar, "max=2; Max-Age=60", &root).unwrap();
    set(
        &mut jar,
        "exp=3; Expires=Wed, 01 Jan 2200 00:00:00 GMT",
        &root,
    )
    .unwrap();
    let session = jar.iter().find(|c| c.name() == b"session").unwrap();
    assert!(!session.is_persistent());
    let max = jar.iter().find(|c| c.name() == b"max").unwrap();
    assert_eq!(max.expiry(), Some(at(NOW + 60)));
    // The 400-day limit.
    let exp = jar.iter().find(|c| c.name() == b"exp").unwrap();
    assert_eq!(exp.expiry(), Some(at(NOW + MAX_LIFETIME_SECS)));
    set(&mut jar, "big=4; Max-Age=999999999999999999999", &root).unwrap();
    let big = jar.iter().find(|c| c.name() == b"big").unwrap();
    assert_eq!(big.expiry(), Some(at(NOW + MAX_LIFETIME_SECS)));
    // Max-Age wins over Expires, whatever the order.
    set(
        &mut jar,
        "both=5; Max-Age=10; Expires=Wed, 01 Jan 2200 00:00:00 GMT",
        &root,
    )
    .unwrap();
    let both = jar.iter().find(|c| c.name() == b"both").unwrap();
    assert_eq!(both.expiry(), Some(at(NOW + 10)));
    // Removal with Max-Age=0, a negative Max-Age and a past date.
    set(&mut jar, "max=; Max-Age=0", &root).unwrap();
    set(&mut jar, "exp=; Max-Age=-1", &root).unwrap();
    set(
        &mut jar,
        "session=; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
        &root,
    )
    .unwrap();
    assert_eq!(get(&mut jar, &root), "big=4; both=5");
    // Expired cookies are evicted when read.
    assert_eq!(jar.cookie_string(&root, at(NOW + 11)).unwrap(), b"big=4");
    assert_eq!(jar.len(), 1);
    // Ending the session removes session cookies only.
    set(&mut jar, "s=1", &root).unwrap();
    jar.end_session();
    assert_eq!(get(&mut jar, &root), "big=4");
}

#[test]
fn removal_of_a_cookie_that_does_not_exist_stores_nothing() {
    let mut jar = Jar::new();
    set(&mut jar, "gone=; Max-Age=0", &http("example.com", "/")).unwrap();
    assert!(jar.is_empty());
    assert_eq!(jar.iter().count(), 0);
}

#[test]
fn secure_cookies() {
    let mut jar = Jar::new();
    let plain = http("example.com", "/");
    let secure = http("example.com", "/").with_secure(true);
    assert_eq!(set(&mut jar, "s=1; Secure", &plain), Err(Ignored::Secure));
    set(&mut jar, "s=1; Secure; Path=/login", &secure).unwrap();
    assert_eq!(get(&mut jar, &http("example.com", "/login")), "");
    assert_eq!(
        get(&mut jar, &http("example.com", "/login").with_secure(true)),
        "s=1"
    );
    // An insecure origin cannot overlay it (§5.7 step 16)...
    let login = http("example.com", "/login/en");
    assert_eq!(
        set(&mut jar, "s=2; Path=/login", &plain),
        Err(Ignored::OverlaysSecure)
    );
    assert_eq!(set(&mut jar, "s=2", &login), Err(Ignored::OverlaysSecure));
    assert_eq!(
        set(&mut jar, "s=2; Domain=example.com; Path=/login", &plain),
        Err(Ignored::OverlaysSecure)
    );
    // ...but may set one of the same name for a path outside it.
    set(&mut jar, "s=3; Path=/", &plain).unwrap();
    set(&mut jar, "s=4; Path=/foo", &plain).unwrap();
}

#[test]
fn http_only_cookies_and_non_http_apis() {
    let mut jar = Jar::new();
    let http_api = http("example.com", "/");
    let script = http("example.com", "/").with_api(Api::NonHttp);
    set(&mut jar, "h=1; HttpOnly", &http_api).unwrap();
    assert_eq!(
        set(&mut jar, "x=1; HttpOnly", &script),
        Err(Ignored::HttpOnly)
    );
    assert_eq!(set(&mut jar, "h=2", &script), Err(Ignored::HttpOnly));
    set(&mut jar, "j=3", &script).unwrap();
    assert_eq!(get(&mut jar, &script), "j=3");
    assert_eq!(get(&mut jar, &http_api), "h=1; j=3");
}

#[test]
fn same_site_storage() {
    let mut jar = Jar::new();
    let cross = http("example.com", "/").with_site(Site::CrossSite);
    let secure_cross = cross.with_secure(true);
    assert_eq!(set(&mut jar, "a=1", &cross), Err(Ignored::CrossSite));
    assert_eq!(
        set(&mut jar, "a=1; SameSite=Lax", &cross),
        Err(Ignored::CrossSite)
    );
    // SameSite=None needs Secure.
    assert_eq!(
        set(&mut jar, "n=1; SameSite=None", &http("example.com", "/")),
        Err(Ignored::SameSiteNone)
    );
    set(&mut jar, "n=1; SameSite=None; Secure", &secure_cross).unwrap();
    // A top-level navigation sets any of them.
    set(
        &mut jar,
        "s=1; SameSite=Strict",
        &cross.with_top_level_navigation(true),
    )
    .unwrap();
    // A non-HTTP API in a cross-site document sets none.
    let script = cross.with_api(Api::NonHttp).with_top_level_navigation(true);
    assert_eq!(set(&mut jar, "b=1", &script), Err(Ignored::CrossSite));
}

#[test]
fn same_site_retrieval() {
    let mut jar = Jar::new();
    let site = http("example.com", "/").with_secure(true);
    set(&mut jar, "strict=1; SameSite=Strict", &site).unwrap();
    set(&mut jar, "lax=2; SameSite=Lax", &site).unwrap();
    set(&mut jar, "none=3; SameSite=None; Secure", &site).unwrap();
    set(&mut jar, "default=4; SameSite=bogus", &site).unwrap();
    assert_eq!(get(&mut jar, &site), "strict=1; lax=2; none=3; default=4");
    let cross = site.with_site(Site::CrossSite);
    assert_eq!(get(&mut jar, &cross), "none=3");
    let navigation = cross.with_top_level_navigation(true);
    assert_eq!(get(&mut jar, &navigation), "lax=2; none=3; default=4");
    let post = navigation.with_method(&Method::POST);
    assert_eq!(get(&mut jar, &post), "none=3");
    assert_eq!(get(&mut jar, &navigation.with_api(Api::NonHttp)), "none=3");
}

#[test]
fn lax_allowing_unsafe() {
    let config = JarConfig {
        lax_allowing_unsafe_secs: Some(120),
        ..JarConfig::default()
    };
    let mut jar = Jar::with_config(config);
    let site = http("example.com", "/");
    set(&mut jar, "default=1", &site).unwrap();
    set(&mut jar, "lax=2; SameSite=Lax", &site).unwrap();
    let post = site
        .with_site(Site::CrossSite)
        .with_top_level_navigation(true)
        .with_method(&Method::POST);
    assert_eq!(get(&mut jar, &post), "default=1");
    assert_eq!(jar.cookie_string(&post, at(NOW + 121)), None);
}

#[test]
fn name_prefixes() {
    let mut jar = Jar::new();
    let secure = http("www.example.com", "/").with_secure(true);
    assert_eq!(set(&mut jar, "__Secure-a=1", &secure), Err(Ignored::Prefix));
    assert_eq!(
        set(&mut jar, "__SECURE-a=1; Domain=example.com", &secure),
        Err(Ignored::Prefix)
    );
    set(
        &mut jar,
        "__secure-a=1; Domain=example.com; Secure",
        &secure,
    )
    .unwrap();
    for line in [
        "__Host-b=1",
        "__Host-b=1; Secure",
        "__host-b=1; Secure; Domain=example.com; Path=/",
        "__HOST-b=1; Secure; Path=/x",
    ] {
        assert_eq!(set(&mut jar, line, &secure), Err(Ignored::Prefix), "{line}");
    }
    // An empty `Path` stands for the default path, which must be `/`.
    let deep = http("www.example.com", "/x/y").with_secure(true);
    assert_eq!(
        set(&mut jar, "__Host-b=1; Secure; Path=", &deep),
        Err(Ignored::Prefix)
    );
    set(&mut jar, "__Host-e=1; Secure; Path=", &secure).unwrap();
    set(&mut jar, "__Host-b=1; Secure; Path=/", &secure).unwrap();
    // A nameless cookie cannot pose as a prefixed one.
    assert_eq!(set(&mut jar, "__Host-c", &secure), Err(Ignored::Prefix));
    assert_eq!(set(&mut jar, "=__Secure-d", &secure), Err(Ignored::Prefix));
}

#[test]
fn nameless_and_empty_cookies() {
    let mut jar = Jar::new();
    let root = http("example.com", "/");
    assert_eq!(set(&mut jar, "=", &root), Err(Ignored::Empty));
    assert_eq!(set(&mut jar, "", &root), Err(Ignored::Empty));
    set(&mut jar, "bare", &root).unwrap();
    set(&mut jar, "empty=", &root).unwrap();
    assert_eq!(get(&mut jar, &root), "bare; empty=");
}

#[test]
fn control_characters_and_lengths() {
    let mut jar = Jar::new();
    let root = http("example.com", "/");
    let cookie = SetCookie::new("a", "b\x01c");
    assert_eq!(jar.store(&cookie, &root, now()), Err(Ignored::Control));
    let cookie = SetCookie::new("a", "b\tc");
    jar.store(&cookie, &root, now()).unwrap();
    let long = SetCookie::new("a", "x".repeat(MAX_NAME_VALUE));
    assert_eq!(jar.store(&long, &root, now()), Err(Ignored::TooLong));
    let fits = SetCookie::new("a", "x".repeat(MAX_NAME_VALUE - 1));
    jar.store(&fits, &root, now()).unwrap();
}

#[test]
fn per_domain_eviction_prefers_insecure_and_least_recently_used() {
    let config = JarConfig {
        max_cookies_per_domain: 3,
        ..JarConfig::default()
    };
    let mut jar = Jar::with_config(config);
    let secure = http("example.com", "/").with_secure(true);
    set(&mut jar, "s=1; Secure", &secure).unwrap();
    set(&mut jar, "a=1; Path=/a", &secure).unwrap();
    set(&mut jar, "b=1; Path=/b", &secure).unwrap();
    // Touch `a`: `b` becomes the least recently used insecure cookie,
    // older than the new `c`.
    jar.cookie_string(&http("example.com", "/a"), at(NOW + 5));
    set(&mut jar, "c=1", &secure).unwrap();
    let mut names: Vec<_> = jar.iter().map(|c| c.name().to_vec()).collect();
    names.sort();
    assert_eq!(names, [b"a".to_vec(), b"c".to_vec(), b"s".to_vec()]);
    assert_eq!(jar.len(), 3);
}

#[test]
fn global_eviction_removes_the_least_recently_used() {
    let config = JarConfig {
        max_cookies: 2,
        ..JarConfig::default()
    };
    let mut jar = Jar::with_config(config);
    set(&mut jar, "a=1", &http("a.example", "/")).unwrap();
    set(&mut jar, "b=1", &http("b.example", "/")).unwrap();
    set(&mut jar, "c=1", &http("c.example", "/")).unwrap();
    assert_eq!(jar.len(), 2);
    assert_eq!(get(&mut jar, &http("a.example", "/")), "");
    assert_eq!(get(&mut jar, &http("c.example", "/")), "c=1");
}

#[test]
fn store_response_and_cookie_header() {
    let mut jar = Jar::new();
    let mut headers = HeaderMap::new();
    for line in ["a=1", "b=2; Path=/x", "\x01bad=1", "c=3; Secure"] {
        headers.append(
            HeaderName::SET_COOKIE,
            HeaderValue::from_bytes(line.as_bytes()).unwrap(),
        );
    }
    headers.append(
        HeaderName::from_static("set-cookie2"),
        HeaderValue::from_static("old=1"),
    );
    let root = http("example.com", "/");
    assert_eq!(
        jar.store_response(StatusCode::CONTINUE, &headers, &root, now()),
        0
    );
    assert_eq!(
        jar.store_response(StatusCode::EARLY_HINTS, &headers, &root, now()),
        0
    );
    assert_eq!(
        jar.store_response(StatusCode::NOT_FOUND, &headers, &root, now()),
        2
    );
    let mut upgraded = Jar::new();
    assert_eq!(
        upgraded.store_response(StatusCode::SWITCHING_PROTOCOLS, &headers, &root, now()),
        2
    );
    let mut request = HeaderMap::new();
    assert!(jar.add_cookie_header(&mut request, &http("example.com", "/x"), now()));
    let line = request.get(HeaderName::COOKIE).unwrap();
    assert_eq!(line.as_bytes(), b"b=2; a=1");
    assert!(line.is_sensitive());
    let mut none = HeaderMap::new();
    assert!(!jar.add_cookie_header(&mut none, &http("example.org", "/"), now()));
    assert!(none.is_empty());
}

#[test]
fn context_for_request() {
    let mut head = crate::RequestHead::new(
        Method::POST,
        crate::uri::PathAndQuery::from_bytes(b"/a/b?q=1").unwrap(),
    );
    head.scheme = Some(crate::Scheme::HTTPS);
    head.authority = Some(crate::uri::Authority::from_bytes(b"Example.com:8443").unwrap());
    let context = Context::for_request(&head).unwrap();
    assert_eq!(context.host(), "Example.com");
    assert_eq!(context.path(), "/a/b");
    assert!(context.is_secure());
    assert!(!context.is_safe_method());
    // Ports do not separate cookies.
    let mut jar = Jar::new();
    set(&mut jar, "a=1; Path=/", &context).unwrap();
    assert_eq!(
        get(&mut jar, &http("example.com", "/").with_secure(true)),
        "a=1"
    );
}

#[test]
fn refuses_built_cookies_no_field_yields() {
    let mut jar = Jar::new();
    let root = http("example.com", "/");
    for (name, value) in [
        (" __Host-sid", "evil"),
        ("__Host-sid ", "evil"),
        ("a=b", "1"),
        ("a;b", "1"),
        ("a", "1; __Secure-x=evil"),
        ("a", "1 "),
        ("", " __Host-y=evil"),
    ] {
        let cookie = SetCookie::new(name, value);
        assert_eq!(
            jar.store(&cookie, &root, now()),
            Err(Ignored::Syntax),
            "{name:?}={value:?}"
        );
    }
    assert_eq!(jar.len(), 0);
    // A built `Domain` with a leading dot means what a received one does.
    let www = http("www.example.com", "/");
    let dotted = SetCookie::new("d", "1").with_domain(".example.com");
    jar.store(&dotted, &www, now()).unwrap();
    assert_eq!(get(&mut jar, &http("example.com", "/")), "d=1");
}

#[test]
fn expired_secure_cookies_do_not_block_insecure_ones() {
    let mut jar = Jar::new();
    let secure = http("example.com", "/").with_secure(true);
    set(&mut jar, "s=1; Secure; Max-Age=10", &secure).unwrap();
    let insecure = SetCookie::parse(b"s=2").unwrap();
    let root = http("example.com", "/");
    assert_eq!(
        jar.store(&insecure, &root, at(NOW + 5)),
        Err(Ignored::OverlaysSecure)
    );
    jar.store(&insecure, &root, at(NOW + 100)).unwrap();
    assert_eq!(
        jar.cookie_string(&root, at(NOW + 100)).as_deref(),
        Some(&b"s=2"[..])
    );
}

#[test]
fn eviction_keeps_the_cookie_just_stored() {
    let config = JarConfig {
        max_cookies_per_domain: 1,
        ..JarConfig::default()
    };
    let mut jar = Jar::with_config(config);
    let root = http("example.com", "/");
    jar.store(&SetCookie::parse(b"a=1").unwrap(), &root, at(NOW + 10))
        .unwrap();
    // An earlier `now` than `a`'s last access still evicts `a`.
    jar.store(&SetCookie::parse(b"b=1").unwrap(), &root, now())
        .unwrap();
    assert_eq!(get(&mut jar, &root), "b=1");
    let config = JarConfig {
        max_cookies: 1,
        ..JarConfig::default()
    };
    let mut jar = Jar::with_config(config);
    jar.store(
        &SetCookie::parse(b"a=1").unwrap(),
        &http("a.example", "/"),
        at(NOW + 10),
    )
    .unwrap();
    set(&mut jar, "b=1", &http("b.example", "/")).unwrap();
    assert_eq!(get(&mut jar, &http("b.example", "/")), "b=1");
    assert_eq!(jar.len(), 1);
}

#[test]
fn insecure_cookies_never_evict_secure_ones_first() {
    let config = JarConfig {
        max_cookies_per_domain: 2,
        ..JarConfig::default()
    };
    let mut jar = Jar::with_config(config);
    let secure = http("example.com", "/").with_secure(true);
    set(&mut jar, "s1=1; Secure", &secure).unwrap();
    set(&mut jar, "s2=1; Secure", &secure).unwrap();
    let insecure = http("example.com", "/");
    // Even at an earlier `now`, the new insecure cookie is the one to go.
    jar.store(
        &SetCookie::parse(b"evil=1").unwrap(),
        &insecure,
        at(NOW - 10),
    )
    .unwrap();
    let mut names: Vec<_> = jar.iter().map(|c| c.name().to_vec()).collect();
    names.sort();
    assert_eq!(names, [b"s1".to_vec(), b"s2".to_vec()]);
}
