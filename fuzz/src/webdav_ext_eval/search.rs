//! `DAV:basicsearch` evaluation and sorting (RFC 5323) over candidates
//! built from the input.

use std::borrow::Cow;

use whitetext_core::webdav::Depth;
use whitetext_core::webdav::xml::{Element, Name, XML_NAMESPACE};
use whitetext_core::webdav_search::{
    BasicSearch, Candidate, Compare, Expr, Literal, MAX_LIKE_PATTERN, Order, OrderKey, Scope,
    Select, Truth, Unsupported,
};

use crate::input::Input;

/// The properties of the candidates: text, an integer and two dates.
fn property(input: &mut Input<'_>) -> Name {
    match input.choose(5) {
        0 => Name::dav("displayname"),
        1 => Name::dav("getcontentlength"),
        2 => Name::dav("creationdate"),
        3 => Name::dav("getlastmodified"),
        _ => Name::new("urn:x", "p"),
    }
}

/// Short text: one of a few that compare in interesting ways, or bytes
/// of the input.
fn text(input: &mut Input<'_>) -> String {
    let pool = [
        "",
        "abc",
        "ABC",
        "42",
        " 42 ",
        "18446744073709551616",
        "1997-12-01T17:42:21-08:00",
        "1997-12-01T17:42:21Z",
        "Mon, 12 Jan 1998 09:25:56 GMT",
        "\u{130}x",
        "%a_\\%",
    ];
    let i = input.choose(pool.len() + 1);
    match pool.get(i) {
        Some(text) => String::from(*text),
        None => String::from_utf8_lossy(input.short_field()).into_owned(),
    }
}

#[derive(Clone, Debug, PartialEq)]
struct Resource {
    id: usize,
    collection: bool,
    properties: Vec<Element>,
    contains: Option<bool>,
    score: Option<u16>,
}

impl Candidate for Resource {
    fn property(&self, name: &Name) -> Option<Cow<'_, Element>> {
        self.properties
            .iter()
            .find(|p| p.name == *name)
            .map(Cow::Borrowed)
    }

    fn is_collection(&self) -> bool {
        self.collection
    }

    fn contains(&self, _phrase: &str) -> Option<bool> {
        self.contains
    }

    fn score(&self) -> Option<u16> {
        self.score
    }
}

fn resource(input: &mut Input<'_>, id: usize) -> Resource {
    let flags = input.byte();
    let mut properties: Vec<Element> = Vec::new();
    for _ in 0..input.choose(5) {
        let name = property(input);
        let shape = input.byte();
        let mut value = Element::new(name.clone());
        match shape % 4 {
            0 => {}
            1 => value = value.with_text(text(input)),
            // Two text nodes are simple content too.
            2 => value = value.with_text(text(input)).with_text(text(input)),
            _ => value = value.with_child(Element::new(Name::dav("href")).with_text(text(input))),
        }
        if shape & 4 != 0 {
            let lang = ["en", "en-US", "EN", "fr", ""][usize::from(shape >> 3) % 5];
            value = value.with_attribute(Name::new(XML_NAMESPACE, "lang"), lang);
        }
        if !properties.iter().any(|p| p.name == name) {
            properties.push(value);
        }
    }
    Resource {
        id,
        collection: flags & 1 != 0,
        properties,
        contains: match flags >> 1 & 3 {
            0 => None,
            n => Some(n == 1),
        },
        score: (flags & 8 != 0).then(|| u16::from_be_bytes(input.array()) % 10_001),
    }
}

/// A `DAV:like` pattern, sometimes longer than the matcher takes.
fn pattern(input: &mut Input<'_>) -> String {
    let base = text(input);
    if input.byte() == 0xff && !base.is_empty() {
        base.repeat(MAX_LIKE_PATTERN / base.chars().count() + 1)
    } else {
        base
    }
}

fn caseless(input: &mut Input<'_>) -> Option<bool> {
    match input.choose(3) {
        0 => None,
        n => Some(n == 1),
    }
}

/// A condition of at most four levels.
fn expr(input: &mut Input<'_>, depth: usize) -> Expr {
    let leaf = depth >= 3;
    match input.choose(if leaf { 8 } else { 11 }) {
        0 => {
            let op = [
                Compare::Eq,
                Compare::Lt,
                Compare::Lte,
                Compare::Gt,
                Compare::Gte,
            ];
            let op = *input.pick(&op);
            let property = property(input);
            let literal = if input.byte() == 0xff {
                Literal::Typed(text(input), None)
            } else {
                Literal::Text(text(input))
            };
            Expr::Compare {
                op,
                property,
                literal,
                caseless: caseless(input),
            }
        }
        1 => Expr::IsCollection,
        2 => Expr::IsDefined(property(input)),
        3 => Expr::LanguageDefined(property(input)),
        4 => Expr::LanguageMatches(property(input), text(input)),
        5 | 6 => Expr::Like {
            property: property(input),
            pattern: pattern(input),
            caseless: caseless(input),
        },
        7 => {
            if input.byte() == 0xff {
                Expr::Unknown(Name::new("urn:x", "op"))
            } else {
                Expr::Contains(text(input))
            }
        }
        8 => Expr::Not(Box::new(expr(input, depth + 1))),
        n => {
            let operands = (0..=input.choose(3))
                .map(|_| expr(input, depth + 1))
                .collect();
            if n == 9 {
                Expr::And(operands)
            } else {
                Expr::Or(operands)
            }
        }
    }
}

fn query(input: &mut Input<'_>) -> BasicSearch {
    let condition = input.bool().then(|| expr(input, 0));
    let order_by = (0..input.choose(4))
        .map(|_| Order {
            key: if input.byte() < 32 {
                OrderKey::Score
            } else {
                OrderKey::Property(property(input))
            },
            descending: input.bool(),
            caseless: caseless(input),
        })
        .collect();
    BasicSearch {
        condition,
        order_by,
        ..everything()
    }
}

/// A query for every resource below `/`.
fn everything() -> BasicSearch {
    BasicSearch {
        select: Select::AllProp,
        from: vec![Scope {
            href: String::from("/"),
            depth: Depth::Infinity,
            include_versions: false,
        }],
        condition: None,
        order_by: Vec::new(),
        limit: None,
    }
}

/// Evaluates and sorts a query over a few candidates.
pub(super) fn run(input: &mut Input<'_>) {
    let query = query(input);
    let count = input.choose(7);
    let resources: Vec<Resource> = (0..count).map(|id| resource(input, id)).collect();
    let checked = query.check();
    let mut inverted = query.clone();
    inverted.condition = query.condition.clone().map(|c| Expr::Not(Box::new(c)));
    for resource in &resources {
        let truth = query.evaluate(resource);
        if checked.is_ok() && resource.contains.is_some() {
            assert!(truth.is_ok(), "{truth:?} for {query:?}");
        }
        if let Err(Unsupported(name)) = &truth
            && checked.is_ok()
        {
            assert!(name.is_dav("contains"), "{name}");
        }
        if query.condition.is_some() {
            let not = inverted.evaluate(resource);
            assert_eq!(not, truth.map(not_truth));
        }
    }
    sort(&query, &resources);
    like(input);
}

fn not_truth(truth: Truth) -> Truth {
    match truth {
        Truth::True => Truth::False,
        Truth::False => Truth::True,
        Truth::Unknown => Truth::Unknown,
    }
}

/// The order is total: sorting twice changes nothing, and the candidates
/// in either order sort to equal keys at each position.
fn sort(query: &BasicSearch, resources: &[Resource]) {
    let mut sorted = resources.to_vec();
    query.sort(&mut sorted);
    let mut ids: Vec<usize> = sorted.iter().map(|r| r.id).collect();
    let mut again = sorted.clone();
    query.sort(&mut again);
    assert_eq!(again, sorted);
    let mut reversed: Vec<Resource> = resources.iter().rev().cloned().collect();
    query.sort(&mut reversed);
    for (a, b) in sorted.iter().zip(&reversed) {
        // A stable sort keeps two candidates in place, in either order,
        // only when neither comes before the other.
        for pair in [[a, b], [b, a]] {
            let mut two = [pair[0].clone(), pair[1].clone()];
            query.sort(&mut two);
            assert_eq!(two[0].id, pair[0].id, "{a:?} and {b:?} by {query:?}");
        }
    }
    ids.sort_unstable();
    assert!(ids.iter().copied().eq(0..resources.len()));
}

/// `DAV:like` on one value agrees with an independent matcher.
fn like(input: &mut Input<'_>) {
    let pattern = pattern(input);
    let value = text(input);
    let caseless = input.bool();
    let name = Name::dav("displayname");
    let query = BasicSearch {
        condition: Some(Expr::Like {
            property: name.clone(),
            pattern: pattern.clone(),
            caseless: Some(caseless),
        }),
        ..everything()
    };
    let resource = Resource {
        id: 0,
        collection: false,
        properties: vec![Element::new(name).with_text(value.as_str())],
        contains: None,
        score: None,
    };
    let expected = matcher(&value, &pattern, caseless);
    let truth = query.evaluate(&resource);
    match expected {
        Some(matched) => assert_eq!(
            truth,
            Ok(if matched { Truth::True } else { Truth::False }),
            "{value:?} like {pattern:?}"
        ),
        None => assert!(truth.is_err(), "{pattern:?}"),
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Token {
    One,
    Any,
    Char(char),
}

/// Whether `text` matches `pattern` (RFC 5323 §5.15.1), by dynamic
/// programming over the pattern; `None` for a pattern the matcher does
/// not take: a `\` before anything but `%`, `_` or `\`, or more than
/// `MAX_LIKE_PATTERN` characters. Caseless matching compares lowercase
/// forms, as the library documents.
fn matcher(text: &str, pattern: &str, caseless: bool) -> Option<bool> {
    if pattern.chars().count() > MAX_LIKE_PATTERN {
        return None;
    }
    let fold = |c: char| -> Vec<char> {
        if caseless {
            c.to_lowercase().collect()
        } else {
            vec![c]
        }
    };
    let mut tokens = Vec::new();
    let mut chars = pattern.chars();
    while let Some(c) = chars.next() {
        match c {
            '%' => tokens.push(Token::Any),
            '_' => tokens.push(Token::One),
            '\\' => match chars.next() {
                Some(e @ ('%' | '_' | '\\')) => tokens.extend(fold(e).into_iter().map(Token::Char)),
                _ => return None,
            },
            c => tokens.extend(fold(c).into_iter().map(Token::Char)),
        }
    }
    let text: Vec<char> = text.chars().flat_map(fold).collect();
    // `row[j]`: the first `i` characters match the first `j` tokens.
    let mut row = vec![false; tokens.len() + 1];
    row[0] = true;
    for j in 1..=tokens.len() {
        row[j] = row[j - 1] && tokens[j - 1] == Token::Any;
    }
    for &c in &text {
        let mut next = vec![false; tokens.len() + 1];
        for j in 1..=tokens.len() {
            next[j] = match tokens[j - 1] {
                Token::Any => next[j - 1] || row[j],
                Token::One => row[j - 1],
                Token::Char(t) => row[j - 1] && t == c,
            };
        }
        row = next;
    }
    Some(row[tokens.len()])
}

#[cfg(test)]
mod tests {
    use super::matcher;

    #[test]
    fn the_matcher_follows_rfc_5323() {
        assert_eq!(matcher("abc", "a%", false), Some(true));
        assert_eq!(matcher("abc", "_b_", false), Some(true));
        assert_eq!(matcher("abc", "A%", false), Some(false));
        assert_eq!(matcher("abc", "A%", true), Some(true));
        assert_eq!(matcher("a%c", "a\\%c", false), Some(true));
        assert_eq!(matcher("abc", "a\\bc", false), None);
    }
}
