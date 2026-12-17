//! The evaluation of a [`Filter`] against vCards (RFC 6352 §10.5): each
//! text prepared once, each value unescaped and case-folded at most once
//! per vCard.

use alloc::borrow::Cow;
use alloc::string::String;
use alloc::vec::Vec;

use super::filter::{Filter, ParamCondition, ParamFilter, PropCondition, PropFilter, Test};
use super::matching::{Form, Needle, fold_unicode};
use crate::content_line::unescape_text;
use crate::vcard::{Property, VCard};

/// A [`Filter`] prepared to test many vCards ([`Filter::prepare`]): the
/// texts of its matches folded once, as their collations compare.
#[derive(Clone, Debug)]
pub struct PreparedFilter<'a> {
    test: Test,
    props: Vec<PreparedProp<'a>>,
}

/// A prepared [`PropFilter`], its name split at the group.
#[derive(Clone, Debug)]
struct PreparedProp<'a> {
    group: Option<&'a str>,
    name: &'a str,
    test: Test,
    condition: PreparedCondition<'a>,
}

#[derive(Clone, Debug)]
enum PreparedCondition<'a> {
    IsNotDefined,
    Defined {
        texts: Vec<Needle<'a>>,
        params: Vec<PreparedParam<'a>>,
    },
}

/// A prepared [`ParamFilter`].
#[derive(Clone, Debug)]
struct PreparedParam<'a> {
    name: &'a str,
    condition: ParamTest<'a>,
}

#[derive(Clone, Debug)]
enum ParamTest<'a> {
    IsNotDefined,
    Defined,
    Text(Needle<'a>),
}

/// The forms of one property's values that the tests of one evaluation
/// have needed, each computed once.
#[derive(Debug, Default)]
struct Forms<'c> {
    /// The value, unescaped as text.
    text: Option<Cow<'c, str>>,
    /// The unescaped value, folded for `i;unicode-casemap`; `None`
    /// inside when folding leaves the text as it is.
    folded: Option<Option<String>>,
    /// The values of each parameter of the property, by parameter
    /// index, folded for `i;unicode-casemap` when a test has needed
    /// them: only the parameters that tests name are folded, and values
    /// that folding leaves as they are stay borrowed.
    params: Vec<Option<Vec<Cow<'c, str>>>>,
}

/// The values of one vCard under evaluation, in the forms computed so
/// far, by property index.
struct Values<'c> {
    card: &'c VCard,
    forms: Vec<Forms<'c>>,
}

impl<'c> Values<'c> {
    fn new(card: &'c VCard) -> Self {
        Self {
            card,
            forms: Vec::new(),
        }
    }

    /// The forms of the property at `index` in the vCard.
    fn forms(&mut self, index: usize) -> Option<&mut Forms<'c>> {
        if self.forms.is_empty() {
            let len = self.card.properties.len();
            self.forms.resize_with(len, Forms::default);
        }
        self.forms.get_mut(index)
    }
}

/// `value` unescaped as text, borrowed when it holds no escape.
fn unescape(value: &str) -> Cow<'_, str> {
    if value.contains('\\') {
        Cow::Owned(unescape_text(value))
    } else {
        Cow::Borrowed(value)
    }
}

impl Filter {
    /// The filter prepared to test many vCards, as a server evaluates a
    /// query against an address book: the texts of the matches are
    /// folded once rather than for each vCard.
    pub fn prepare(&self) -> PreparedFilter<'_> {
        PreparedFilter {
            test: self.test,
            props: self.prop_filters.iter().map(PreparedProp::new).collect(),
        }
    }

    /// Whether `card` matches the filter (RFC 6352 §10.5): any or all of
    /// the property filters match, every vCard without property filters.
    ///
    /// A property filter matches when one property of its name (in any
    /// group, or in its group if it names one) passes any or all of its
    /// text matches and parameter filters together, as its `test` says;
    /// two tests are not passed by two different properties. Text matches
    /// test the whole value, unescaped as text (RFC 6350 §3.4), so the
    /// fields of a compound value such as `N` are matched together with
    /// the semicolons between them. A parameter filter's text match tests
    /// the parameter of one property as a whole, as
    /// [`ParamCondition::Defined`] says. A negated text match is true
    /// exactly when the match, not negated, is false for the property or
    /// parameter it tests. Matches with a collation that this module
    /// cannot apply never match; a server checks
    /// [`unsupported_collation`](Self::unsupported_collation) first.
    ///
    /// The work is bounded as [`MAX_TESTS`](Self::MAX_TESTS) says. To
    /// test many vCards, [`prepare`](Self::prepare) the filter once.
    pub fn matches(&self, card: &VCard) -> bool {
        self.prepare().matches(card)
    }
}

impl PreparedFilter<'_> {
    /// Whether `card` matches the filter, as [`Filter::matches`] says.
    pub fn matches(&self, card: &VCard) -> bool {
        if self.props.is_empty() {
            return true;
        }
        let mut values = Values::new(card);
        self.test
            .combine(self.props.iter().map(|prop| prop.matches(&mut values)))
    }
}

impl PropFilter {
    /// Whether `card` matches the property filter, as
    /// [`Filter::matches`] says.
    pub fn matches(&self, card: &VCard) -> bool {
        PreparedProp::new(self).matches(&mut Values::new(card))
    }
}

impl ParamFilter {
    /// Whether `property` matches the parameter filter, as
    /// [`Filter::matches`] says.
    pub fn matches(&self, property: &Property) -> bool {
        PreparedParam::new(self).matches(property, &mut Forms::default())
    }
}

/// A test of a property filter, for one property.
enum PropTest<'p, 'a> {
    Text(&'p Needle<'a>),
    Param(&'p PreparedParam<'a>),
}

impl<'a> PreparedProp<'a> {
    fn new(filter: &'a PropFilter) -> Self {
        let (group, name) = match filter.name.split_once('.') {
            Some((group, name)) => (Some(group), name),
            None => (None, filter.name.as_str()),
        };
        let condition = match &filter.condition {
            PropCondition::IsNotDefined => PreparedCondition::IsNotDefined,
            PropCondition::Defined {
                text_matches,
                param_filters,
            } => PreparedCondition::Defined {
                texts: text_matches.iter().map(Needle::new).collect(),
                params: param_filters.iter().map(PreparedParam::new).collect(),
            },
        };
        Self {
            group,
            name,
            test: filter.test,
            condition,
        }
    }

    fn matches(&self, values: &mut Values<'_>) -> bool {
        let card = values.card;
        let mut occurrences = card
            .properties
            .iter()
            .enumerate()
            .filter(|(_, p)| p.is_named_in(self.group, self.name));
        match &self.condition {
            PreparedCondition::IsNotDefined => occurrences.next().is_none(),
            PreparedCondition::Defined { texts, params } => occurrences.any(|(index, property)| {
                let Some(forms) = values.forms(index) else {
                    return false;
                };
                let tests = texts.iter().map(PropTest::Text);
                let tests = tests.chain(params.iter().map(PropTest::Param));
                self.test.combine(tests.map(|test| match test {
                    PropTest::Text(needle) => text_matches(needle, property, forms),
                    PropTest::Param(param) => param.matches(property, forms),
                }))
            }),
        }
    }
}

/// Whether the value of `property` matches `needle`, negation included.
fn text_matches<'c>(needle: &Needle<'_>, property: &'c Property, forms: &mut Forms<'c>) -> bool {
    let text = forms.text.get_or_insert_with(|| unescape(&property.value));
    let found = match needle.form() {
        Form::AsWritten => needle.found(text),
        Form::Folded => {
            let folded = forms
                .folded
                .get_or_insert_with(|| match fold_unicode(text) {
                    Cow::Owned(folded) => Some(folded),
                    Cow::Borrowed(_) => None,
                });
            needle.found(folded.as_deref().unwrap_or(text))
        }
        Form::Unsupported => return false,
    };
    found != needle.negate()
}

impl<'a> PreparedParam<'a> {
    fn new(filter: &'a ParamFilter) -> Self {
        let condition = match &filter.condition {
            ParamCondition::IsNotDefined => ParamTest::IsNotDefined,
            ParamCondition::Defined(None) => ParamTest::Defined,
            ParamCondition::Defined(Some(text_match)) => ParamTest::Text(Needle::new(text_match)),
        };
        Self {
            name: &filter.name,
            condition,
        }
    }

    fn matches<'c>(&self, property: &'c Property, forms: &mut Forms<'c>) -> bool {
        let named = |p: &&crate::vcard::Parameter| p.name.eq_ignore_ascii_case(self.name);
        let defined = property.parameters.iter().any(|p| named(&p));
        let needle = match &self.condition {
            ParamTest::IsNotDefined => return !defined,
            ParamTest::Defined => return defined,
            ParamTest::Text(_) if !defined => return false,
            ParamTest::Text(needle) => needle,
        };
        let found = match needle.form() {
            Form::AsWritten => property
                .parameters
                .iter()
                .filter(named)
                .flat_map(|p| &p.values)
                .any(|value| found_in_value(needle, value)),
            Form::Folded => {
                if forms.params.is_empty() {
                    let len = property.parameters.len();
                    forms.params.resize_with(len, || None);
                }
                property
                    .parameters
                    .iter()
                    .zip(forms.params.iter_mut())
                    .filter(|(p, _)| named(p))
                    .any(|(p, folded)| {
                        let fold = || p.values.iter().map(|v| fold_unicode(v)).collect();
                        let values = folded.get_or_insert_with(fold);
                        values.iter().any(|value| found_in_value(needle, value))
                    })
            }
            Form::Unsupported => return false,
        };
        found != needle.negate()
    }
}

/// Whether `needle` is found in a parameter value: whole, or in one of
/// its parts between commas (RFC 6350 §5.6, `TYPE="work,voice"`).
/// Folding keeps commas, so the parts of a folded value are the folded
/// parts. A text that a part contains, the whole value contains too.
fn found_in_value(needle: &Needle<'_>, value: &str) -> bool {
    needle.found(value)
        || (!needle.is_contains()
            && value.contains(',')
            && value.split(',').any(|part| needle.found(part)))
}

#[cfg(test)]
mod tests;
