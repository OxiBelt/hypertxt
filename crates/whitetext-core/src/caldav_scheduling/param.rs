//! The iCalendar property parameters of RFC 6638 §7 (`SCHEDULE-AGENT`,
//! `SCHEDULE-FORCE-SEND`, `SCHEDULE-STATUS`), the status codes they and
//! `REQUEST-STATUS` carry (RFC 5546 §3.6, RFC 6638 §3.2.9), and the iTIP
//! methods (RFC 5546 §1.4).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::icalendar::{Component, Parameter, Property};

/// `SCHEDULE-AGENT` (RFC 6638 §7.1).
pub const SCHEDULE_AGENT: &str = "SCHEDULE-AGENT";
/// `SCHEDULE-FORCE-SEND` (RFC 6638 §7.2).
pub const SCHEDULE_FORCE_SEND: &str = "SCHEDULE-FORCE-SEND";
/// `SCHEDULE-STATUS` (RFC 6638 §7.3).
pub const SCHEDULE_STATUS: &str = "SCHEDULE-STATUS";
/// `X-WHITETEXT-SENT-SEQUENCE`, a parameter of this server's own: on an
/// `ATTENDEE` of an organizer's scheduling object resource, the
/// `SEQUENCE` of the revision of the component that the attendee holds,
/// when the server has raised the component's since without sending
/// them anything (as when it cancels an instance for another attendee).
/// A `REPLY` is ordered against it rather than the component's
/// `SEQUENCE` (RFC 5546 §2.1.5). The server sets it and takes the
/// client's value away; messages do not carry it
/// ([`strip_schedule_parameters`]).
pub const SENT_SEQUENCE: &str = "X-WHITETEXT-SENT-SEQUENCE";

/// Who delivers the scheduling messages of an `ORGANIZER` or `ATTENDEE`:
/// the `SCHEDULE-AGENT` parameter (RFC 6638 §7.1).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ScheduleAgent {
    /// `SERVER`, also when the parameter is absent: the server sends the
    /// messages.
    Server,
    /// `CLIENT`: the client handles scheduling with the calendar user.
    Client,
    /// `NONE`: no messages are sent.
    None,
    /// Another value, kept in upper case, which servers treat as `NONE`.
    Other(String),
}

impl ScheduleAgent {
    /// The agent of a parameter value, compared without regard to case.
    pub fn parse(value: &str) -> Self {
        if value.eq_ignore_ascii_case("SERVER") {
            Self::Server
        } else if value.eq_ignore_ascii_case("CLIENT") {
            Self::Client
        } else if value.eq_ignore_ascii_case("NONE") {
            Self::None
        } else {
            Self::Other(value.to_ascii_uppercase())
        }
    }

    /// The agent of `property`: [`Server`](Self::Server) without the
    /// parameter.
    pub fn of(property: &Property) -> Self {
        property
            .parameter_value(SCHEDULE_AGENT)
            .map_or(Self::Server, Self::parse)
    }

    /// The parameter value.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Server => "SERVER",
            Self::Client => "CLIENT",
            Self::None => "NONE",
            Self::Other(value) => value,
        }
    }

    /// Whether the server sends the messages: `SERVER`, or no parameter.
    /// Unknown values count as `NONE` (§7.1).
    pub fn is_server(&self) -> bool {
        *self == Self::Server
    }
}

/// The message that `SCHEDULE-FORCE-SEND` asks the server to send even
/// when nothing changed (RFC 6638 §7.2).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ScheduleForceSend {
    /// `REQUEST`, which an organizer puts on an `ATTENDEE`.
    Request,
    /// `REPLY`, which an attendee puts on the `ORGANIZER`.
    Reply,
    /// Another value, kept in upper case; a server ignores it and sets
    /// `SCHEDULE-STATUS` to [`ItipStatus::PARAMETER_IGNORED`].
    Other(String),
}

impl ScheduleForceSend {
    /// The value of a parameter, compared without regard to case.
    pub fn parse(value: &str) -> Self {
        if value.eq_ignore_ascii_case("REQUEST") {
            Self::Request
        } else if value.eq_ignore_ascii_case("REPLY") {
            Self::Reply
        } else {
            Self::Other(value.to_ascii_uppercase())
        }
    }

    /// The parameter of `property`, if any.
    pub fn of(property: &Property) -> Option<Self> {
        property
            .parameter_value(SCHEDULE_FORCE_SEND)
            .map(Self::parse)
    }

    /// The parameter value.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Request => "REQUEST",
            Self::Reply => "REPLY",
            Self::Other(value) => value,
        }
    }
}

/// A status code, `statcode` (RFC 5545 §3.8.8.3): the codes of
/// `REQUEST-STATUS` (RFC 5546 §3.6) and of the `SCHEDULE-STATUS`
/// parameter, which adds the delivery codes 1.x (RFC 6638 §3.2.9).
///
/// It is two or three numbers of one or two digits, the first of one,
/// such as `2.0` or `3.1.1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ItipStatus {
    /// The class: 1 pending or delivered, 2 success, 3 client error, 4
    /// scheduling error, 5 service error.
    pub class: u8,
    /// The code within the class.
    pub code: u8,
    /// The third number, if any.
    pub detail: Option<u8>,
}

impl ItipStatus {
    /// `1.0`: delivery is pending.
    pub const PENDING: Self = Self::new(1, 0);
    /// `1.1`: sent, delivery unknown.
    pub const SENT: Self = Self::new(1, 1);
    /// `1.2`: delivered.
    pub const DELIVERED: Self = Self::new(1, 2);
    /// `2.0`: success.
    pub const SUCCESS: Self = Self::new(2, 0);
    /// `2.3`: success, an invalid property parameter ignored, as for an
    /// unknown `SCHEDULE-FORCE-SEND` (RFC 6638 §7.2).
    pub const PARAMETER_IGNORED: Self = Self::new(2, 3);
    /// `3.7`: not a valid calendar user.
    pub const INVALID_USER: Self = Self::new(3, 7);
    /// `3.8`: not delivered for lack of privileges.
    pub const NO_AUTHORITY: Self = Self::new(3, 8);
    /// `5.1`: not delivered, probably for a while.
    pub const UNAVAILABLE: Self = Self::new(5, 1);
    /// `5.2`: not delivered, no way to deliver it.
    pub const INVALID_SERVICE: Self = Self::new(5, 2);
    /// `5.3`: not delivered, scheduling with the recipient refused.
    pub const NO_SCHEDULING: Self = Self::new(5, 3);

    /// The code `class.code`.
    pub const fn new(class: u8, code: u8) -> Self {
        Self {
            class,
            code,
            detail: None,
        }
    }

    /// Parses a `statcode`, without the whitespace around it.
    pub fn parse(text: &str) -> Option<Self> {
        let mut parts = text.trim().split('.');
        let class = parts.next()?;
        if class.len() != 1 {
            return None;
        }
        let number = |part: Option<&str>| -> Option<u8> {
            let part = part?;
            let ok = (1..=2).contains(&part.len()) && part.bytes().all(|b| b.is_ascii_digit());
            if ok { part.parse().ok() } else { None }
        };
        let class = number(Some(class))?;
        let code = number(parts.next())?;
        let detail = match parts.next() {
            None => None,
            part => Some(number(part)?),
        };
        if parts.next().is_some() {
            return None;
        }
        Some(Self {
            class,
            code,
            detail,
        })
    }

    /// Parses a comma-separated list of codes, as `SCHEDULE-STATUS` holds
    /// (§7.3); `None` if one of them is not a code.
    pub fn parse_list(text: &str) -> Option<Vec<Self>> {
        text.split(',').map(Self::parse).collect()
    }

    /// The codes of the `SCHEDULE-STATUS` parameter of `property`, its
    /// values joined; `None` without the parameter or with a value that
    /// is not a list of codes.
    pub fn of(property: &Property) -> Option<Vec<Self>> {
        let parameter = property.parameter(SCHEDULE_STATUS)?;
        let mut codes = Vec::new();
        for value in &parameter.values {
            codes.extend(Self::parse_list(value)?);
        }
        Some(codes)
    }

    /// Reads the code of a `REQUEST-STATUS` value (RFC 5545 §3.8.8.3):
    /// the text before the first `;`.
    pub fn of_request_status(value: &str) -> Option<Self> {
        Self::parse(value.split(';').next().unwrap_or(value))
    }

    /// Whether the message went out: a delivery code, 1.x.
    pub fn is_delivery(self) -> bool {
        self.class == 1
    }

    /// The description of RFC 5546 §3.6 or RFC 6638 §3.2.9, or that of its
    /// class for another code.
    pub fn description(self) -> &'static str {
        match (self.class, self.code, self.detail) {
            (1, 0, None) => "Pending",
            (1, 1, None) => "Sent",
            (1, 2, None) => "Delivered",
            (2, 0, None) => "Success",
            (2, 3, None) => "Success; invalid property parameter ignored",
            (3, 7, None) => "Invalid calendar user",
            (3, 8, None) => "No authority",
            (5, 1, None) => "Service unavailable",
            (5, 2, None) => "Invalid calendar service",
            (5, 3, None) => "No scheduling support for user",
            (1, ..) => "Pending",
            (2, ..) => "Success",
            (3, ..) => "Client error",
            (4, ..) => "Scheduling error",
            _ => "Service error",
        }
    }

    /// A `REQUEST-STATUS` value: the code and its
    /// [`description`](Self::description), such as `2.0;Success`; the `;`
    /// of a description is escaped, as `TEXT` wants it.
    pub fn request_status(self) -> String {
        let description = self.description().replace(';', "\\;");
        alloc::format!("{self};{description}")
    }
}

impl fmt::Display for ItipStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.class, self.code)?;
        if let Some(detail) = self.detail {
            write!(f, ".{detail}")?;
        }
        Ok(())
    }
}

/// The method of an iTIP message, its `METHOD` property (RFC 5546 §1.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ItipMethod {
    /// `PUBLISH`.
    Publish,
    /// `REQUEST`: an invitation, or an update of one.
    Request,
    /// `REPLY`: an attendee's answer.
    Reply,
    /// `ADD`: new instances of a recurring component.
    Add,
    /// `CANCEL`: a cancellation, of a component, of instances, or for
    /// attendees taken off it.
    Cancel,
    /// `REFRESH`.
    Refresh,
    /// `COUNTER`.
    Counter,
    /// `DECLINECOUNTER`.
    DeclineCounter,
}

impl ItipMethod {
    /// The method of a `METHOD` value, compared without regard to case.
    pub fn parse(value: &str) -> Option<Self> {
        const ALL: [ItipMethod; 8] = [
            ItipMethod::Publish,
            ItipMethod::Request,
            ItipMethod::Reply,
            ItipMethod::Add,
            ItipMethod::Cancel,
            ItipMethod::Refresh,
            ItipMethod::Counter,
            ItipMethod::DeclineCounter,
        ];
        ALL.into_iter()
            .find(|m| m.as_str().eq_ignore_ascii_case(value.trim()))
    }

    /// The `METHOD` value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Publish => "PUBLISH",
            Self::Request => "REQUEST",
            Self::Reply => "REPLY",
            Self::Add => "ADD",
            Self::Cancel => "CANCEL",
            Self::Refresh => "REFRESH",
            Self::Counter => "COUNTER",
            Self::DeclineCounter => "DECLINECOUNTER",
        }
    }
}

impl fmt::Display for ItipMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Sets the parameter `name` of `property` to the one value `value`,
/// replacing every parameter of that name.
pub fn set_parameter(property: &mut Property, name: &str, value: impl Into<String>) {
    remove_parameter(property, name);
    property.parameters.push(Parameter::new(name, value));
}

/// Removes every parameter named `name` (compared without regard to
/// case) from `property`; whether there was one.
pub fn remove_parameter(property: &mut Property, name: &str) -> bool {
    let before = property.parameters.len();
    property
        .parameters
        .retain(|p| !p.name.eq_ignore_ascii_case(name));
    property.parameters.len() != before
}

/// Sets the `SCHEDULE-STATUS` of `property` to `codes`, written as one
/// value that the writer quotes when it holds a comma, as in RFC 6638
/// §7.3 (`SCHEDULE-STATUS="2.0,2.4"`).
pub fn set_schedule_status(property: &mut Property, codes: &[ItipStatus]) {
    let mut value = String::new();
    for (i, code) in codes.iter().enumerate() {
        if i > 0 {
            value.push(',');
        }
        value.push_str(&alloc::format!("{code}"));
    }
    set_parameter(property, SCHEDULE_STATUS, value);
}

/// Removes the parameters that scheduling messages must not carry
/// (`SCHEDULE-AGENT`, `SCHEDULE-STATUS` and `SCHEDULE-FORCE-SEND`, RFC
/// 6638 §7.1 to §7.3, and the server's [`SENT_SEQUENCE`]) from
/// `property`.
pub fn strip_schedule_parameters(property: &mut Property) {
    property
        .parameters
        .retain(|p| !is_schedule_parameter(&p.name));
}

/// Whether the parameter `name` is one that
/// [`strip_schedule_parameters`] removes.
pub(super) fn is_schedule_parameter(name: &str) -> bool {
    [
        SCHEDULE_AGENT,
        SCHEDULE_STATUS,
        SCHEDULE_FORCE_SEND,
        SENT_SEQUENCE,
    ]
    .iter()
    .any(|n| name.eq_ignore_ascii_case(n))
}

/// The revision of `component` that the attendee `attendee` holds: its
/// [`SENT_SEQUENCE`], if it reads as a number below the component's
/// `SEQUENCE`, or that.
pub(super) fn held_sequence(attendee: &Property, component: &Component) -> i64 {
    let now = super::itip::sequence(component);
    attendee
        .parameter_value(SENT_SEQUENCE)
        .and_then(|v| v.trim().parse::<i64>().ok())
        .map_or(now, |held| held.min(now))
}

/// The `PARTSTAT` of an `ATTENDEE`, in upper case: `NEEDS-ACTION` when it
/// has none (RFC 5545 §3.2.12).
pub fn partstat(property: &Property) -> String {
    property
        .parameter_value("PARTSTAT")
        .map_or_else(|| String::from("NEEDS-ACTION"), str::to_ascii_uppercase)
}
