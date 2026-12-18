"""Python CalDAV and CardDAV client of the groupware scenarios.

It runs in the `python` peer image (`groupware.Dockerfile`) against the
`whitetext-e2e caldav-server` (`tests/e2e/groupware.py`):

    groupware_client.py caldav <base> [<user> <password>]
    groupware_client.py carddav <base> [<user> <password>]
    groupware_client.py scheduling <base>

`caldav` and `scheduling` use the `caldav` library (python-caldav) as a
calendar application would, and send a raw request where a check needs a
status or a field the library hides; `carddav` sends raw requests through
the same HTTP session, since no maintained Python CardDAV client library
exists, and writes and reads the vCards with `vobject`. Each prints the
name of every step that passed, one per line, and stops at the first that
fails with its reason on standard error and exit status 1. The steps are
`STEPS` in `tests/e2e/groupware.py`. With a user and a password, the
client authenticates with them (Radicale's `Basic`); `caldav` and
`carddav` then check the server's own principal and homes, not the
whitetext server's.
"""

from __future__ import annotations

import sys
from datetime import datetime, timezone
from typing import Any, Callable

import caldav
import vobject
from caldav.collection import ScheduleInbox
from lxml import etree

DAV = "DAV:"
CARDDAV = "urn:ietf:params:xml:ns:carddav"
# The calendar user addresses of the server (crates/whitetext-e2e/src/
# groupware.rs).
ALICE = "mailto:alice@example.com"
BOB = "mailto:bob@example.com"
BOB_HOME = "/calendars/bob/"

START = datetime(2026, 1, 5, tzinfo=timezone.utc)
END = datetime(2026, 1, 21, tzinfo=timezone.utc)
# The busy periods between START and END, in UTC.
BUSY = ["20260105T100000Z", "20260106T080000Z", "20260113T080000Z",
        "20260120T080000Z"]

SINGLE = """BEGIN:VCALENDAR
VERSION:2.0
PRODID:-//whitetext-e2e python//EN
BEGIN:VEVENT
UID:py-single@whitetext.example
DTSTAMP:20260101T000000Z
DTSTART:20260105T100000Z
DTEND:20260105T110000Z
SUMMARY:Single
END:VEVENT
END:VCALENDAR
"""

# Weekly at 09:00 in Berlin (08:00 UTC in winter), six times.
WEEKLY = """BEGIN:VCALENDAR
VERSION:2.0
PRODID:-//whitetext-e2e python//EN
BEGIN:VTIMEZONE
TZID:Europe/Berlin
BEGIN:STANDARD
DTSTART:19701025T030000
RRULE:FREQ=YEARLY;BYMONTH=10;BYDAY=-1SU
TZOFFSETFROM:+0200
TZOFFSETTO:+0100
TZNAME:CET
END:STANDARD
BEGIN:DAYLIGHT
DTSTART:19700329T020000
RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=-1SU
TZOFFSETFROM:+0100
TZOFFSETTO:+0200
TZNAME:CEST
END:DAYLIGHT
END:VTIMEZONE
BEGIN:VEVENT
UID:py-weekly@whitetext.example
DTSTAMP:20260101T000000Z
DTSTART;TZID=Europe/Berlin:20260106T090000
DTEND;TZID=Europe/Berlin:20260106T093000
RRULE:FREQ=WEEKLY;COUNT=6
SUMMARY:Weekly
END:VEVENT
END:VCALENDAR
"""

LATER = SINGLE.replace("py-single", "py-later").replace(
    "20260105T1", "20260301T1").replace("Single", "Later")

MEETING = f"""BEGIN:VCALENDAR
VERSION:2.0
PRODID:-//whitetext-e2e python//EN
BEGIN:VEVENT
UID:py-meeting@whitetext.example
DTSTAMP:20260101T000000Z
DTSTART:20260210T100000Z
DTEND:20260210T110000Z
SUMMARY:Meeting
ORGANIZER:{ALICE}
ATTENDEE;PARTSTAT=ACCEPTED:{ALICE}
ATTENDEE;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:{BOB}
END:VEVENT
END:VCALENDAR
"""


class Failure(Exception):
    """A step that failed."""


class Steps:
    """Runs steps in order and prints the name of each that passed."""

    def __init__(self) -> None:
        self.passed: list[str] = []

    def check(self, step: str, condition: bool, detail: Any = "") -> None:
        if not condition:
            raise Failure(f"step {step} failed: {detail}")

    def done(self, step: str) -> None:
        self.passed.append(step)
        print(step, flush=True)


def path_of(url: Any) -> str:
    """The path of a URL of the library (`caldav.lib.url.URL` or text)."""
    text = str(url)
    if "://" in text:
        text = "/" + text.split("://", 1)[1].split("/", 1)[1]
    return text


def name_of(url: Any) -> str:
    return path_of(url).rstrip("/").rsplit("/", 1)[-1]


def request(client: caldav.DAVClient, method: str, url: Any, body: str = "",
            headers: dict[str, str] | None = None) -> Any:
    """A raw request through the library's HTTP session."""
    return client.request(str(url), method, body, headers or {})


def uid_of(obj: Any) -> str:
    return str(obj.icalendar_component["UID"])


def busy_starts(text: str) -> list[str]:
    """The starts of the FREEBUSY periods of an iCalendar object."""
    starts = []
    for line in text.replace("\r\n ", "").replace("\n ", "").splitlines():
        if line.upper().startswith("FREEBUSY"):
            for period in line.split(":", 1)[1].split(","):
                starts.append(period.split("/")[0].strip())
    return sorted(starts)


def run_caldav(client: caldav.DAVClient, base: str, steps: Steps) -> None:
    principal = client.principal()
    own = client.username is None
    steps.check("principal", path_of(principal.url) == "/principals/alice/" or not own,
                principal.url)
    steps.done("principal")
    home = principal.calendar_home_set
    steps.check("home", path_of(home.url) == "/calendars/alice/" or not own, home.url)
    steps.done("home")

    calendar = principal.make_calendar(
        name="python", cal_id="python", supported_calendar_component_set=["VEVENT"]
    )
    steps.check("mkcalendar", name_of(calendar.url) == "python", calendar.url)
    steps.done("mkcalendar")

    events = {name: calendar.add_event(text)
              for name, text in (("single", SINGLE), ("weekly", WEEKLY), ("later", LATER))}
    steps.done("put")
    answer = request(client, "PUT", events["single"].url, SINGLE, {
        "Content-Type": "text/calendar; charset=utf-8", "If-None-Match": "*",
    })
    steps.check("put-exists", answer.status == 412, answer.status)
    steps.done("put-exists")

    collection = calendar.objects_by_sync_token(load_objects=True, disable_fallback=True)
    token = collection.sync_token
    uids = sorted(uid_of(obj) for obj in collection)
    steps.check("sync-initial", uids == sorted(uid_of(e) for e in events.values())
                and not str(token).startswith("fake-"), (uids, token))
    steps.done("sync-initial")

    single = events["single"]
    single.load()
    etag = single.etag
    steps.check("get", uid_of(single) == "py-single@whitetext.example"
                and etag and not etag.startswith("W/"), etag)
    steps.done("get")
    single.icalendar_component["SUMMARY"] = "Changed"
    single.save()  # with If-Match: the entity tag that load() read
    steps.done("put-match")
    answer = request(client, "PUT", single.url, SINGLE, {
        "Content-Type": "text/calendar; charset=utf-8", "If-Match": etag,
    })
    steps.check("put-stale", answer.status == 412, answer.status)
    steps.done("put-stale")

    found = calendar.search(start=START, end=END, event=True, expand=False)
    uids = sorted(uid_of(obj) for obj in found)
    steps.check("calendar-query", uids == ["py-single@whitetext.example",
                                           "py-weekly@whitetext.example"], uids)
    steps.done("calendar-query")
    found = calendar.search(start=START, end=END, event=True, expand=True,
                            server_expand=True)
    instances = sorted(
        obj.icalendar_component["RECURRENCE-ID"].to_ical().decode()
        for obj in found if uid_of(obj) == "py-weekly@whitetext.example"
    )
    steps.check("expand", instances == BUSY[1:], instances)
    steps.done("expand")

    urls = [events["single"].url, events["weekly"].url]
    fetched = calendar.multiget(urls)
    summaries = sorted(str(obj.icalendar_component["SUMMARY"]) for obj in fetched)
    steps.check("multiget", summaries == ["Changed", "Weekly"], summaries)
    steps.done("multiget")

    busy = calendar.freebusy_request(START, END)
    starts = busy_starts(busy.data)
    steps.check("free-busy", starts == BUSY, starts)
    steps.done("free-busy")

    later = events["later"]
    later.load()
    answer = request(client, "DELETE", later.url, headers={"If-Match": '"stale"'})
    steps.check("delete-stale", answer.status == 412, answer.status)
    steps.done("delete-stale")
    later.delete(if_match=True)
    steps.done("delete")

    updated, deleted = collection.sync()
    steps.check("sync-incremental",
                [uid_of(obj) for obj in updated] == ["py-single@whitetext.example"]
                and [name_of(obj.url) for obj in deleted] == [name_of(later.url)]
                and not str(collection.sync_token).startswith("fake-")
                and collection.sync_token != token,
                (updated, deleted, collection.sync_token))
    steps.done("sync-incremental")

    calendar.delete()
    steps.done("delete-calendar")


def raw(answer: Any) -> bytes:
    """The body of a response of the library, as bytes."""
    body = answer.raw
    return body.encode() if isinstance(body, str) else body


def multistatus(text: bytes) -> dict[str, tuple[int, etree._Element]]:
    """The responses of a DAV:multistatus by member name: the status of
    each (of its first propstat) and the response element."""
    root = etree.fromstring(text)
    result = {}
    for response in root.iter(f"{{{DAV}}}response"):
        href = response.findtext(f"{{{DAV}}}href").strip()
        status = response.findtext(f"{{{DAV}}}status") or response.findtext(
            f"{{{DAV}}}propstat/{{{DAV}}}status")
        result[name_of(href)] = (int(status.split()[1]), response)
    return result


def card(uid: str, given: str, family: str) -> str:
    """A vCard 3.0 written by vobject."""
    vcard = vobject.vCard()
    vcard.add("uid").value = uid
    vcard.add("fn").value = f"{given} {family}"
    vcard.add("n").value = vobject.vcard.Name(family=family, given=given)
    vcard.add("email").value = f"{given.lower()}@example.com"
    vcard.email.type_param = "INTERNET"
    return vcard.serialize()


def run_carddav(client: caldav.DAVClient, base: str, steps: Steps) -> None:
    own = client.username is None
    xml = {"Content-Type": "application/xml; charset=utf-8"}

    def propfind(url: str, body: str, depth: str = "0") -> Any:
        return request(client, "PROPFIND", url, body, {**xml, "Depth": depth})

    answer = propfind(base, f'<D:propfind xmlns:D="{DAV}"><D:prop>'
                            "<D:current-user-principal/></D:prop></D:propfind>")
    root = etree.fromstring(raw(answer))
    principal = root.findtext(f".//{{{DAV}}}current-user-principal/{{{DAV}}}href")
    steps.check("principal", answer.status == 207 and principal
                and (principal == "/principals/alice/" or not own),
                (answer.status, principal))
    steps.done("principal")
    answer = propfind(base.rstrip("/") + principal,
                      f'<D:propfind xmlns:D="{DAV}" xmlns:C="{CARDDAV}"><D:prop>'
                      "<C:addressbook-home-set/></D:prop></D:propfind>")
    home = etree.fromstring(raw(answer)).findtext(
        f".//{{{CARDDAV}}}addressbook-home-set/{{{DAV}}}href")
    steps.check("home", home and (home == "/addressbooks/alice/" or not own), home)
    steps.done("home")

    book = base.rstrip("/") + home + "python/"
    answer = request(client, "MKCOL", book, (
        f'<D:mkcol xmlns:D="{DAV}" xmlns:C="{CARDDAV}"><D:set><D:prop>'
        "<D:resourcetype><D:collection/><C:addressbook/></D:resourcetype>"
        "<D:displayname>python</D:displayname></D:prop></D:set></D:mkcol>"), xml)
    steps.check("mkcol", answer.status == 201, answer.status)
    steps.done("mkcol")

    vcard = {"Content-Type": "text/vcard; charset=utf-8"}
    ada = card("py-ada@whitetext.example", "Ada", "Lovelace")
    charles = card("py-charles@whitetext.example", "Charles", "Babbage")
    tags = {}
    for name, text in (("ada", ada), ("charles", charles)):
        answer = request(client, "PUT", f"{book}{name}.vcf", text,
                         {**vcard, "If-None-Match": "*"})
        steps.check("put", answer.status == 201, (name, answer.status))
        tags[name] = answer.headers.get("ETag")
    steps.done("put")
    answer = request(client, "PUT", f"{book}ada.vcf", ada, {**vcard, "If-None-Match": "*"})
    steps.check("put-exists", answer.status == 412, answer.status)
    steps.done("put-exists")

    sync = (f'<D:sync-collection xmlns:D="{DAV}"><D:sync-token>{{token}}</D:sync-token>'
            "<D:sync-level>1</D:sync-level><D:prop><D:getetag/></D:prop>"
            "</D:sync-collection>")
    answer = request(client, "REPORT", book, sync.format(token=""), xml)
    initial = multistatus(raw(answer))
    token = etree.fromstring(raw(answer)).findtext(f"{{{DAV}}}sync-token")
    members = {k: v[0] for k, v in initial.items() if k != "python"}
    steps.check("sync-initial", answer.status == 207 and token
                and members == {"ada.vcf": 200, "charles.vcf": 200}, members)
    steps.done("sync-initial")

    answer = request(client, "GET", f"{book}ada.vcf")
    read = vobject.readOne(raw(answer).decode())
    etag = answer.headers.get("ETag")
    steps.check("get", answer.status == 200 and read.fn.value == "Ada Lovelace"
                and etag and not etag.startswith("W/"), (answer.status, etag))
    steps.done("get")
    read.fn.value = "Ada King Lovelace"
    answer = request(client, "PUT", f"{book}ada.vcf", read.serialize(),
                     {**vcard, "If-Match": etag})
    steps.check("put-match", answer.status in (200, 204), answer.status)
    steps.done("put-match")
    answer = request(client, "PUT", f"{book}ada.vcf", ada, {**vcard, "If-Match": etag})
    steps.check("put-stale", answer.status == 412, answer.status)
    steps.done("put-stale")

    answer = request(client, "REPORT", book, (
        f'<C:addressbook-query xmlns:D="{DAV}" xmlns:C="{CARDDAV}"><D:prop><D:getetag/>'
        "<C:address-data/></D:prop><C:filter><C:prop-filter name=\"FN\">"
        '<C:text-match collation="i;unicode-casemap" match-type="contains">lovelace'
        "</C:text-match></C:prop-filter></C:filter></C:addressbook-query>"),
        {**xml, "Depth": "1"})
    found = multistatus(raw(answer))
    data = found.get("ada.vcf", (0, etree.Element("x")))[1].findtext(
        f".//{{{CARDDAV}}}address-data") or ""
    steps.check("addressbook-query", answer.status == 207 and list(found) == ["ada.vcf"]
                and vobject.readOne(data).fn.value == "Ada King Lovelace", found)
    steps.done("addressbook-query")

    path = path_of(book)
    answer = request(client, "REPORT", book, (
        f'<C:addressbook-multiget xmlns:D="{DAV}" xmlns:C="{CARDDAV}"><D:prop>'
        "<D:getetag/><C:address-data/></D:prop>"
        f"<D:href>{path}ada.vcf</D:href><D:href>{path}charles.vcf</D:href>"
        f"<D:href>{path}missing.vcf</D:href></C:addressbook-multiget>"),
        {**xml, "Depth": "0"})
    found = {k: v[0] for k, v in multistatus(raw(answer)).items()}
    steps.check("multiget", found == {"ada.vcf": 200, "charles.vcf": 200,
                                      "missing.vcf": 404}, found)
    steps.done("multiget")

    answer = request(client, "DELETE", f"{book}charles.vcf",
                     headers={"If-Match": tags["charles"] or '"none"'})
    steps.check("delete", answer.status in (200, 204), answer.status)
    steps.done("delete")

    answer = request(client, "REPORT", book, sync.format(token=token), xml)
    members = {k: v[0] for k, v in multistatus(raw(answer)).items() if k != "python"}
    steps.check("sync-incremental", members == {"ada.vcf": 200, "charles.vcf": 404},
                members)
    steps.done("sync-incremental")

    answer = request(client, "DELETE", book)
    steps.check("delete-addressbook", answer.status in (200, 204), answer.status)
    steps.done("delete-addressbook")


def inbox_messages(client: caldav.DAVClient, url: str) -> list[str]:
    inbox = ScheduleInbox(client=client, url=url)
    return [item.data for item in inbox.get_items()]


def run_scheduling(client: caldav.DAVClient, base: str, steps: Steps) -> None:
    principal = client.principal()
    addresses = principal.calendar_user_address_set()
    steps.check("principal", ALICE in addresses, addresses)
    steps.done("principal")
    inbox, outbox = principal.schedule_inbox(), principal.schedule_outbox()
    steps.check("schedule-urls", path_of(inbox.url) == "/calendars/alice/inbox/"
                and path_of(outbox.url) == "/calendars/alice/outbox/",
                (inbox.url, outbox.url))
    steps.done("schedule-urls")

    alice = principal.make_calendar(name="python-scheduling", cal_id="python-scheduling")
    # The second calendar user has no principal: its home is known.
    bob_home = caldav.CalendarSet(client=client, url=base.rstrip("/") + BOB_HOME)
    bob = bob_home.make_calendar(name="python-scheduling", cal_id="python-scheduling")
    steps.done("mkcalendar")

    event = alice.add_event(MEETING)
    answer = request(client, "GET", event.url)
    organizer_tag = answer.headers.get("Schedule-Tag")
    event.load()
    status = [str(a.params.get("SCHEDULE-STATUS", ""))
              for a in event.icalendar_component.get("ATTENDEE", [])
              if str(a).lower() == BOB]
    steps.check("invite", organizer_tag and status and status[0].startswith("1.2"),
                (organizer_tag, status))
    steps.done("invite")

    messages = inbox_messages(client, base.rstrip("/") + BOB_HOME + "inbox/")
    steps.check("inbox", len(messages) == 1 and "METHOD:REQUEST" in messages[0], messages)
    steps.done("inbox")

    copy = bob.get_event_by_uid("py-meeting@whitetext.example")
    copy.load()
    old_tag = copy.schedule_tag
    steps.check("attendee-copy", bool(old_tag), copy.props)
    steps.done("attendee-copy")
    copy.change_attendee_status(attendee=BOB, partstat="ACCEPTED")
    copy.save()  # with If-Schedule-Tag-Match: the tag that load() read
    steps.done("reply")
    answer = request(client, "PUT", copy.url, copy.data, {
        "Content-Type": "text/calendar; charset=utf-8", "If-Schedule-Tag-Match": old_tag,
    })
    steps.check("reply-stale", answer.status == 412, answer.status)
    steps.done("reply-stale")

    messages = inbox_messages(client, str(inbox.url))
    event.load()
    partstat = [str(a.params.get("PARTSTAT"))
                for a in event.icalendar_component.get("ATTENDEE", [])
                if str(a).lower() == BOB]
    steps.check("organizer-updated",
                len(messages) == 1 and "METHOD:REPLY" in messages[0]
                and partstat == ["ACCEPTED"] and event.schedule_tag == organizer_tag,
                (messages, partstat, event.schedule_tag, organizer_tag))
    steps.done("organizer-updated")

    answer = principal.freebusy_request(
        datetime(2026, 2, 10, tzinfo=timezone.utc),
        datetime(2026, 2, 11, tzinfo=timezone.utc), [BOB],
    )
    texts = [str(getattr(obj, "data", obj)) for obj in
             (answer.values() if isinstance(answer, dict) else answer)]
    starts = sorted(start for text in texts for start in busy_starts(text))
    steps.check("free-busy", starts == ["20260210T100000Z"], (answer, starts))
    steps.done("free-busy")

    event.delete(if_match=True)
    messages = inbox_messages(client, base.rstrip("/") + BOB_HOME + "inbox/")
    steps.check("cancel", any("METHOD:CANCEL" in message for message in messages), messages)
    steps.done("cancel")


COMMANDS: dict[str, Callable[[caldav.DAVClient, str, Steps], None]] = {
    "caldav": run_caldav, "carddav": run_carddav, "scheduling": run_scheduling,
}


def main(argv: list[str]) -> int:
    if len(argv) not in (3, 5) or argv[1] not in COMMANDS:
        print(f"usage: {argv[0]} <{' | '.join(COMMANDS)}> <base> [<user> <password>]",
              file=sys.stderr)
        return 2
    base = argv[2]
    user, password = (argv[3], argv[4]) if len(argv) == 5 else (None, None)
    steps = Steps()
    try:
        client = caldav.DAVClient(url=base, username=user, password=password, timeout=60)
        COMMANDS[argv[1]](client, base, steps)
    except Failure as failure:
        print(failure, file=sys.stderr)
        return 1
    except Exception as error:  # a library error ends the scenario too
        step = "after " + steps.passed[-1] if steps.passed else "first"
        print(f"step {step} failed: {type(error).__name__}: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
