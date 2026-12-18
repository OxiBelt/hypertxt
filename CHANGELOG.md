# Changelog

Release notes are maintained here. Each version section (`## X.Y.Z` or
`## X.Y.Z-beta.N`) is used verbatim for its GitHub release and covers every
published crate of the workspace (docs/Maintenance.md#releases).

## Unreleased

- Docker end-to-end tests: the whitetext WebDAV server runs a new
  `extensions` profile with curl and `whitetext-e2e dav-client`: `OPTIONS`
  with `extended-mkcol`, extended `MKCOL`, quota properties, `POST` with
  `Slug`, a `DAV:expand-property` `REPORT`, a `DAV:basicsearch` `SEARCH`
  and `PROPPATCH` with `Prefer: return=minimal`.
- `whitetext` (`webdav-search`): `webdav::FileSystem` answers `SEARCH`
  with `DAV:basicsearch` over its tree and the query schema of the
  grammar (RFC 5323), and advertises it in `DASL` and
  `DAV:supported-query-grammar-set`.
- `whitetext` (`webdav-add-member`): `webdav::FileSystem` answers `POST`
  to a collection by storing a new member named after the `Slug` field
  (RFC 5995), and reports `DAV:add-member` and
  `DAV:supported-live-property-set`. Every 405 answer of the server now
  carries `Allow`.
- `whitetext` (`webdav-quota`): `webdav::FileSystem::with_quota` limits the
  total size of the tree's files, refusing `PUT` and `COPY` beyond it with
  507 and `DAV:quota-not-exceeded`, and collections report
  `DAV:quota-used-bytes` and `DAV:quota-available-bytes` (RFC 4331).
- `whitetext` (`webdav-mkcol`): `webdav::FileSystem` supports extended
  `MKCOL` (RFC 5689), setting dead properties on the new collection all or
  none, and lists `extended-mkcol` in its `DAV` field.
- `whitetext` (`webdav-prefer`): `webdav::FileSystem` applies the
  preferences of RFC 8144: `return=minimal` for `PROPFIND`, `REPORT` and
  `PROPPATCH`, `depth-noroot` at `Depth: 1` and `return=representation`
  for `PUT`, and names them in `Preference-Applied`.
- `whitetext` (`webdav`): `webdav::FileSystem` answers `REPORT` with the
  expand-property report (RFC 3253 §3.8) at `Depth` 0 or 1, expanding the
  `DAV:href`s of its own resources in property values within a budget,
  and reports `DAV:supported-report-set` (RFC 3253 §3.1.5).
- Fuzzing: the targets `webdav_ext_xml` (the bodies and property values of
  the WebDAV extensions: reports, extended `MKCOL`, Add-Member, quotas,
  ordered collections, redirect references, `SEARCH`, access control and
  versioning, read and written back, and minimal answers of RFC 8144),
  `webdav_ext_fields` (`Prefer`, `Preference-Applied`, `Ordering-Type`,
  `Position`, `Apply-To-Redirect-Ref`, `DASL`, `Label` and `Slug`) and
  `webdav_ext_eval` (ACL evaluation, `DAV:basicsearch` evaluation and
  sorting, collection orders and version histories under fuzzed programs,
  against independent models), with the fuzz project depending on every
  WebDAV extension feature of `whitetext-core`.
- `whitetext` (`webdav-versioning`, with `h1`): `DavClient::mkworkspace`,
  `mkactivity`, `merge`, `baseline_control`, `merge_preview`,
  `compare_baseline` and `latest_activity_version` for the advanced
  versioning packages of RFC 3253.
- `whitetext` (`webdav-versioning`, with `h1`): `DavClient::labeled`,
  `version_control`, `checkout`, `checkin`, `uncheckout`, `update`,
  `label`, `version_tree`, `locate_by_history` and `versioning_options`
  for the basic versioning packages of RFC 3253.
- `whitetext` (`webdav-acl`, with `h1`): `DavClient::read_acl`, `set_acl`,
  `supported_privileges`, `current_user_privileges`,
  `principal_collections` and the principal reports
  `acl_principal_prop_set`, `principal_match`,
  `principal_property_search` and `principal_search_property_set` (RFC
  3744).
- `whitetext` (`webdav-search`, with `h1`): `DavClient::search_grammars`
  (`DASL`), `supported_query_grammars`, `search`, `basic_search` and
  `query_schema` (RFC 5323).
- `whitetext` (`webdav-redirectref`, with `h1`): `DavClient::mkredirectref`,
  `update_redirectref`, `redirect_target` and `apply_to_redirect_refs`,
  a client whose requests apply to redirect references themselves (RFC
  4437).
- `whitetext` (`webdav-ordering`, with `h1`): `DavClient::ordering_type`,
  `mkcol_ordered`, `orderpatch`, `copy_to_position` and
  `move_to_position` for ordered collections (RFC 3648).
- `whitetext` (with `h1`): `DavClient::mkcol_extended` (`webdav-mkcol`,
  RFC 5689), with the new `DavError::Properties` for refusals that list
  the properties; `add_member_uri`, `post_member` and `add_member`
  (`webdav-add-member`, RFC 5995); and `quota` (`webdav-quota`, RFC 4331).
- `whitetext` (`webdav-prefer`, with `h1`): `DavClient::propfind_minimal`,
  `report_minimal` and `proppatch_minimal` prefer minimal answers (RFC
  8144 §2), `depth-noroot` on request (§4); the client minimizes the
  answers itself too, and takes 204 (No Content) or 200 (OK) for a
  `PROPPATCH`.
- `whitetext` (`webdav`, with `h1`): `webdav::DavClient::report` for any
  `REPORT` answered with 207 (Multi-Status), `report_document` for one
  answered with a body of its own, `expand_property` (RFC 3253 §3.8),
  `supported_reports` (`DAV:supported-report-set`) and `properties`, the
  found properties of one resource.
- `whitetext-core`: the `webdav-versioning` feature (passed on by
  `whitetext`), `webdav_versioning`: the basic versioning packages of RFC
  3253: request bodies, properties, reports and a version history with
  checkout, checkin, labels and updates.
- `whitetext-core`: `webdav_versioning` covers the advanced packages of RFC
  3253 too: `MERGE`, `BASELINE-CONTROL`, `MKWORKSPACE` and `MKACTIVITY`
  bodies, merge classification, the merge-preview, compare-baseline and
  latest-activity-version reports, and the workspace, baseline, activity and
  version-controlled collection properties.
- `whitetext-core`: the `webdav-acl` feature (passed on by `whitetext`),
  `webdav_acl`: WebDAV access control (RFC 3744): privileges, principals,
  ACLs and their evaluation, the `ACL` method and the access control
  reports.
- `whitetext-core`: the `webdav-search` feature (passed on by `whitetext`),
  `webdav_search`: `SEARCH` (RFC 5323) request bodies, the `DASL` field,
  the `DAV:basicsearch` grammar with its evaluation and ordering over
  caller resources, and query schema discovery.
- `whitetext-core`: the `webdav-redirectref` feature (passed on by
  `whitetext`), `webdav_redirectref`: redirect reference resources (RFC
  4437): `MKREDIRECTREF` and `UPDATEREDIRECTREF` bodies, their properties,
  `Apply-To-Redirect-Ref`, and the redirections a reference answers with.
- `whitetext-core`: the `webdav-ordering` feature (passed on by
  `whitetext`), `webdav_ordering`: ordered collections (RFC 3648), with the
  `Ordering-Type` and `Position` fields, `ORDERPATCH` bodies and
  `Ordering`, a collection's order kept as a server does.
- `whitetext-core`: the `webdav-quota` feature (passed on by `whitetext`),
  `webdav_quota`: the quota properties of RFC 4331 and the preconditions of
  507 (Insufficient Storage).
- `whitetext-core`: the `webdav-add-member` feature (passed on by
  `whitetext`), `webdav_add_member`: the `DAV:add-member` property and the
  `DAV:allow-client-defined-uri` precondition of `POST` to collections (RFC
  5995), and `Slug` values (RFC 5023 §9.7, `HeaderName::SLUG`).
- `whitetext-core`: the `webdav-mkcol` feature (passed on by `whitetext`),
  `webdav_mkcol`: extended `MKCOL` (RFC 5689) request and response bodies,
  readable and writable under another root for CalDAV's `MKCALENDAR`, the
  `extended-mkcol` compliance class and `DAV:valid-resourcetype`. The
  crate-private WebDAV body helpers are now shared with the extension
  modules.
- `whitetext-core`: the `prefer` feature (passed on by `whitetext`),
  `prefer::Prefer` and `Preference`, the `Prefer` field (RFC 7240), and
  `parse_applied` / `applied_value` for `Preference-Applied`; and the
  `webdav-prefer` feature, `webdav_prefer`, what `Prefer` means for WebDAV
  (RFC 8144): minimal `PROPFIND` and `REPORT` answers without 404
  properties, 204 for a fully successful minimal `PROPPATCH`, and
  `depth-noroot`.
- `whitetext-core` (`webdav`): `webdav::report`, what the reports of the
  WebDAV extensions share (RFC 3253 §3.6): `parse_request`,
  `SupportedReportSet` (`DAV:supported-report-set`), the
  `DAV:supported-report` precondition, and the `DAV:expand-property` report
  (§3.8): `ExpandProperty` and `ExpandProperty::expand`, which builds the
  answer from a caller's `PropertySource` within a budget of resources and
  properties read, since property values can refer to each other in
  cycles.
- `whitetext-core`: the methods of the WebDAV extensions as `Method`
  constants: `VERSION-CONTROL`, `REPORT`, `CHECKOUT`, `CHECKIN`,
  `UNCHECKOUT`, `MKWORKSPACE`, `UPDATE`, `LABEL`, `MERGE`, `MKACTIVITY` and
  `BASELINE-CONTROL` (RFC 3253), `ACL` (RFC 3744), `ORDERPATCH` (RFC 3648),
  `SEARCH` (RFC 5323), `MKREDIRECTREF` and `UPDATEREDIRECTREF` (RFC 4437),
  safe and idempotent as the IANA method registry records them (RFC 7237:
  `REPORT` and `SEARCH` are safe, all are idempotent, so the HTTP/1.1
  client may send them again on a closed pooled connection); and the field
  names `Label`, `Ordering-Type`, `Position`, `Redirect-Ref`,
  `Apply-To-Redirect-Ref`, `DASL`, `Prefer` and `Preference-Applied`.
- `whitetext`: with `h1` and the `connect-tcp` feature (which enables
  `capsule` and `proxy-status`), TCP tunnels (CONNECT-TCP,
  draft-ietf-httpbis-connect-tcp-18): `Client::connect_tcp` (and
  `connect_tcp_with` for the `connect-tcp-12` token) opens one through a
  proxy's URI template, `connect_tcp::TcpTunnel` carries TCP payload with
  clean (`FINAL_DATA`) and abrupt (TCP RST, `CONNECT_ERROR`) closures and
  `relay`s to a TCP connection, and `server::TcpProxy` serves CONNECT-TCP
  requests as a TCP proxy with destination filtering, address racing, a
  connect timeout, 100 (Continue) (`send_continue` turns it off for
  gateways that take it for the final response) and `Proxy-Status`;
  `ErrorKind::TcpStream` and `ErrorKind::TunnelAborted`. After a side
  closed its direction, `TcpReceiver::closed` and the relay keep watching
  it, so that a reset after a FIN or `FINAL_DATA`, or payload after
  `FINAL_DATA`, is passed on at once. The HTTP/2 client and server now
  reset a stream with `CONNECT_ERROR` when this side aborted a tunnel
  (only then: a peer's `CONNECT_ERROR` does not cross hops), and tunnels
  over an HTTP/1.1 TCP connection keep access to the socket so that they
  can reset it.
- `whitetext-core`: template-driven TCP proxying (CONNECT-TCP,
  draft-ietf-httpbis-connect-tcp-18) in the `connect_tcp` module and the
  `connect-tcp` feature (needs `capsule` and `uri-template`; off by
  default): TCP proxy URI `Template`s with the registered default
  template, the `connect-tcp` and `connect-tcp-12` (interoperability)
  upgrade tokens (`Token`, `Protocol::CONNECT_TCP`), `check_request` and
  `check_response` for HTTP/1.1 and HTTP/2, the `DATA` and `FINAL_DATA`
  capsules with a streaming `Decoder` and an `Encoder`, `prepare_response`
  (no caching fields over HTTP/1.1, and `no-store` on refusals),
  `classic_connect_refusal` and `suggests_connect_tcp`. `Target`,
  `TargetHost` and `TargetError` moved to the crate-private module shared
  with `connect_udp`, which re-exports them unchanged.
  `connect_udp::check_response` and `connect_ip::check_response` no longer
  accept a 2xx response over HTTP/1.0, which has no upgrades.
- Docker end-to-end tests: CONNECT-TCP scenarios (`tests/e2e/proxy.py`)
  for `http1` and `h2c`. `whitetext-e2e tcp-client` opens a TCP tunnel
  through `whitetext-e2e proxy-server` (`server::TcpProxy`) to a TCP echo,
  directly and, over HTTP/1.1, through nginx and httpd (which pass the
  `connect-tcp` upgrade on), sends `BODY` and `FINAL_DATA` and reads the
  echo up to the echo's `FINAL_DATA`, then gets 403 with
  `error=destination_ip_prohibited` for a prohibited destination.
- `whitetext-core`: `carddav` and `caldav` write the `content-type` of
  address and calendar data requests and data in any case other than
  the default's exact spelling (`Text/vcard`), so that a request that is
  read writes back to one that reads equal (found by the new `carddav`
  fuzz target).
- Fuzzing: the `dav` topic, with the fuzz project depending on
  `whitetext-core` with `webdav-sync`, `caldav`, `caldav-scheduling` and
  `carddav`, and its targets `webdav_sync` (`sync-collection` bodies and
  a `SyncLog` checked against a model of its events, with paging),
  `icalendar` (round trips, recurrence rules over windows, time zone
  conversions and instance expansion within budgets), `caldav` (report
  and `MKCALENDAR` bodies, filters, calendar data shaping and busy time
  within an `EvalBudget`), `carddav` (vCard round trips, report bodies,
  filter evaluation and address data shaping) and `caldav_scheduling`
  (the header fields of RFC 6638, busy time requests and implicit
  scheduling of a stored and a new object, with delivery of the messages).
- `whitetext` (`caldav-scheduling`, with `h1`): CalDAV scheduling (RFC
  6638) on `webdav::FileSystem`, opt-in. `with_scheduling` names the
  calendar user addresses of the principal and `with_calendar_user` adds
  other calendar users of the server, each a calendar home whose
  calendar members are its calendars and whose `inbox/` and `outbox/`
  members are its scheduling Inbox and Outbox (the application makes
  them; client writes into them are refused, the owner deletes messages);
  the `calendar-auto-schedule` class, `POST` in `Allow`, the principal's
  `CALDAV:calendar-user-address-set`, `CALDAV:schedule-inbox-URL` and
  `CALDAV:schedule-outbox-URL`, the Inbox's
  `CALDAV:schedule-default-calendar-URL`, empty (no default calendar, so
  none is kept from removal; new copies go to the first calendar by
  name) and `CALDAV:schedule-calendar-transp` kept on calendars.
  Implicit scheduling on the `PUT`, `DELETE` (also of a whole calendar
  or calendar home), `COPY` and `MOVE` of a calendar user's objects,
  through
  `caldav_scheduling::Scheduler`: messages delivered to the Inboxes of
  the calendar users of the server only (no iMIP: others get 3.7) and
  processed into their copies, replies forwarded to the other attendees,
  `SCHEDULE-STATUS`, `SCHEDULE-AGENT`, `Schedule-Reply`, the
  preconditions of §3.2.4 with `unique-scheduling-object-resource` across
  the owner's calendars, all planned in memory under the hold on the
  writes before anything is written, then written by a task that ends
  even if the request is dropped. A `COPY` or `MOVE` of a collection
  into, over or out of a calendar home, and a `LOCK` that would create a
  file in or at the place of an Inbox or Outbox, are refused (403).
  Schedule tags are kept in the
  objects (`X-WHITETEXT-SCHEDULE-TAG`) for `Schedule-Tag`,
  `CALDAV:schedule-tag` and `If-Schedule-Tag-Match` (412, and the merge
  of other attendees' changes); a `PUT` of a scheduling object answers
  without `ETag`. Busy time requests `POST`ed to an Outbox (§5) are
  answered from the opaque calendars of the recipients on the server.
  Limits: `with_max_attendees` (1000) and `with_max_inbox_messages`
  (1000, then 5.3), the object size limit for messages and copies, 4 000
  000 steps, 32 MiB and 10 000 deliveries per request (507), the report
  limits for busy time; the removal of a calendar or home reads its
  scheduling objects within the report input limit (507), and a request
  looks up the recipients' copies of its own objects only, by `UID`,
  within `with_max_uid_index` in all (507). The removal of several homes
  together removes each object as the others' removals left it. Paths
  are told apart by spelling, so a file system that ignores case lets
  other spellings bypass scheduling: serve it from one that does not.
  The writing task is not tracked: the end of the runtime may leave
  deliveries partly done. No `ADD`, `REFRESH` or `COUNTER`, no ACL.
- `whitetext`: with `h1`, the WebDAV extensions on the server side of
  `webdav::FileSystem`, each turned on by a builder method so that a
  plain WebDAV server is unchanged. `with_sync` (`webdav-sync`): the
  `DAV:sync-collection` report (RFC 6578) on every collection, levels 1
  and infinite (the level from `Depth` without `DAV:sync-level`), and
  `DAV:sync-token`, also a state token for `If`, from a log in memory of
  what the server's methods change (at most `with_max_sync_changes`
  paths); tokens are `http://whitetext.invalid/sync/<run>/<revision>`
  URIs, so those of an earlier run or older than the log are refused with
  `DAV:valid-sync-token`; `DAV:limit`, and from a token the report result
  and byte limits, truncate with a 507 response and a token to continue
  from; a removed collection is reported with its trailing `/`.
  `with_caldav` (`caldav`): calendar collections (RFC 4791) made with
  `MKCALENDAR` or an extended `MKCOL` (RFC 5689), whose type and
  properties (`DAV:displayname`, description, time zone, component set)
  are kept on disk in a hidden file of the collection that copies and
  moves take along; objects checked before a `PUT`, `COPY` or `MOVE` stores
  them (media type, valid data, `validate_object`, components, size,
  `no-uid-conflict` from a bounded `UID` index), stored as sent with a
  strong `ETag`, with `If-Match` and `If-None-Match`; the
  `calendar-query`, `calendar-multiget` and `free-busy-query` reports,
  evaluated within `EvalBudget::for_report` (507 when it runs out), with
  the collection's time zone for floating times; `calendar-access` in
  `DAV`, `MKCALENDAR` and `REPORT` in `Allow`. `with_carddav` (`carddav`):
  address book collections (RFC 6352) made with an extended `MKCOL`, vCard
  3.0 and 4.0 objects checked with `carddav::validate_object` and for
  `UID` conflicts, the `addressbook-query` (with `CARDDAV:limit`) and
  `addressbook-multiget` reports, address data in its stored version
  unless the request names one (no conversion). `with_principal`,
  `with_calendar_home` and `with_addressbook_home`: one principal that
  every request acts as (`DAV:current-user-principal`, `DAV:principal-URL`
  and the home sets). `DAV:supported-report-set` and the collection
  properties of CalDAV and CardDAV are live and protected. Limits:
  `with_max_object_size` (1 MiB), `with_max_report_results` (10 000) and
  `with_max_report_bytes` (32 MiB), past which queries are truncated with
  `DAV:number-of-matches-within-limits` and multigets fail with 507,
  `with_max_report_input` (64 MiB of objects read and parsed per report,
  past which queries are truncated and multigets and `free-busy-query`
  fail with 507) and `with_max_uid_index` (16 MiB). Multigets answer each
  resource once, only on a typed collection or one of its objects, and
  refuse with 403 the hrefs outside the request URI (RFC 4791 §7.9);
  objects advertise the reports in `DAV:supported-report-set`.
  `MKCALENDAR` answers with `Cache-Control: no-cache`; a property named
  twice when a collection is made keeps its last value. Kept properties
  whose file the server could not read back (more than 64 KiB) get 507; a
  listing reports a member whose file is unreadable with 500 in its own
  response. Typed collections are made under a temporary name and renamed
  into place (removed if the request is dropped), and the writes that
  depend on collection types or locks take one global hold in turn after
  reading their bodies: `LOCK`, `MKCOL`, `MKCALENDAR`, `COPY`, `MOVE` and
  the `DELETE` and `PROPPATCH` of a collection before they check the tree,
  `If` and the locks, `PUT` to rename its file into place after writing
  and syncing it, checking again; so no lock is granted between the lock
  check of such a write and the write, and a long copy or removal holds
  every other write and `LOCK` up. `UID`s are at most 4 KiB; the `UID`
  index also compares inode numbers on Unix, is first built before the
  hold is taken, and drops the least recently used collections for room.
  `DAV:sync-token` is computed only when a request names it, from a tree
  of the path segments of the latest changes, a step per segment. Names
  that match the hidden
  files' prefix under simple Unicode case mappings are refused, and on
  Windows names shaped like short (8.3) names. Entity tags stay length
  and modification time, as fine as the file system's times.

- `whitetext` (`webdav`): `webdav::FileSystem` writes the content of a
  `PUT` to a hidden staging directory at the root (`.~whitetext-staging`;
  next to the target when that is on another file system) and renames it
  into place, so that a `MOVE` or `DELETE` of the collection during the
  upload leaves no temporary file behind; files a stopped server left
  there are removed after a day. `with_max_propfind_bytes` (32 MiB) bounds
  the properties a `PROPFIND` answers with, past which it gets 507.
- `whitetext`: with `h1`, the Tokio side of the WebDAV extensions on
  `webdav::DavClient`. `current_user_principal` reads
  `DAV:current-user-principal` (RFC 5397). With `webdav-sync`,
  `sync_collection` sends the `DAV:sync-collection` report (RFC 6578) with
  `Depth: 0` and returns its `SyncResponse` (truncation by a 507 response;
  `DAV:valid-sync-token` and a limit the server cannot keep as
  `DavError::Status` with their condition). With `caldav`, `mkcalendar`
  (RFC 4791 §5.3.1; a 207 for a property that cannot be set as
  `DavError::Partial`), `calendar_query`, `calendar_multiget` (without
  `Depth`), `free_busy_query` (the `VFREEBUSY` answered with 200),
  `calendar_home_set`, and `get_calendar_object`, `put_calendar_object` and
  `delete_calendar_object` with `caldav::ObjectCondition` (`If-None-Match:
  *`, `If-Match`), `caldav::CalendarObject` and `caldav::Stored` carrying
  the `ETag`. With `caldav-scheduling`, the `Schedule-Tag` of reads and
  writes and `If-Schedule-Tag-Match` (RFC 6638 §3.2.10),
  `schedule_outbox_url`, `schedule_inbox_url`, and `request_free_busy`,
  which checks a busy time request as a server does, posts it to an Outbox
  and returns the `ScheduleResponse`. With `carddav`, `addressbook_query`,
  `addressbook_multiget` (with `Depth: 0`) and `addressbook_home_set` (RFC
  6352); address books are created with the extended `MKCOL` of RFC 5689,
  which is not here. Reports are sent with the `REPORT` method of RFC 3253;
  response bodies are read up to the client's size limit and parsed with
  its XML limits, and calendar data with the default iCalendar limits.
  CI runs clippy and the unit tests with `h1` and `webdav`, and with `h1`
  and each of these features alone.

- `whitetext-core`: scheduling extensions to CalDAV (RFC 6638) in the
  `caldav_scheduling` module and the `caldav-scheduling` feature (passed on
  by `whitetext`, enables `caldav`), without I/O: the Inbox and Outbox
  resource types, the scheduling privileges and the
  `calendar-auto-schedule` class as names, the principal and collection
  properties with typed values (`CalendarUserType`,
  `ScheduleCalendarTransp`, `ScheduleTag`), the preconditions, the
  `Schedule-Reply`, `Schedule-Tag` and `If-Schedule-Tag-Match` fields
  (with `check_if_schedule_tag_match`, 412 when no tag matches, and
  `merge_attendee_changes`), the `SCHEDULE-AGENT`, `SCHEDULE-FORCE-SEND`
  and `SCHEDULE-STATUS` parameters with `ItipStatus` codes, and
  `classify` for scheduling object resources (charged to an
  `EvalBudget`). `Scheduler` computes
  implicit scheduling on the same server only (no iMIP; unknown
  recipients get 3.7 through a caller's `Resolver`): the `REQUEST`s and
  `CANCEL`s of an organizer's create, change or removal per attendee view
  (overrides that list only some attendees, `EXDATE`s as instance
  `CANCEL`s), `PARTSTAT` reset on a reschedule (§3.2.8, times compared
  by instant, rules as written), `SEQUENCE` raised as RFC 5546 §2.1.4
  wants and never below the stored one (a new override's not below the
  old master's, a master that cancels overrides not below theirs),
  `SCHEDULE-STATUS` per delivery (a client's dropped), and the revision
  that an attendee not sent a `REQUEST` holds kept in a server-owned
  `X-WHITETEXT-SENT-SEQUENCE` parameter (`SENT_SEQUENCE`) that their
  replies are ordered against (none for an attendee that the change
  sends a `REQUEST`, delivered or not, or whose last delivery failed, so
  that their replies to times that the organizer's copy no longer has
  are ignored; such an attendee, and every attendee while an override
  has `RANGE=THISANDFUTURE`, gets a `REQUEST` rather than a `CANCEL` of
  instances); an attendee's
  `REPLY`s for `PARTSTAT` changes (with the overrides whose status
  differs from a changed master's), added `EXDATE`s (only for instances,
  each counted once), overrides that the client removes (the master's
  status replied for their instance and the override stored back with
  it and the `VTIMEZONE`s it names, within `max_components` or the
  change refused with `max-instances`, or the instance declined without
  a master) and removal (`Schedule-Reply: F` honoured; never refused for
  a precondition, an object past lowered limits removed without
  messages), with a change of `ORGANIZER` (whatever
  its `SCHEDULE-AGENT`), new overrides of no instance, an override given
  a `RANGE` and an `EXDATE` over one with a `RANGE` refused, and the
  stored `SEQUENCE`, `DTSTAMP` and `RANGE` kept over the client's (so a
  `PUT` answers with no strong `ETag`); and the
  processing of `REQUEST`, `CANCEL` and `REPLY` messages into the owner's
  copy, ordered by `SEQUENCE` and `DTSTAMP` (RFC 5546 §2.1.5), keeping
  the attendee's alarms, `TRANSP` and status, raising the copy's
  `SEQUENCE` to a `CANCEL`'s, making overrides from replies only for
  instances of the master, and forwarding replies to the other attendees
  without a new schedule tag (a reply's component whose times are not
  those of the copy's instance ignored, its values read in the copy's
  zones where they define the `TZID`; `RANGE=THISANDFUTURE` not
  followed, so a reply at the times that such an override moved a later
  instance to is ignored). Instances are keyed, in every copy, by
  what names them as RFC 5545 §3.8.4.4 has it (a `DATE` by its day, a
  floating time by its reading, one in UTC or with a `TZID` by its
  instant, a date-time `RECURRENCE-ID` of a master that starts on a date
  by its day, as expansions match it), whatever form each
  `RECURRENCE-ID`, `EXDATE` or `RDATE` value is written in, so that
  copies converge; two components naming one instance are refused, and
  so are `RECURRENCE-ID`s not of the master's form (floating or fixed,
  RFC 5545 §3.8.4.4) in a new scheduling object (`put`, `classify`,
  `attendee_change_allowed`, `merge_attendee_changes`) or a message
  (`deliver`), not in a stored one or another object, so that every
  object accepted or changed can be expanded; each `VTIMEZONE` is read
  on its own, one that cannot be read leaving only its `TZID`
  unresolved, and charged the memory that its zone holds and the steps
  that its `COUNT` rules take to expand (up to
  `TimeZone::BUILD_STEPS`); values are
  checked against the master by expanding its rules in a window around
  each value, its `RDATE`s read once. `FreeBusyRequest` validates a
  busy time `POST` to an Outbox (RFC 5546 §3.3.2), each attendee once,
  and answers each recipient from `caldav::FreeBusy`,
  leaving out transparent calendars, in a `ScheduleResponse` that is also
  parsed. Objects are bounded by `Limits` (1000 attendees per component,
  1000 components and 100 instances cancelled or declined per change by
  default) and the work and messages by an `EvalBudget`, charged before
  each component, override, copy, index or set of keys is made with what
  it takes in memory (an overhead for each component, property and
  parameter besides their text; what is held only to compare given back
  once compared). Objects near the limits (1000 attendees, 10 000
  `EXDATE` values, 100 instances cancelled) take up to about 2 900 000
  steps and 20 MB, more than `EvalBudget::DEFAULT`.
- `whitetext-core`: CardDAV (RFC 6352) in the `carddav` module and the
  `carddav` feature (passed on by `whitetext`, enables `webdav` and
  `vcard`), its protocol elements without I/O: the `CARDDAV:` names, the
  collection and principal properties with typed values, the
  preconditions (with `SupportedFilter`), the `addressbook-query` (with
  `limit`) and `addressbook-multiget` bodies with the `address-data` a
  request asks for and the shaping of a vCard into it, query `Filter`s
  (`anyof` and `allof`, property and parameter filters, the four match
  types, the `i;octet`, `i;ascii-casemap` and `i;unicode-casemap`
  collations, the last without NFKD, at most 64 tests and texts of at
  most 1024 bytes) and their evaluation against a vCard, in time linear
  in the tests times the vCard (`PreparedFilter` for many vCards), the
  address data of responses, and `validate_object` for the rules of §5.1
  and the preconditions of §6.3.2.1.
- `whitetext-core`: the vCard data format, 4.0 (RFC 6350) and 3.0 (RFC
  2426), in the `vcard` module and the `vcard` feature (passed on by
  `whitetext`): vCards of grouped properties parsed from the content lines
  that `icalendar` also reads, with one ungrouped `VERSION` each and
  within `Limits` (RFC 6868 parameter escapes in vCard 4.0 only), written
  with CRLF and 75-octet folding (line breaks of values escaped); text,
  list and compound values. The text helpers of `icalendar` are now
  shared with it.
- `whitetext-core`: CalDAV (RFC 4791) in the `caldav` module and the `caldav`
  feature (passed on by `whitetext`, enables `webdav` and `icalendar`), its
  protocol elements without I/O: `Method::MKCALENDAR`, the `CALDAV:` names, the
  collection and principal properties with typed values, the preconditions (with
  `SupportedFilter`), the `MKCALENDAR`, `calendar-query`, `calendar-multiget`
  and `free-busy-query` bodies with the `calendar-data` a request asks for,
  query `Filter`s whose invalid forms are reported as `valid-filter` apart from
  malformed XML, the calendar data of responses, and `validate_object` for the
  rules of §4.1 (and `VTIMEZONE` `TZID`s of at most 1024 bytes). On calendar
  data: `Filter::matches` evaluates filters (§9.7, the time ranges of §9.9 on
  every recurrence instance, `VTODO` without dates, `VFREEBUSY` periods,
  `VALARM` triggers with repetitions, substring text matches with
  `i;ascii-casemap` and `i;octet`, and `Filter::unsupported_collation` for the
  `supported-collation` precondition), `CalendarDataRequest::shape` returns the
  parts a request asks for (`comp` selection with `novalue`, `expand` into UTC
  instances, `limit-recurrence-set`, `limit-freebusy-set`) and `FreeBusy`
  computes the `VFREEBUSY` of a `free-busy-query` (busy types from `TRANSP` and
  `STATUS`, stored `FREEBUSY` periods, coalesced and clipped, at most 100 000
  kept by default), all within an `EvalBudget` of steps, instances and output
  bytes that charges the bytes read and compared and the output written
  (`EvalError::Exhausted` past it): `EvalBudget::for_report` for a report
  (`PER_OBJECT` for each calendar object, at most `REPORT_MAX`), of which
  each object takes a share capped at `EvalBudget::DEFAULT` with `take` and
  gives back the rest with `restore`, and in which
  `Timezones::from_calendar_metered` reads the zones of each object (their
  bytes and the steps of their `COUNT` rules charged; `from_calendar` is
  not). Time ranges without an end test the recurrence sets whose rules
  have no end, and their alarms, over consecutive growing windows, each
  expanded once, that stop when every component has a passing instance or
  all its instances; other sets are expanded once, and the alarms of a
  recurrence set share one expansion.
- `whitetext-core`: the iCalendar data format (RFC 5545) in the `icalendar`
  module and the `icalendar` feature (passed on by `whitetext`): components
  and properties parsed from content lines (unfolding, also inside UTF-8
  sequences and after bare LF breaks; RFC 6868 parameter escapes; `BEGIN`
  and `END` matched without recursion, within `Limits`) and written with
  CRLF and 75-octet folding; the value types `Date`, `DateTime` (floating,
  UTC, `TZID`), `Duration`, `Period`, `UtcOffset`, text escapes and lists.
  Recurrence rules (`recur`): `RRULE` values parsed strictly (one
  trailing `;` accepted) and written back, and their expansion on the wall
  clock of `DTSTART` with every `BYxxx` part, `BYSETPOS` and `WKST`, within
  a `Budget` of instances and steps. Time zones (`tz`): `VTIMEZONE`
  observances with `RRULE` and `RDATE` onsets, within limits that bound the
  work and memory for any input (observances, one `RRULE` of `DAILY` or
  slower each with at most one onset a day, listed onsets, onsets of one
  observance in a year, steps, with the time spent proportional to the
  steps), UTC offsets at an instant, local times in daylight saving gaps
  and overlaps resolved as RFC 5545 §3.3.5 says, and `Timezones` for
  `TZID` and floating values (`TZID`s of at most 1024 bytes, shared by
  the values of a property and the instances of a recurrence set, and
  looked up once for them); conversions fail with a `TzError` (unknown
  `TZID`, step budget run out, year outside 0 to 9999). Instances
  (`instances`): the instances of a recurring component and its overrides
  that touch a UTC range, edges included, for the caller to apply the
  `VEVENT` (`Instance::overlaps`) or `VTODO` test of RFC 4791 §9.9, with
  `RDATE`, `EXDATE`, `RECURRENCE-ID` (and `RANGE=THISANDFUTURE` moves),
  the default durations and whether an end was explicit, within one step
  budget shared by the rules and the time zone work.
- `whitetext-core`: collection synchronization for WebDAV (RFC 6578) in the
  `webdav_sync` module and the `webdav-sync` feature (passed on by
  `whitetext`, enables `webdav`): the `DAV:sync-collection` report body
  (`SyncCollection`, `SyncLevel`, `DAV:limit`), its response with a
  `DAV:sync-token` (`SyncResponse`), the property and condition names, and
  `SyncLog`, a server's bounded record of member changes that answers
  reports and collection tokens.
- `whitetext-core`: the 104 (Upload Resumption Supported) status code of
  draft-ietf-httpbis-resumable-upload-16 and, with the new `resumable-upload`
  feature (passed through by `whitetext`), `resumable_upload`: the
  `Upload-Offset`, `Upload-Complete`, `Upload-Length` and
  `Upload-Draft-Interop-Version` fields, the limits of `Upload-Limit`, the
  `application/partial-upload` media type and the problem types of the draft.
  `resumable_upload::server::Upload` keeps the state of an upload resource
  (creation, offset retrieval, append and cancellation with the draft's
  checks and responses; a new request supersedes the transfer in progress)
  and `resumable_upload::client::ClientUpload` the client's (request
  fields, checks of interim and final responses, and the next step after
  each, with the draft's retry heuristics). With `h1`,
  `whitetext::server::ResumableUploads` wraps a service with upload
  resources kept in memory: it announces them in 104 responses, answers
  offset retrievals, appends and cancellations, and hands the complete
  representation to the wrapped service. `Client::upload` uploads a
  representation optimistically or carefully (`client::UploadOptions`),
  resumes it after interruptions and 409, 413, 429 and 5xx responses, and
  cancels it when it gives up (`ErrorKind::Upload`).
- `whitetext-core`: the new `no-vary-search` feature (passed through by
  `whitetext`) adds `no_vary_search`, the `No-Vary-Search` response field
  (draft-ietf-httpbis-no-vary-search-11): `VariationConfig` read from a
  response or built by an origin, equivalence of URIs modulo the config, and
  simplified queries for indexing a cache. With `h1`, the feature (which
  enables `cache`) makes `client::MemoryCache` serve a stored response with
  the field for URIs equivalent to its own.
- `whitetext-security`: the new `unencoded-digest` feature (passed through by
  `whitetext`) adds `Unencoded-Digest` and `Want-Unencoded-Digest`
  (draft-ietf-httpbis-unencoded-digest-05) to `digest_fields`:
  `IntegrityField` reads any of the three integrity fields or their
  preference fields from a header or trailer section, and `content_codings`,
  `is_unencoded` and `unencoded_digest_is_sensitive` tell which bytes the
  field covers and when it must be left out (`aes128gcm`). With it,
  `whitetext::integrity::Integrity` adds `Content-Digest`, `Repr-Digest` and
  `Unencoded-Digest` to requests and responses (in trailers for streamed
  bodies), answers `Want-*` preferences, and checks received bodies as they
  are read (`ErrorKind::Integrity`).
- `whitetext-core`: the 419 (Purpose Declined) status code of
  draft-ietf-httpbis-pre-denied-01 (`StatusCode::PURPOSE_DECLINED`) and, with
  the new `pre-denied` feature, `pre_denied`: the `Sec-Purpose` request field
  of WHATWG Fetch (`Purpose`, `mark_prefetch`), the 419 response head with
  `Cache-Control: no-store` (`declined`), and `discards_content` for
  recipients. `whitetext` passes the feature through, and with `h1` adds
  `server::DeclinePurpose`, which answers requests whose declared purpose it
  refuses with 419 before its service, while the client discards the content
  of 419 responses.
- CI: the unit tests, with every feature set, also run against musl libc in
  Alpine Linux containers on x86-64, aarch64 and riscv64 (cross-built and
  run under QEMU), with the MSRV and stable (`scripts/ci/alpine.sh`,
  `scripts/ci/test.sh`).
- Release checks: the Rust workflow's packaging check and the release
  preflight also stage, package (and, in the preflight, test) the released
  crates in Alpine Linux on x86-64, aarch64 and riscv64; the preflight
  requires the same archive digests as on glibc.
- Docker end-to-end tests: authentication scenarios (`tests/e2e/security.py`)
  for `http1` and `h2c`. curl and `whitetext-e2e auth-client` request
  `/auth/basic` from nginx and httpd (`Basic`, RFC 7617, for a test user of
  `peer/htpasswd`), and `/auth/basic` and `/auth/bearer` (RFC 6750) from
  `whitetext-e2e auth-server`, each with the right secret (200 and the body)
  and a wrong one (401, and the scheme's challenge for curl). `Digest` (RFC
  7616) runs against httpd's `mod_auth_digest` (`MD5`, `peer/htdigest`) and
  the whitetext server (`SHA-256`), with the whitetext client requiring the
  servers' `rspauth`. `SCRAM-SHA-256` (RFC 7804) and `Mutual` (RFC 8120) run
  between the whitetext client and server, and curl checks their first
  challenge.
- `whitetext-core`: `bhttp::decode` no longer accepts a truncated header
  section, only empty content and trailer sections (RFC 9292 §3.8), and
  refuses `:protocol` outside a `CONNECT` request and an extended
  `CONNECT` without an authority; `encode` refuses the same, and field
  values with surrounding whitespace. `prepare_forwarding` leaves
  `Content-Length` as a single value, refuses several `Host` fields or
  one that differs from the authority (the scheme's default port aside),
  and refuses a 204 with content or `Content-Length` and an interim
  response with `Content-Length`.
- `whitetext`: `server::UdpProxy` checks and uses an IPv4-mapped IPv6
  target as IPv4, refuses loopback and link-local destinations unless
  `allow` says otherwise, gives up resolving a name after 10 seconds
  (`dns_timeout`), relays each direction on its own so that a client slow
  to read does not hold up what it sends (a relay that ends lets a
  payload it is writing complete first), and closes an HTTP/1.1
  connection after a refusal, as `capsule::Accept::read` now does too.
  `UdpTunnel` drops a `DATAGRAM` capsule longer than its `max_value_len`
  that could hold a UDP payload, and still fails on a longer one.
  `Client::open_tunnel` requires `Connection: upgrade` in a 101 response
  and replaces a `Connection` field of the request.
- `whitetext-core`: `connect_udp` templates no longer match an unencoded
  `*`, which only `connect_ip` takes as its wildcard; `connect_ip`
  `parse_packet` refuses bytes after the packet, stops at the Fragment
  header of a later fragment and skips the experimental extension
  headers 253 and 254, and an `ADDRESS_REQUEST` with a Request ID twice
  is malformed.
- `whitetext-core`: `well_known` refuses the names `.` and `..`, and
  `Proxy-Status` refuses members named by an empty String. `whitetext`:
  a `WellKnownRoutes` document answers only at its own URI (404 below
  it); `proxy_status::error_type` maps an unusable local address to
  `proxy_internal_error` and a name that resolves to no address to
  `dns_error`.
- `whitetext-core`: `cdn_loop::count` no longer treats a quote as the
  start of a quoted string, so an unterminated one on another line cannot
  hide this CDN's entry; `Forwarded::push` ignores elements without
  parameters. `whitetext`: with `Incoming::Keep`, the server removes an
  incoming `Forwarded` field that does not parse before adding its
  element.
- `whitetext-core`: `forwarded` drops elements without parameters (`;`
  alone) when parsing and leaves them out when writing, so that every
  `Forwarded` value that parses writes back to one that parses equal
  (found by the new `proxy_fields` fuzz target).
- `whitetext`: with the `bhttp` feature, `bhttp::read_request` and
  `read_response` read a request or response with its body and trailers
  into a binary message (a request without a scheme gets `http`), and
  `into_request` and `into_response` turn decoded ones into messages to
  send, with trailers kept; with `h1`, `Client::send_binary` sends a
  binary request and returns the binary response with its interim
  responses. `whitetext-core` adds `bhttp::remove_connection_fields` and
  `prepare_forwarding` on binary requests (authority from `Host`) and
  responses, which check `Content-Length` against the content (a
  response to `HEAD` or a 304 keeps it without content). Invalid messages
  fail with the new `ErrorKind::BinaryMessage`.
- `whitetext-core`: binary HTTP messages (RFC 9292, `message/bhttp`) in
  the `bhttp` module and the `bhttp` feature (passed on by `whitetext`,
  off by default): `BinaryRequest` and `BinaryResponse` (with interim
  responses, content and trailers) encoded with known or indeterminate
  lengths, and a strict `decode` that refuses invalid field names and
  values, pseudo-fields other than a request's `:protocol`, non-zero
  padding and truncation other than of empty trailing sections.
  Connection-specific fields are left out when encoding.
- `whitetext-core`: proxying IP in HTTP (RFC 9484) in the `connect_ip`
  module and the `connect-ip` feature (needs `capsule` and `uri-template`;
  passed on by `whitetext`, off by default): IP proxy URI `Template`s and
  request `Scope`s with `IpPrefix`es, `check_request` and
  `check_response`, the `ADDRESS_ASSIGN`, `ADDRESS_REQUEST` and
  `ROUTE_ADVERTISEMENT` capsules (`IpCapsule`), `parse_packet` (with the
  IPv6 extension header chain) and `decrement_hop_limit`, and IP packets
  in HTTP Datagrams. The template and request rules it shares with
  `connect_udp` moved to a crate-private module; `connect_udp` keeps its
  API. The Tokio client and server wait for TLS, which RFC 9484 requires.
- `whitetext`: with `h1` and the `connect-udp` feature (which now enables
  `proxy-status`), UDP tunnels (RFC 9298): `Client::connect_udp` opens one
  through a proxy's URI template, `connect_udp::UdpTunnel` carries UDP
  payloads in HTTP Datagrams, and `server::UdpProxy` serves `connect-udp`
  requests as a UDP proxy with destination filtering, an optional idle
  timeout and `Proxy-Status` on failures; `ErrorKind::Datagram`.
- `whitetext-core`: proxying UDP in HTTP (RFC 9298) in the `connect_udp`
  module and the `connect-udp` feature (needs `capsule` and
  `uri-template`; passed on by `whitetext`, off by default): UDP proxy
  URI `Template`s checked against §2, with the default well-known
  template, expansion for a `Target` and matching of a request that finds
  it; `check_request` and `check_response` for the HTTP/1.1 and HTTP/2
  forms; `decode_datagram` and `encode_udp_payload` for HTTP Datagrams.
  `Protocol::CONNECT_UDP` and `Protocol::CONNECT_IP`.
- `whitetext`: with `h1` and the `capsule` feature, tunnels that carry
  capsules (RFC 9297) on Tokio: `capsule::Tunnel` (send, send HTTP
  Datagrams, receive, finish, split) over an HTTP/1.1 connection after 101
  or an `h2c` extended `CONNECT` stream; `capsule::Accept` and
  `capsule::Upgrade` in a server's service; `Client::open_tunnel`, which
  sends no capsule before the response; `ErrorKind::Capsule` and
  `ErrorKind::TunnelRefused`. `server::Upgraded::deliver` also hands
  connections to capsule tunnels.
- `whitetext-core`: the Capsule Protocol and HTTP Datagrams (RFC 9297) in
  the `capsule` module and feature (needs `sf`; passed on by `whitetext`,
  off by default): `capsule::varint` (RFC 9000 §16), `Capsule` and the
  `DATAGRAM` type, a streaming `Decoder` that skips capsules above a
  maximum length without buffering them and reports a truncated data
  stream, `Capsule-Protocol` (`is_signaled`, `header_value`) and the
  message checks of §3.2; `HeaderName::CAPSULE_PROTOCOL`.
- `whitetext`: with `h1` and the `well-known` feature,
  `server::WellKnownRoutes` wraps a service so that well-known URIs (RFC
  8615) are answered by fixed documents (`GET` and `HEAD`, 405 with
  `Allow` otherwise) or handlers of their own, routed by the name at the
  top of the path, and `Client::well_known` fetches a well-known URI of an
  origin.
- `whitetext-core`: well-known URIs (RFC 8615) in the `well_known` module
  and feature (passed on by `whitetext`, off by default): `WellKnown`
  names (`segment-nz`), their paths and URIs for `http`, `https`, `ws` and
  `wss` (RFC 8307), `well_known::split` of a path into the name and the
  rest, and `well_known::PREFIX`.
- `whitetext`: with `h1` and the `cdn-loop` feature (which now enables
  `proxy-status`), `server::DetectCdnLoop` wraps a service so that a
  request whose `CDN-Loop` field already holds the CDN's identifier
  `max_hops` times (once by default) gets 502 with
  `Proxy-Status: <id>; error=proxy_loop_detected`, and the others reach
  the service with the CDN's entry appended (RFC 8586 §2).
- `whitetext-core`: the `CDN-Loop` field (RFC 8586) in the `cdn_loop`
  module and feature (passed on by `whitetext`, off by default): `CdnLoop`
  and `CdnInfo` with host or pseudonym identifiers and parameters,
  `cdn_loop::count`, which counts an identifier leniently so that a
  malformed field cannot hide it, and `cdn_loop::append`;
  `HeaderName::CDN_LOOP`.
- `whitetext`: with `h1` and the `proxy-status` feature,
  `proxy_status::error_type` maps a client error to the proxy error type
  that describes it (RFC 9209 §2.3), and `proxy_status::error_response`
  builds the answer of a gateway that could not forward a request: the
  error type's recommended status and a `Proxy-Status` member with
  `error`, without the error's message.
- `whitetext-core`: the `Proxy-Status` field (RFC 9209) with the
  `next-hop-aliases` parameter (RFC 9532), in the `proxy_status` module and
  feature (needs `sf`; passed on by `whitetext`, off by default):
  `ProxyStatus` lists of `Member`s, typed `error` (`ErrorType`, every
  registered proxy error type with its recommended status), `next-hop`,
  `next-protocol`, `received-status`, `details` and `next-hop-aliases`, raw
  access to other parameters, `proxy_status::append` and trailer promotion
  (`proxy_status::promote`).
- `whitetext`: with `h1` and the `forwarded` feature,
  `server::Builder::forwarded` adds a `Forwarded` element (RFC 7239) to
  every request before the service sees it. `server::Forwarding` sets what
  `for` and `by` disclose of the connection's peer and local addresses
  (`server::Disclose`: nothing, `unknown`, a new obfuscated identifier per
  request, the IP address, or the address and port; `for` is obfuscated by
  default as §5.2 asks), whether `host` and `proto` are added, and whether
  the incoming field is kept or removed (`server::Incoming`).
  `Forwarding::apply` does the same for callers of `serve_connection`.
- `whitetext-core`: the `Cache-Status` field (RFC 9211) in the
  `cache_status` module and feature (which enables `sf`; passed through by
  `whitetext`), and `HeaderName` constants for the fields of RFC 9211, RFC
  9213, RFC 9875 and RFC 7089. `CacheStatus` reads the members, the cache
  closest to the origin first: an `Entry` has its cache's name (a String or a
  Token), `hit`, `fwd` (`Forward`), `fwd-status`, `ttl`, `stored`,
  `collapsed`, `key` and `detail`; members that do not name a cache are
  skipped, parameters of the wrong type ignored and unknown ones kept.
  `Entry::append_to` adds a cache's member as a new field line, after those of
  the caches before it.
- `whitetext`: with the `stale-content` feature, `client::MemoryCache` serves
  a response within its `stale-while-revalidate` (RFC 5861) at once and
  revalidates it in a background task, one at a time for each stored
  response: a `304` refreshes it, a new response replaces it (or removes
  it when it may not be stored), and errors, `5xx` and revalidations that
  take over a minute leave it. A `HEAD` served from a stored `GET`
  revalidates the `GET`. Requests with `Authorization` revalidate in the
  foreground, where an authentication session checks the answer. Stale
  answers to failed revalidations stay within the `stale-if-error` of the
  request, else of the response.
- `whitetext-core`: serving stale responses (RFC 5861) in the `cache` module,
  with the `stale-content` feature (which enables `cache`; passed through by
  `whitetext`). `CacheControl::stale_while_revalidate` and
  `CacheControl::stale_if_error` read the directives.
  `CachePolicy::before_request` answers the new
  `BeforeRequest::StaleWhileRevalidate` for a response that is stale by no
  more than its `stale-while-revalidate`: serve it and revalidate it in the
  background. `CachePolicy::serves_stale_on_error` serves a response only as
  far as the request's `stale-if-error` allows, else the response's (without
  either, as before). RFC 9111 wins where it forbids stale responses
  (`must-revalidate`, `no-cache`, and in a shared cache `proxy-revalidate` and
  `s-maxage`, and the request's `no-cache`, `max-age` and `min-fresh`), and no
  `Warning` field is added, since RFC 9111 obsoleted it.
- `whitetext`: with the `immutable` feature, `client::MemoryCache` answers a
  reload (a request `max-age`) of a fresh `immutable` response (RFC 8246)
  from the cache, and revalidates it on a force reload (request `no-cache`)
  or once it is stale. `http` targets need
  `CacheOptions::immutable_over_http`, as RFC 8246 §3 asks.
- `whitetext-core`: immutable responses (RFC 8246) in the `cache` module,
  with the `immutable` feature (which enables `cache`; passed through by
  `whitetext`). `CachePolicy::before_request` serves a fresh response with
  `Cache-Control: immutable` to a reload (a request `max-age`, such as
  `max-age=0`) instead of revalidating it, while a force reload (request
  `no-cache`) and a `min-fresh` beyond the lifetime still revalidate, and a
  stale response is revalidated as before. `CachePolicy::is_immutable` tells
  whether the directive applies: as RFC 8246 §3 asks, only for `https`
  targets, unless `CacheOptions::immutable_over_http` allows `http` ones, and
  only for content with a known end (a `Content-Length`, a final `chunked`
  coding, or HTTP/2 and HTTP/3 framing).
- The WebSocket client of `whitetext` (feature `ws`) draws its
  `Sec-WebSocket-Key` nonces and masking keys from the operating system
  through `getrandom` (RFC 6455 §10.3), instead of SipHash over a counter;
  `getrandom` becomes an optional dependency of `whitetext`, enabled by
  `ws`. `Client::websocket` refuses invalid `ws` URIs, such as one with a
  fragment, with `ErrorKind::InvalidUri` (§3, §4.1). Over HTTP/1.1, the
  client opens at most one WebSocket connection at a time to each IP
  address and port (§4.1): a handshake waits for the one before it to the
  same address.
- `whitetext_ws::uri`: `WebSocketUri` parses `ws` and `wss` URIs (RFC 6455
  §3), refusing fragments, and gives the host, the port, the resource name,
  the secure flag and the request head of the handshake; `well_known_name`
  and `WebSocketUri::well_known` read and build their well-known URIs (RFC
  8307, RFC 8615).
- `whitetext-core`: the `Forwarded` field (RFC 7239) in the `forwarded`
  module and feature (passed on by `whitetext`, off by default):
  `Forwarded` lists from one or several field lines, `Element`s with the
  `for`, `by`, `host` and `proto` parameters and extensions, `Node`
  identifiers (IP addresses with ports, `unknown`, obfuscated names and
  ports), serialization and `forwarded::append`; `HeaderName::FORWARDED`.
- The project is renamed from hypertxt to whitetext, with its repository
  (`OxiBelt/whitetext`). The crates are `whitetext`, `whitetext-core`,
  `whitetext-h1`, `whitetext-h2`, `whitetext-security`, `whitetext-ws` and the
  unpublished `whitetext-h3`; paths become `whitetext::h1`,
  `whitetext::security` and so on, with the same modules and features. The
  client's default `User-Agent` is `whitetext/<version>`, the WebDAV file
  system's temporary names start with `.~whitetext-`, and Digest nonces
  carry a new key label, so a nonce from an older build does not verify.
- `whitetext`: Mutual authentication (RFC 8120, with the KAM3 algorithms of RFC
  8121) in the Tokio client and server, with `h1` and the `mutual` feature
  (which now turns `auth` on, and takes `zeroize` for the password it holds).
  `client::MutualAuthenticator` runs the exchange through the request's
  `client::AuthSession` (its `respond` answers nothing): a 401-INIT of its
  `client::ProtectionSpace` with `validation=host` and an `auth-scope` that
  covers the origin gets a req-KEX-C1, the 401-KEX-S1 of the realm a req-VFY-C,
  and the response must carry a `vks` in `Authentication-Info` that verifies for
  the session and nonce number, or the request fails with
  `ErrorKind::Authentication` (a `304` revalidation is checked too), as does a
  response other than `401` to a req-KEX-C1. A request sends at most one
  req-KEX-C1 and no second guess of the password: a `401` to a req-VFY-C goes to
  the caller, but for a 401-STALE to a reused session, which gets one new key
  exchange, and a `401` to a reused session that holds only 401-INIT of other
  realms, which keeps the session and is answered once as a request without
  credentials would be. Verified sessions are kept (for the server's `time`, at
  most 8, one per server and realm) behind a lock and reused: a request whose
  path the 401-KEX-S1's `path` covers, or that the session authenticated before,
  goes out with a req-VFY-C and the next nonce number, in one round trip, and a
  401-INIT of the realm to a request without credentials gets the session's
  req-VFY-C. `http` origins are answered only with `allow_insecure_http`: the
  password is not exposed, but nothing protects the messages that Mutual
  authenticates. `server::RequireMutual` drives a `mutual::Server` for one realm
  at one `mutual::Target` with `validation=host`: 401-INIT, then 401-KEX-S1 with
  a session kept in a bounded in-memory store
  (`server::DEFAULT_MAX_MUTUAL_SESSIONS`, 4096, and the configuration's `time`,
  at least 60 s, by default; when it is full, the oldest session still in its
  key exchange makes room, and the oldest verified one only when there is none,
  so that replayed or unauthenticated key exchanges push out a verified session
  only when every session held is verified), then the service's response with
  `vks` once `vkc` verified; 401-STALE for an unknown or expired session and a
  repeated or out-of-window `nc`, 401-INIT with `auth-failed` for a wrong
  verifier, the same for unknown users through the module's fake sessions, and
  `400` for malformed credentials. A `path` with a control character, or that
  clients would refuse, is refused when the wrapper is built
  (`mutual::Server::new` now checks it). The caller's synchronous lookup gives
  the stored credentials at the key exchange and the identity at each verified
  request. `whitetext-security`: `mutual::ClientSession::target` and
  `mutual::ClientSession::covers`, which tells whether the `path` of the
  401-KEX-S1 covers a request path; a string parameter that a quoted string
  cannot hold (a control character, read in the RFC 8187 syntax) is written in
  the RFC 8187 syntax, so that every Mutual message read can be written again
  (it failed with `mutual::Error::Malformed` before, found by `sec_mutual`).
- `whitetext`: SCRAM authentication (RFC 7804, SCRAM-SHA-256 of RFC 7677
  over the messages of RFC 5802) in the Tokio client and server, with `h1` and
  the `scram` feature (which now turns `auth` on, and takes `zeroize` for the
  password and secret it holds). `client::ScramAuthenticator` runs the two round
  trips of an exchange through the request's `client::AuthSession` (its
  `respond` answers nothing): a `SCRAM-SHA-256` challenge of its
  `client::ProtectionSpace` gets the client-first-message (with the challenge's
  `realm`), the challenge with `sid` and the server-first-message gets the
  client-final-message (iteration counts bounded by `scram::Limits`), and the
  response must carry the server-final-message in `Authentication-Info` with a
  valid signature, or the request fails with `ErrorKind::Authentication`, with
  no opt-out (a `304` revalidation is checked too), as does a response other
  than `401` to the client-first-message; a response to a request that the
  server never challenged is not authenticated. `SCRAM-SHA-1` is answered only
  with `allow_sha1`, and never when a `SCRAM-SHA-256` challenge is present;
  `http` origins only with `allow_insecure_http`; `ScramAuthenticator::new`
  refuses names and passwords that the PRECIS profiles refuse.
  `server::RequireScram` answers the client-first-message with a session kept in
  a bounded in-memory store (`server::DEFAULT_MAX_SESSIONS`, 4096, and 60 s by
  default; the oldest session makes room when it is full, and each `sid` is used
  once; client-first-messages are limited to `server::MAX_CLIENT_FIRST_LEN`, 512
  octets), looks the user up once per exchange (by a case-mapped name with
  `username_case_mapped`), answers unknown users, and credentials of the wrong
  mechanism, with made-up credentials derived from the same name so that they
  get the same answers as a wrong password, and adds `Authentication-Info` to
  verified responses. Reauthentication (RFC 7804 §5.1) is not implemented.
  `whitetext-security`: `scram::StoredCredentials::fake` makes those credentials
  (a salt from an HMAC of the name under a server secret of at least
  `scram::MIN_SECRET_LEN` octets, random keys).
- `whitetext`: authentication over several round trips in the client.
  `client::Authenticator` gets a `session` method (by default `None`, which
  keeps the one answer of `respond`) that returns a
  `client::AuthSession` for each request: it may send credentials before
  any challenge (`initial`), answers each `401` (`respond`) and checks the
  response that the client returns (`finish`, given as
  `client::Completed`, which says whether the cache answered and gives the
  `304` with which the server confirmed a stored response; the cache
  stores a response, or takes the fields of such a `304`, only once the
  session accepts it). A refused
  response fails the request with the new `ErrorKind::Authentication`.
  The client sends a request again at most `client::MAX_ROUNDS` (4) times,
  only while its body is in memory. `client::DigestAuthenticator` now
  uses a session: it checks `rspauth` in `Authentication-Info` (a wrong
  proof fails the request; a missing one only with
  `require_server_proof`, which then also refuses its `nextnonce`; a
  `304` revalidation is checked too), takes `nextnonce`, answers a stale
  nonce within the request but not a refusal of its credentials, and with
  `preemptive` sends credentials before any challenge to a request in the
  challenge's `domain` once the server accepted the realm's credentials.
  `whitetext-security`: `digest_auth::ResponseCheck::verify` checks
  `Authentication-Info` without a session.
- `whitetext`: Digest access authentication (RFC 7616) in the Tokio client
  and server, with `h1` and the `digest-auth` feature (which now turns
  `auth` on, and takes `zeroize` for the passwords the authenticator
  holds). `client::DigestAuthenticator` answers the strongest `Digest`
  challenge of its `client::ProtectionSpace` (`MD5` only by opt-in) with
  `qop=auth`, keeps a session per realm so that the same challenge again
  continues its nonce count, renews it on `stale=true`, refuses a
  challenge with a weaker algorithm or without `userhash` than the realm's
  session or, for a realm without one, than the strongest the
  authenticator has used (`reset` forgets both), checks the user name and
  password against the PRECIS profiles when it is built (so
  `DigestAuthenticator::new` refuses an empty password and a user name
  whose space-separated parts fail UsernameCasePreserved, even for
  servers that do not send `charset=UTF-8`), and sends
  nothing to an `http` origin without `allow_insecure_http`.
  `server::RequireDigest` issues challenges on stateless `NonceKey`
  nonces, verifies credentials against a password or `H(A1)` from the
  caller's lookup, refuses replayed nonce counts with a bounded in-memory
  store, answers expired nonces with `stale=true`, and adds
  `Authentication-Info` with `rspauth` to verified responses. The store
  also records requests refused for the nonce's age or for a nonce
  further in the future than the clock skew; when it is full, the nonce
  issued first makes way for one of the same second or later, and every
  nonce issued no later than one it forgot (or refused as stale) is
  answered as stale, so a recorded request is never accepted again,
  whatever the clock does. Only a request on a nonce further ahead of
  the clock than both the skew and the lifetime is refused without being
  recorded. As the client answers one `401` per request, a stale answer
  fails its request: a client that sustains more than `max_nonces`
  verified requests per issue second can make other clients' requests
  fail, so `max_nonces` is sized to the peak of verified requests per
  second. `whitetext-security` adds `DigestServer::realm`,
  `NonceKey::clock_skew` and `NonceKey::check_issued`, which gives the
  issue time of every nonce of the key, those from further in the future
  than the clock skew included.
- `whitetext`: `Basic` (RFC 7617) and `Bearer` (RFC 6750) authentication in
  the Tokio client and server, with `h1` and the `basic` and `bearer`
  features (which now turn `auth` on). The client gets
  `client::BasicAuthenticator` and `client::BearerAuthenticator`, which
  answer `401` challenges only for their `client::ProtectionSpace` (an
  origin and, optionally, a realm), apply the PRECIS profiles under
  `charset="UTF-8"`, and send nothing to an `http` origin without
  `allow_insecure_http`; the server gets `server::RequireBasic` and
  `server::RequireBearer`, which wrap a `server::AuthenticatedService`,
  pass it the identity that the caller's async check returns, and answer
  refused requests with the scheme's challenge: `401` for `Basic`
  whatever was wrong, and `401`, `400` or `403` with the error code of
  RFC 6750 §3.1 for `Bearer`, whose token is read from `Authorization`
  and, by opt-in only, from a bounded form body (read only for requests
  without a `Bearer` `Authorization`) or the URI query (with
  `Cache-Control: private`). The passwords of `Basic` are cleared when
  dropped, which adds `zeroize` as a dependency of `whitetext` with
  `basic`.
- Fuzzing: the `security` topic, with the fuzz project depending on
  `whitetext-security` with every mechanism feature, and its targets
  `sec_precis` (the PRECIS profiles of RFC 8265), `sec_ece` (the
  `aes128gcm` content coding of RFC 8188, decoding untrusted bodies and
  round trips with truncated and corrupted records), `sec_digest_fields`
  (the Digest Fields of RFC 9530: field round trips, digests whole and in
  pieces, verification against changed data and digests),
  `sec_signatures` (HTTP Message Signatures of RFC 9421: the signature
  fields and bases, and HMAC-SHA256 and Ed25519 round trips against a
  fuzzed policy, clock and tampered messages), `sec_basic_bearer`
  (`Basic` credentials and challenges of RFC 7617, and `Bearer` tokens,
  token sources and challenges of RFC 6750 as updated by RFC 9700),
  `sec_digest_auth` (Digest access authentication of RFC 7616:
  challenges, credentials and nonces from untrusted bytes, and
  client-server exchanges with changed parameters, wrong passwords,
  replays, `Authentication-Info` and downgrades), `sec_scram` (SCRAM of
  RFC 7804: its fields and messages, and exchanges with right and wrong
  passwords and tampered messages), `sec_hoba` (HOBA of RFC 7486: its
  fields, origin normalization, and signed results that verify once
  without `max-age` and again until expiry with it, and fail with
  tampered fields), `sec_mutual` (Mutual authentication of RFC 8120 with
  KAM3 of RFC 8121: its messages, scopes and received key shares) and
  `sec_mutual_exchange` (Mutual authentication: the nonce window of a
  session, and exchanges with tampered values).
- `whitetext-security`: Mutual authentication (RFC 8120) in the `mutual`
  module (feature `mutual`), with the KAM3 algorithms of RFC 8121
  (`iso-kam3-dl-2048-sha256`, `iso-kam3-dl-4096-sha512`,
  `iso-kam3-ec-p256-sha256`, `iso-kam3-ec-p521-sha512`): the 401-INIT,
  401-STALE, req-KEX-C1, 401-KEX-S1, req-VFY-C and 200-VFY-S messages and
  `Optional-WWW-Authenticate` (RFC 8053) with strict parsing of every
  value type and bounds, RFC 8187 extended parameters, PRECIS usernames
  and passwords (RFC 8265), client and server state machines, server
  credentials stored as `J(pi)`, fake sessions for unknown users, a
  bounded nonce number window, constant-time verifier checks, and the
  `host` validation method; `tls-server-end-point` and `tls-unique` take
  caller-given channel binding data until the TLS integration. The crypto
  provider gains a table of KAM3 groups (`crypto::pake::KamGroup`) whose
  RustCrypto implementation checks every received element (range and
  subgroup of the MODP groups, curve points) and refuses identity
  results; it adds the `p521` and `crypto-bigint` dependencies.
- `whitetext-security`: Digest access authentication (RFC 7616) in the
  `digest_auth` module (feature `digest-auth`): `MD5`, `SHA-256`,
  `SHA-512-256` and their `-sess` variants through the crypto provider,
  `qop` `auth` and `auth-int` (with an incremental entity digest),
  `userhash`, `username*` (RFC 8187), the PRECIS profiles under
  `charset=UTF-8`, `stale`, `opaque` and `domain`. The client picks the
  strongest challenge, refuses a new challenge in the session with a
  weaker algorithm, without the `userhash` it had or without the
  `auth-int` it used, keeps the nonce count, checks the `rspauth` of
  `Authentication-Info` in constant time, and takes its `nextnonce` only
  after a successful check;
  the server builds challenges, verifies credentials against a password
  or a stored `H(A1)` with the same work for unknown users and a caller
  hook for nonce freshness and replays, builds `Authentication-Info`, and
  offers stateless HMAC-SHA-256 nonces with a timestamp and a small
  clock-skew allowance. Parameter counts and sizes are bounded.
- `whitetext-security`: the `Basic` authentication scheme (RFC 7617) in
  the `basic` module (feature `basic`): challenges with `realm` and
  `charset="UTF-8"`, client credentials with the PRECIS
  UsernameCasePreserved and OpaqueString profiles (RFC 8265) under
  `charset="UTF-8"`, and strict decoding of received credentials, bounded
  to 4096 octets by default, with a constant-time password comparison.
- `whitetext-security`: `Bearer` tokens (RFC 6750 as updated by RFC 9700)
  in the `bearer` module (feature `bearer`): `b64token` checks,
  `Authorization: Bearer` credentials, the `access_token` of form bodies
  (refused with a body that is not ASCII or with `GET`, `HEAD`, `DELETE`,
  `TRACE` or `CONNECT`, whose content has no defined semantics, RFC 6750
  §2.2),
  the URI query only by an explicit server opt-in (clients must not send
  it, RFC 9700 §4.3.2), one method per request, and `WWW-Authenticate`
  challenges with `realm`, `scope`, `error`, `error_description` and
  `error_uri` and the status code of each error.
- `whitetext-security`: HTTP Origin-Bound Authentication (RFC 7486) in the
  `hoba` module (feature `hoba`): the `challenge`, `max-age` and `realm`
  parameters of the challenge, the to-be-signed blob of RFC 7486 §2, the
  `kid.challenge.nonce.sig` client result in the `result` parameter,
  signing with a client key and verification against the registered key,
  the server's origin (normalized as RFC 6454 serializes origins, with
  IPv6 literals in the form of RFC 5952) and the challenge's age
  (RSA-SHA256 and RSA-SHA1 through the provider), challenges that a
  server issues into a state that is not `Clone`, with a consuming
  verification of the issued challenge that spends a `max-age=0`
  challenge and bounds its life by a server-chosen lifetime, the
  `Hobareg` field and the fresh challenge body, with bounds on every
  field. Registration, logout and HOBA-js are
  left to applications.
- `whitetext-security`: SCRAM authentication (RFC 7804) in the `scram`
  module (feature `scram`): SCRAM-SHA-256 and the legacy SCRAM-SHA-1,
  client and server state machines over the messages of RFC 5802
  without channel binding (a GS2 header other than `n` is refused, as
  RFC 7804 §5 requires), a check of the mechanism and `sid` of
  credentials that does not spend the server's session, stored
  credentials derived from a password,
  the `realm`, `sid`, `data`, `sr`, `ttl` and `stale` parameters of
  `WWW-Authenticate`, `Authorization` and `Authentication-Info`, PRECIS
  profiles for usernames and passwords (RFC 8265), constant-time
  checks, and bounds on message sizes and iteration counts.
- `whitetext-core`: the `Sunset` field (RFC 8594) in the `sunset` module,
  behind the `sunset` feature (on by default in `whitetext`): an HTTP-date
  read in any of its formats and written as an IMF-fixdate, compared with
  the current time and, with `deprecation`, a `Deprecation` date; and
  `HeaderName::SUNSET`.
- Docker end-to-end tests: header-field scenarios (`GET /fields`) in both
  directions for HTTP/1.1 and `h2c`; `whitetext-e2e` parses the `Link`,
  `Link-Template`, `Content-Disposition`, `Accept-CH`, `Deprecation` and
  `Sunset` fields that nginx and Apache httpd send and sends them to curl.
- `whitetext-core`: API catalogs (RFC 9727) in the `api_catalog` module,
  behind the `api-catalog` feature (on by default in `whitetext`): the
  well-known path, profile, catalog documents and `api-catalog` links.
- Docker end-to-end tests: WebDAV and Early Hints scenarios. curl and the
  whitetext WebDAV client run the same requests (collections, files,
  properties, `COPY`, `MOVE` and locks) against nginx's WebDAV module,
  Apache httpd's mod_dav and the whitetext file system server; curl and the
  whitetext client read 103 (Early Hints) from the whitetext server and,
  on HTTP/2, from httpd. The
  httpd suite moves to the Debian httpd image, whose APR has the DBM
  driver that mod_dav_fs needs for dead properties.
- `whitetext-core`: the `tcn` feature (passed on by `whitetext`) with
  `tcn`, transparent content negotiation (RFC 2295): `Negotiate`, `TCN`
  and `Variant-Vary`, structured entity tags, list and choice responses,
  506 (Variant Also Negotiates) for a variant that negotiates too, and
  feature negotiation: feature sets, predicates, features attributes and
  `Accept-Features`; and `Alternates` with its variant descriptions.
- `whitetext-core`: the `delta` feature (passed on by `whitetext`) with
  `delta`, the negotiation of delta encoding (RFC 3229): `A-IM`, `IM`,
  `Delta-Base`, delta requests and the 226 (IM Used) and 406 heads,
  without the delta and compression formats.
- `whitetext-core`: the `patch` feature (passed on by `whitetext`) with
  `patch::AcceptPatch`, the `Accept-Patch` field of RFC 5789 and its 415
  answer; the `early-data` feature with `early_data`, the `Early-Data`
  field and 425 (Too Early) of RFC 8470, and `server::RejectEarlyData` in
  `whitetext`; and `legal`, 451 answers with a `blocked-by` link (RFC
  7725).
- `whitetext` (`webdav`): `webdav::FileSystem` supports locking (RFC
  4918 class 2): `LOCK` and `UNLOCK`, lock tokens in `If`, 423 for writes
  without the tokens of the locks they change, `DAV:lockdiscovery` and
  `DAV:supportedlock`, with limits on the lock count and timeout.
- `whitetext` (`webdav`): `webdav::FileSystem`, a class 1 WebDAV server
  `Service` over a directory (`GET`, `HEAD`, `PUT`, `DELETE`, `MKCOL`,
  `COPY`, `MOVE`, `PROPFIND`, `PROPPATCH` with in-memory dead properties
  and `If` entity tags) that keeps requests under its root, refuses
  symbolic links and bounds request, upload, listing and property sizes.
- `whitetext` (`webdav`): `webdav::DavClient`, the WebDAV methods of RFC
  4918 and RFC 5842 on `Client` (`OPTIONS` compliance classes,
  `PROPFIND`, `PROPPATCH`, `MKCOL`, `DELETE`, `COPY`, `MOVE`, `LOCK` and
  refresh, `UNLOCK`, `BIND`, `UNBIND`, `REBIND`), with `DAV:error`
  conditions and 207 answers as errors and a response body size limit.
  `whitetext-core` adds `webdav::Resource`, the common properties of a
  resource read from a `PROPFIND` answer.
- `whitetext-core` (`webdav`): `LockTable`, the write locks of a WebDAV
  server without I/O or clock: conflicts between exclusive and shared
  locks of depth 0 and infinity, refresh, `UNLOCK`, expiry, the locks
  covering a resource, the lock tokens a write must submit (one for each
  locked resource it changes), and the creator of each lock (RFC 4918
  §6, §7, §9.10, §9.11); `urn_uuid` makes lock tokens from random bytes.
- `whitetext-core` (`webdav`): the WebDAV header fields: `If` (RFC 4918
  §10.4) with its evaluation against the caller's resource state and
  the state tokens it submits, `DAV` compliance classes, `Destination`
  and `Lock-Token`, and the `Simple-ref` and `Coded-URL` forms they use.
- `whitetext-core` (`webdav`): the WebDAV request and response bodies of
  RFC 4918 and RFC 5842 (`PropFind`, `PropPatch`, `MultiStatus`,
  `LockInfo`, `LockDiscovery`, `SupportedLock`, `Condition`, `Bind` and
  the binding properties) and the `Depth`, `Timeout` and `Overwrite`
  values.
- `whitetext-core`: the `webdav` feature (passed on by `whitetext`) and
  `webdav::xml`, the XML reader and writer of WebDAV bodies: namespaces
  resolved to expanded names, no document type declarations or entities
  beyond the predefined ones, UTF-8 only, bounded depth and counts, and
  no recursion.
- `whitetext`: interim responses in the high-level API, in HTTP/1.1 and
  `h2c`: a service sends 103 (Early Hints, RFC 8297) and other 1xx
  responses before its final response through `server::Informational`,
  and `Client::request_with_informational` passes the interim responses
  it receives to a callback. New error kind `ErrorKind::Informational`.
- `whitetext-core`: the WebDAV methods (RFC 4918) and binding methods
  (RFC 5842) as `Method` constants, safe and idempotent as the IANA method
  registry records them; the status codes 207, 208, 226, 423, 424, 425,
  451, 506, 507, 508 and 511 (RFC 4918, 5842, 3229, 8470, 7725, 2295 and
  6585); and the field names of PATCH, Early-Data, WebDAV, delta encoding
  and transparent content negotiation. 102 (Processing) gets no constant,
  since RFC 4918 removed it. The HTTP/1.1 client now sends the idempotent
  WebDAV methods again, once, when a pooled connection turns out to be
  closed, as it does for `PUT` and `DELETE`; a repeated `COPY` or `MOVE`
  may then report a different status, such as 404 when the first attempt
  had moved the source.
- `whitetext-h1`: HTTP/1.1 conformance fixes (RFC 9112, RFC 9110):
  - a request whose last transfer coding is not `chunked` gets `400`, not
    `501`;
  - a response whose last coding is not `chunked` is read until the
    connection closes;
  - a request line longer than the head limit gets `414`, with the new
    `ErrorKind::RequestLineTooLong`;
  - obsolete line folding in responses is replaced with SP instead of
    being refused;
  - `HTTP/1.x` with a higher minor version is read as HTTP/1.1;
  - a `101` needs `Upgrade`;
  - a bodiless response to an HTTP/1.0 request cannot carry
    `Transfer-Encoding`;
  - the response to an unparseable request is close-delimited, and
    cannot use `Transfer-Encoding`.
- Docker E2E: HTTP semantics and caching scenarios (`tests/e2e/semantics.py`)
  for HTTP/1.1 and h2c: the whitetext client's conditional requests, ranges,
  redirects and cache against nginx, httpd and whitetext, and curl against
  the whitetext server for preconditions, ranges, redirects, negotiation and
  HTTP/1.0.
- `whitetext-h2`: HTTP/2 conformance fixes (RFC 9113):
  - split `cookie` fields are joined into one with `; ` (§8.2.3);
  - fields that `connection` names are not sent (§8.2.2);
  - `http` and `https` requests without `:authority` or `host` are
    malformed, and cannot be sent (§8.3.1);
  - content that does not match the `content-length` sent cannot be sent,
    reported as the new `SendError::ContentLength` (§8.1.1);
  - `HEADERS` on a lower peer stream identifier that is not among the
    recently closed streams is a `PROTOCOL_ERROR` (§5.1.1);
  - streams the peer makes this endpoint reset before it answered count
    against `max_cancelled_streams` ("MadeYouReset", CVE-2025-8671).
- `whitetext`: the HTTP/2 server answers `500` when a response's
  `content-length` differs from its body's known length, and a closing
  HTTP/2 server connection reads what the client still sends for up to a
  second.
- `whitetext`: the server dates its error responses, and after a peer
  error it reads what the client still sends (for up to 2 s, when a head
  timeout is set) before closing, so that the error response is not lost
  to a reset. The client cache does not store transfer-coded bodies.
- `whitetext-core`: HTTP caching of RFC 9111 (`cache`, feature `cache`):
  `Cache-Control` directives, `delta-seconds`, `Age`, case-insensitive
  dates, and `CachePolicy`, which decides whether a response is
  storable, its freshness lifetime and age, how a later request may use
  it (with `Vary` and the request directives), its revalidation request
  and its update from a `304`; `CacheKey` (with an optional request
  content digest) and `invalidated` for unsafe methods.
- `whitetext`: the `cache` feature, passing the policy through, and a
  private client cache: `client::Builder::cache` with an in-memory
  `client::MemoryCache` for `GET` and `HEAD` (size limit, least
  recently used eviction, revalidation, stale responses on errors,
  invalidation by unsafe methods), and for `QUERY` when
  `CacheOptions::method` allows it, keyed on the request content held in
  memory and its `Content-*` fields (RFC 10008 §2.7).
- `whitetext-core`: content negotiation of RFC 9110 §12 (`negotiation`,
  feature `negotiation`): `Accept` media ranges with specificity,
  `Accept-Charset`, `Accept-Encoding` (with the implicit `identity`) and
  `Accept-Language` (RFC 4647 basic filtering), each giving qualities and
  the best of a server's alternatives, and `add_vary`.
- `whitetext`: the `negotiation` feature, with `server::choose_media_type`
  answering `406`.
- `whitetext-core`: range requests of RFC 9110 §14 (`range`, feature
  `range`): `Range` in the `bytes` unit resolved against a length (with
  overlapping and touching ranges merged in request order),
  `Content-Range`, and `multipart/byteranges` parts with a checked
  `Boundary`.
- `whitetext`: the `range` feature, with `server::respond_with_ranges`
  answering `206` and `416` for a representation held in memory.
- `whitetext-core`: conditional requests of RFC 9110 §13 (`conditional`,
  feature `conditional`): preconditions read from the request fields and
  evaluated in the order of §13.2.2, `If-Range`, and the head of a `304`.
- `whitetext`: the `conditional` feature, with
  `server::check_preconditions` answering `304` and `412`.
- `whitetext-core`: redirects of RFC 9110 §15.4 (`redirect`, feature
  `redirect`): the next target, method and content of a `301`, `302`,
  `303`, `307` or `308`, and the fields to drop across origins.
- `whitetext`: the `redirect` feature, with
  `client::Builder::follow_redirects` (off by default) and
  `client::RedirectPolicy` for refusing redirects or changing the next
  request. A body held in memory is shared, not copied, when the client
  keeps it for sending again.
- `whitetext-core`: the Web origin concept of RFC 6454 (`origin`, feature
  `origin`): origins of URI references, same-origin comparison, the ASCII
  serialization and the `Origin` field (`HeaderName::ORIGIN`). The
  `whitetext` feature `origin` passes it through. A fuzz target
  (`iri_origin`) covers IRIs and origins.
- `whitetext-core`: Internationalized Resource Identifiers of RFC 3987
  (`iri`, feature `iri`): IRI references with the `ucschar` and
  `iprivate` rules and without bidirectional formatting characters, their
  mapping to URIs (§3.1), the conversion of URIs back to IRIs (§3.2),
  resolution and comparison through normalized URIs. The `whitetext`
  feature `iri` passes it through.
- `whitetext-core`: URI references of RFC 3986 (`uri::Reference`): strict
  parsing with user information and fragments, resolution against a base
  (§5.2), syntax- and scheme-based normalization (§6.2.2, §6.2.3) and
  conversion to and from request targets; host kinds (`uri::Host`); and
  percent-encoding with component sets (`uri::percent`).
- `whitetext-core`: the authentication framework of RFC 9110 §11 (`auth`,
  feature `auth`): challenges, credentials, `token68` and authentication
  parameters, with secrets kept out of `Debug`.
- `whitetext`: the `auth` feature, with `client::Authenticator` (given
  the request, the `401` head and its challenges) for sending a request
  again with credentials.
- `whitetext`: incremental delivery (RFC 10036) in the high-level API. The
  client and server docs state that bodies are never buffered whole, so a
  request and its response marked `Incremental: ?1` carry content in both
  directions at once; integration tests check it over HTTP/1.1 and h2c,
  and the Docker end-to-end matrix runs an incremental `POST` from curl
  and from whitetext to the whitetext server, whose echo of the first piece
  the whitetext client waits for before sending the second.
- `whitetext-core`: incremental forwarding (RFC 10036) in the
  `incremental` module and feature (needs `sf`; on by default in
  `whitetext`, re-exported as `whitetext::incremental`): reading and writing
  the `Incremental` field (only a Boolean counts, parameters are ignored),
  and the 501 and 429 refusals of RFC 10036 §4 with their `Proxy-Status`
  field; `HeaderName::INCREMENTAL` and `HeaderName::PROXY_STATUS`.
- `whitetext`: QUERY (RFC 10008) in the high-level API. `Client::query`
  sends a QUERY request with its required `Content-Type`, and, when the
  content is held in memory, retries it on a stale pooled connection like
  any idempotent request; with the
  `query` feature, `server::query::check` and `server::query::refusal`
  answer a QUERY request that fails the checks of RFC 10008 §2.1 with 400
  or 415 and `Accept-Query`. The Docker end-to-end matrix sends QUERY from
  curl and from whitetext to the whitetext server over HTTP/1.1 and h2c.
- `whitetext-core`: the QUERY method (RFC 10008). `Method::QUERY`, safe
  and idempotent, in every build; the `query` module and feature (needs
  `sf`; on by default in `whitetext`, re-exported as `whitetext::query`)
  with the `Accept-Query` field (`AcceptQuery`, `MediaRange`, matched
  against the shared `media_type::MediaType`), the request checks of RFC
  10008 §2.1 (`check_request`: 400 without a valid `Content-Type` or with
  a media range such as `text/*`, 415 outside `Accept-Query`; quoted
  parameter values may hold obs-text, as RFC 9110 §5.6.4 allows) and
  `redirect_method` (§2.5); `HeaderName::ACCEPT_QUERY`.
- `whitetext-h1`: optimistic protocol transitions (RFC 9931). A server
  response that refuses `CONNECT` closes the connection without reading
  the requests after it, whatever the request's `Connection` options;
  `CONNECT` requests with `Transfer-Encoding` or a non-zero
  `Content-Length` are refused with 400 (RFC 9110 §9.3.6); a
  client refuses `CONNECT` requests with content and does not keep the
  connection after a refused `CONNECT`; a request line whose method
  bytes cannot form a token, such as a TLS record sent before a refused
  `Upgrade`, fails at once instead of waiting for the end of a head.
- `whitetext`: the high-level client refuses a `CONNECT` request with a
  body before connecting and documents that it takes no protocol switch,
  so it never sends data optimistically (RFC 9931); integration tests
  cover the high-level server against the RFC 9931 smuggling example.
- `whitetext-core`: link sets (RFC 9264) in the `linkset` module, behind the
  `linkset` feature (on by default in `whitetext`): `application/linkset`
  and `application/linkset+json`, read into and written from `Link`s.
- `whitetext-core`: Problem Details for HTTP APIs (RFC 9457) in the
  `problem_details` module, behind the `problem-details` feature (on by
  default in `whitetext`): reading and writing `application/problem+json`.
- `whitetext-core`: JSON (RFC 8259) in the `json` module, behind the `json`
  feature (on by default in `whitetext`): a strict parser with the I-JSON
  rules (RFC 7493) and a nesting limit, and a compact serializer.
- `whitetext-core`: the `Deprecation` field (RFC 9745) in the `deprecation`
  module, behind the `deprecation` feature (on by default in `whitetext`),
  with a check against a `Sunset` date, and `HeaderName::DEPRECATION`.
- `whitetext-core`: HTTP Client Hints (RFC 8942) in the `client_hints`
  module, behind the `client-hints` feature (on by default in
  `whitetext`): the `Accept-CH` field and `HeaderName::ACCEPT_CH`.
- `whitetext-core`: the `Link-Template` field (RFC 9652) in the
  `link_template` module, behind the `link-template` feature (on by
  default in `whitetext`): parsing, building and expansion into `Link`s,
  and `HeaderName::LINK_TEMPLATE`.
- `whitetext-core`: URI Templates (RFC 6570, levels 1 to 4) in the
  `uri_template` module, behind the `uri-template` feature (on by default
  in `whitetext`), tested against the uritemplate-test suite.
- `whitetext-core`: Web Linking (RFC 8288, which obsoletes RFC 5988) in the
  `link` module, behind the `link` feature (on by default in `whitetext`):
  the `Link` field parsed as RFC 8288 Appendix B describes, with `title*`
  and other extended attributes decoded, a builder, constants for common
  relation types, and `HeaderName::LINK`.
- `whitetext-core`: the `Content-Disposition` field (RFC 6266) in the
  `content_disposition` module, behind the `content-disposition` feature
  (on by default in `whitetext`): parsing with `filename*` preferred over
  `filename`, a sanitized file name, and building with a UTF-8
  `filename*` and an ASCII fallback; `HeaderName::CONTENT_DISPOSITION`.
- `whitetext-core`: extended parameter values (RFC 8187) in the
  `ext_value` module, behind the `ext-value` feature (on by default in
  `whitetext`): decoding of UTF-8 and ISO-8859-1 values with their language
  tag, and UTF-8 encoding.
- `whitetext-core`: Structured Field Values for HTTP (RFC 9651) in the
  `sf` module, behind the `sf` feature (on by default in `whitetext`, which
  re-exports it as `whitetext::sf`): parsing of Items, Lists and
  Dictionaries, also from several field lines, and canonical
  serialization, tested against the HTTP working group's
  structured-field-tests.
- `whitetext-core`: HTTP dates (`date::HttpDate`) in the three formats of
  RFC 9110 §5.6.7 with two-digit years read relative to a given time,
  `Retry-After` values, media types (`media_type::MediaType`) and entity
  tags with their strong and weak comparisons (`etag::EntityTag`).
- `whitetext`: `clock` converts between `HttpDate` and `SystemTime`; the
  server's `Date` field uses it.
- `whitetext-core`: the common field value syntax of RFC 9110 §5.6
  (`field`): comma-separated lists, tokens, quoted strings, comments,
  parameters and weights; and the field names of RFC 9110 and RFC 9111 as
  `HeaderName` constants.
- `whitetext-core`: the RFC 4648 data encodings (`encoding`): base64,
  base64url, base32, base32hex and base16, with and without padding, and
  strict canonical decoding.
- `whitetext-security`: HTTP Message Signatures (RFC 9421) in the
  `signatures` module (feature `signatures`): derived and field component
  values (`sf`, `key`, `bs`, `tr`, `req`), signature bases,
  `Signature-Input`, `Signature` and `Accept-Signature`, signing with the
  provider's algorithms or HMAC-SHA256, and verification against a policy
  (required components, algorithms, age and expiry against a time the
  caller gives, tag) with bounds on labels, components and base size.
- `whitetext-security`: digital signatures in the crypto provider: the
  `SignatureScheme` table of `CryptoProvider` (RSASSA-PSS with SHA-512,
  RSASSA-PKCS1-v1_5 with SHA-256 and SHA-1, ECDSA P-256 and P-384 with
  fixed-length `r || s` signatures, Ed25519), with keys loaded from
  PKCS #8, PKCS #1, SEC 1, SPKI and raw encodings, and the RustCrypto
  implementation on `rsa`, `p256`, `p384` and `ed25519-dalek`.
- `whitetext-security`: Digest Fields (RFC 9530) in the `digest_fields`
  module, behind the `digest-fields` feature: parsing of `Content-Digest`,
  `Repr-Digest` and their `Want-*` preference fields, incremental
  `sha-256` and `sha-512` digests with the crypto provider, canonical
  field values, constant-time verification and the choice of algorithm
  from a preference field. The deprecated algorithms of the registry are
  recognized but never computed nor accepted.
- `whitetext-security`: a new sans-I/O crate for the HTTP security
  mechanisms, re-exported as `whitetext::security` with the `security`
  feature. Its `crypto` module holds the `CryptoProvider` interface
  (hashes, AES-128-GCM, random numbers), HMAC, HKDF, PBKDF2 and
  constant-time comparison, and the RustCrypto provider (feature
  `rustcrypto`, on by default).
- `whitetext-security`: the `precis` module (feature `precis`), with the
  PRECIS username and password profiles of RFC 8265
  (`UsernameCaseMapped`, `UsernameCasePreserved`, `OpaqueString`) over
  the string classes of RFC 8264, on Unicode 18.0 tables generated by
  `scripts/unicode/generate_tables.py`.
- `whitetext-security`: the `aes128gcm` encrypted content coding (RFC 8188)
  as the sans-I/O `ece` module (feature `ece`): a streaming `Encoder` and
  `Decoder` with key lookup by key ID, `encrypt` and `decrypt`, and a
  record size limit for the decoder (1 MiB by default).
- x86-64 builds of the repository (tests, CI and the Docker end-to-end
  image) target x86-64-v3 as their minimum CPU through
  `.cargo/config.toml`.
- The crates require the x86-64-v3 CPU level on x86-64: `whitetext-core`
  does not compile for x86-64 without its target features, so
  applications build with `-C target-cpu=x86-64-v3`.
- Repository foundation: workspace and crate layout, MSRV 1.100.0, CI,
  Docker end-to-end matrix and crates.io release automation. No library
  functionality yet.
- `whitetext-core`: the shared HTTP types (`Method`, `StatusCode`,
  `Version`, `HeaderName`, `HeaderValue`, `HeaderMap`, `Scheme`,
  `Authority`, `PathAndQuery`, `Uri`, `RequestHead`, `ResponseHead`,
  `Request` and `Response`), re-exported at the root of `whitetext`.
- `whitetext-h1`: HTTP/1.1 message syntax without I/O: request and response
  heads, trailer sections, body framing that refuses ambiguous
  `Content-Length` and `Transfer-Encoding` combinations, the chunked
  transfer coding and limits on peer-controlled input; and the
  `ServerConnection` and `ClientConnection` state machines (persistent
  connections, pipelined requests answered in order, `100-continue`,
  `Upgrade` and `CONNECT`).
- `whitetext`: the high-level HTTP/1.1 API on Tokio: `client::Client` with
  a connection pool, `server::Server` and `server::serve_connection` with
  `server::Service`, streamed `Body`, time limits against idle and slow
  peers, and an upgrade hook.
- Docker end-to-end tests: `whitetext-e2e` runs HTTP/1.1 as a client
  against nginx and Apache httpd and as a server for curl.
- `whitetext-h2`: the HTTP/2 framing layer (`frame`): decoding and encoding
  of every RFC 9113 frame type with the checks a frame needs on its own.
- `whitetext-h2`: HPACK field compression (`hpack`, RFC 7541) with bounded
  decoding of untrusted field blocks.
- `whitetext-h2`: the sans-I/O connection state machine (`conn`) for
  clients and servers, mapping messages onto the `whitetext-core` heads,
  with flow control driven by the application and limits against abusive
  peers. Server push is not supported.
- `whitetext-h2`: starting a connection from an HTTP/1.1 `Upgrade: h2c`
  (`Connection::client_upgraded`, `Connection::server_upgraded`,
  `Config::upgrade_settings`).
- `whitetext`: the server speaks HTTP/2 over cleartext (`h2c`) with prior
  knowledge or after `Upgrade: h2c`, with concurrent streams, flow
  control following the service's reads, and `Builder::http2` and
  `Builder::http2_config`. `ErrorKind` gains `Http2`, `Http2Stream` and
  `Http2Send`.
- `whitetext`: the client speaks HTTP/2 over cleartext with prior
  knowledge (`client::Builder::http2_prior_knowledge`), with one shared
  connection per host; requests a closing connection did not send go to
  a new one, and small in-memory requests the server refused unprocessed
  are sent once more.
- Fuzzing: a cargo-fuzz project (`fuzz/`, outside the workspace) with
  property-checking targets for the `whitetext-core` parsers, the HTTP/1.1
  heads, chunked coding and connection state machines, and the HTTP/2
  frames, HPACK and connection state machine; a Fuzz workflow that fuzzes
  changed targets on pull requests and every target weekly, sealing
  findings to the maintainers' certificate; and a stable-toolchain check
  of the harnesses in the Rust workflow.
- Docker end-to-end tests: `whitetext-e2e` also runs `h2c` with prior
  knowledge as a client against nginx and Apache httpd and as a server
  for curl.
- Extended `CONNECT` (RFC 8441), feature `extended-connect`:
  `RequestHead::protocol` in `whitetext-core`,
  `SETTINGS_ENABLE_CONNECT_PROTOCOL` and `:protocol` in `whitetext-h2`,
  and tunnels such as WebSockets in the bodies of the `h2c` client and
  server of `whitetext` (`server::Builder::extended_connect`). `CONNECT`
  streams refuse content lengths and trailers where RFC 9110 and RFC 9113
  forbid them, and a plain `CONNECT` needs an authority with a port.
- Extensible priorities (RFC 9218), feature `priority`: the `Priority`
  field in `whitetext_core::priority`, `PRIORITY_UPDATE`,
  `SETTINGS_NO_RFC7540_PRIORITIES` and a response `Scheduler` in
  `whitetext-h2`, and the `h2c` server of `whitetext` sends responses in
  the order of their priorities.
- Alternative services (RFC 7838), feature `alt-svc`: the `Alt-Svc`
  field and a bounded cache of advertised alternatives in
  `whitetext_core::alt_svc`, re-exported as `whitetext::alt_svc`, and the
  `ALTSVC` frame in `whitetext-h2` (`Event::AltSvc`,
  `Connection::send_altsvc`); the server advertises alternatives
  (`server::Builder::alt_svc`) and the client keeps what servers advertise
  (`Client::alternatives`, `Client::network_changed`) without connecting
  to them.
- The WebSocket Protocol (RFC 6455) in the new crate `whitetext-ws`, without
  I/O: the opening handshake over HTTP/1.1 and over an HTTP/2 extended
  `CONNECT` (`handshake::ClientHandshake`, `handshake::ServerHandshake`),
  frame headers, masking and close payloads (`frame`), and the connection
  state machine (`conn::Connection`): messages, fragments, control
  frames, UTF-8 checks, a message size limit and the closing handshake.
- WebSocket connections on Tokio, feature `ws` of `whitetext` (which also
  re-exports `whitetext-ws` as `whitetext::ws`): `websocket::WebSocket`
  with its `Sender` and `Receiver` halves, `Client::websocket` and
  `Client::websocket_with` for `ws://` URIs, and `websocket::Accept` and
  `websocket::Upgrade` for services, over HTTP/1.1 `Upgrade` and, with
  `extended-connect`, over `h2c` (RFC 8441). `server::Upgraded::deliver`
  hands a connection over for callers of `serve_connection`, and
  `server::Upgraded` is now `#[non_exhaustive]`; new error kinds
  `WebSocketHandshake`, `WebSocket` and `WebSocketSend`.
- The `ORIGIN` frame (RFC 8336), feature `origin-frame` of `whitetext-h2`
  and `whitetext`: `frame::OriginFrame`, `frame::encode_origin`, the
  bounded `origin::OriginSet`, `Config::initial_origin`,
  `Connection::origin_set`, `Connection::origin_misdirected`,
  `Connection::send_origin` and `SendError::InvalidOrigin`, for `h2`
  connections; without an initial origin, as over `h2c` (the `whitetext`
  client clears it), the frame is ignored.
