# Security policy

## Scope and support

hypertxt is a Rust HTTP library project with high-level and low-level APIs
for HTTP/1.1 and HTTP/2, and later HTTP/3. It is in initial development: the
crates are a scaffold, unreleased and unaudited, and carry no
production-readiness claim. Public APIs may change.

`main` is the supported development branch for triage and fixes; it is not a
stable release. No released versions or backport commitments currently
exist. Establish release support and end-of-support rules before the first
publication (docs/Maintenance.md#releases).

Reports affecting repository code, documentation, dependency choices, build
and CI configuration, release automation, or official future artifacts are in
scope when they establish a realistic unsafe outcome. A dependency issue
matters when hypertxt's use is affected. There are no blanket finding-class
exclusions or accepted-risk waivers.

## Threat boundaries and security requirements

These are requirements for design and review, not claims that the controls
are implemented or verified:

- Treat peer-controlled protocol data as untrusted: HTTP/1.1 request and
  status lines, header fields, message body framing (`Content-Length`,
  `Transfer-Encoding`, chunked coding) and `Upgrade`; HTTP/2 frames, HPACK
  header blocks, stream states, settings and flow-control windows. Preserve
  message boundaries so that peers and intermediaries cannot disagree about
  them (request smuggling).
- Bound the CPU, memory, buffering, stream count and other work a peer can
  cause, including header floods, decompression, rapid stream reset, and slow
  or stalled peers.
- Validate caller-controlled configuration. Security failures must produce
  safe errors rather than silent acceptance, fallback to weaker policy, or
  externally reachable panics.
- Review ownership, memory, lifetime, concurrency, cancellation, and cleanup
  across any `unsafe` or FFI boundary introduced later; first-party code
  denies `unsafe` by default.
- Preserve build and release integrity across dependencies, build scripts,
  Actions, tool downloads, staging, and publication credentials (crates.io
  Trusted Publishing).

Severity depends on demonstrated reachability, attacker prerequisites,
supported configuration, and impact. Missing future functionality alone does
not establish a vulnerability; insecure implemented behavior or misleading
guidance can. Development status is not a blanket reason to suppress
meaningful findings.

## Private reporting

Use [GitHub private vulnerability
reporting](https://github.com/OxiBelt/hypertxt/security/advisories/new). Do
not disclose an unpatched vulnerability in public issues, discussions, pull
requests, commits, or CI artifacts. If private reporting is unavailable, do
not substitute a public channel containing vulnerability details; wait for
maintainers to restore a private reporting route.

Include the affected immutable revision or release, relevant configuration
and platform, attacker prerequisites, impact, and a minimal safe reproduction
when available. Sanitize logs and never submit production credentials or
secret keys. This policy does not authorize testing systems you do not own or
operate.

## Response and disclosure

Maintainers validate reports, assess affected boundaries and upstream
dependencies, and coordinate remediation privately. There are no guaranteed
response deadlines. Credit reporters with their consent. Coordinate issues in
dependencies and interoperating implementations with the affected upstreams
when appropriate.

Keep one repository security advisory per validated report-worthy finding.
Keep reports in private triage or draft state until a supported fix or
actionable mitigation is verified and publication is explicitly authorized.
Obtain explicit approval of each exact advisory submission or publication
payload, verify its visibility and duplicates, and read it back after
writing. Do not request a CVE unless explicitly authorized. There is no fixed
embargo period; maintainers coordinate timing based on remediation, upstream
dependencies, and exposure.

Store scan results and tracking evidence only in private locations the
maintainers designate, with source revisions, checksums, sanitized evidence,
and coverage limitations, never in public CI artifacts. Follow the
contribution signing and LLM assistance requirements. Do not put undisclosed
details or private evidence links in public contribution messages.

## Current limitations

Repository documentation and workflow checks do not establish HTTP
correctness or a completed security assessment. The Docker end-to-end
baselines check the test matrix against other implementations, not
hypertxt, until hypertxt implements a protocol. Review and test each
implemented trust boundary as it is introduced. Report unreviewed surfaces
and unrun checks explicitly rather than claiming coverage.
