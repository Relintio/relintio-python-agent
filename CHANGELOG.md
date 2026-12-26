# Changelog

All notable changes to `relintio-agent` will be documented in this file.

## [0.12.0] - 2026-08-14

### Added

- The published crawler and provider address ranges, which are how this agent
  now answers the two questions that used to need reverse DNS: whether a client
  is really the crawler it claims to be, and whether a visitor is arriving from
  a VPN, a proxy or a datacentre. Both sets travel inside the encrypted ruleset
  under the intel gate every other shared feed there uses, so a sync that
  changes nothing sends nothing and the sets already held stay in force. See
  `contracts/policy-ranges-v1.json`.
- The confirmed crawler spoofer list, `crawler_spoofers`, which carries
  addresses whose crawler claim the platform's own forward-confirmed reverse DNS
  refuted. It is read after `crawler_ranges`, so an address an operator
  publishes stays the operator's.
- `published_crawler`, `published_provider` and `confirmed_spoofer` on the
  client, named the way every other runtime on the fleet names them. The
  cross-runtime parity suite drives them by name.

### Changed

- **The crawler question and the VPN shield consult the published sets before
  the resolver, and a hit does not reach the resolver at all.** This agent was
  the last one on the fleet still paying a blocking DNS round trip inside the
  request for a question the published sets answer from memory, and it could
  reach a different verdict from every other runtime about the same visitor.
- A forward-confirmed reverse DNS answer this agent has already reached wins
  over the published sets. It is live, per-address and cannot be produced
  without control of the operator's own DNS, where a published list is a
  snapshot that can be a day old. Nothing this agent decided by resolving has
  moved.
- A published set older than the freshness horizon the policy carries is not
  read at all. Both layers then stand aside exactly as they did before these
  sets existed. A hit is trusted for `ranges_max_age`; an absence is silence at
  every age and is never refused on.
