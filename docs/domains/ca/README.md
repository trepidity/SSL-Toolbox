# ca

Prefix `CA`. CA plugin trait and the Sectigo integration.

## Requirements

| ID | Title | Status | Summary |
| --- | --- | --- | --- |
| [CA-REQ-001](requirements/req-001-submit-and-collect-certificates.md) | Submit a CSR to a CA and collect the issued certificate | proposed | ca submit / ca collect through a pluggable CaPlugin; request IDs flow from submit to collect |
| [CA-REQ-002](requirements/req-002-find-the-live-certificate.md) | Search issued certificates and find the live one | proposed | ca search shows status and dates, pages predictably, and feeds ca collect |

## Decisions

| ID | Title | Status | Summary |
| --- | --- | --- | --- |
| [CA-ADR-001](decisions/adr-001-collect-returns-bytes.md) | Certificate collection returns bytes, not a string | proposed | Pkcs7Der is binary; decoding as UTF-8 corrupts it with no error |
| [CA-ADR-002](decisions/adr-002-default-term-is-longest.md) | Sectigo submission defaults to the longest available term | proposed | When term_days is None, pick the maximum of profile.terms |
| [CA-ADR-003](decisions/adr-003-test-auth-is-a-token-fetch.md) | `test_auth` fetches a token and nothing else | proposed | Credential checks must not depend on a valid organisation ID or have CA-side effects |
| [CA-ADR-004](decisions/adr-004-search-enriches-dates-by-default.md) | Search fills status and dates by default at the cost of one request per row | proposed | include_dates is a flag, on by default; page size is the operator's lever |
| [CA-ADR-005](decisions/adr-005-sectigo-token-cache.md) | Sectigo access tokens are cached in memory for reuse | accepted | Owner ruling: 4-minute in-memory cache; test_auth bypasses it |
| [CA-ADR-006](decisions/adr-006-caplugin-trait-matches-code.md) | CA-SPEC-001 specifies the `CaPlugin` trait as the code defines it | proposed | Seven methods; collect_cert returns Vec<u8>; test_auth included; search types added to CA-SPEC-002 |
| [CA-ADR-007](decisions/adr-007-collectformat-seven-variants.md) | `CollectFormat` has seven variants; CA-SPEC-002 lists all seven | proposed | The three legacy names do not exist in the code; Sectigo mapping stays in CA-SPEC-007 |

## Specifications

| ID | Title | Status | Summary |
| --- | --- | --- | --- |
| [CA-SPEC-001](specs/spec-001-caplugin-trait.md) | `CaPlugin` trait contract | proposed | The seven CaPlugin methods, inputs, outputs and error surface |
| [CA-SPEC-002](specs/spec-002-shared-types.md) | Shared CA types (`CertProfile`, `SubmitOptions`, `CollectFormat`, search types) | proposed | Field shapes for profile, submit options, the seven collect formats and the search filter, summary and details |
| [CA-SPEC-003](specs/spec-003-adding-a-ca-plugin.md) | Adding a new CA plugin crate | proposed | Conventions: crate layout, config struct, CaPlugin impl, constructor, ops feature wiring |
| [CA-SPEC-004](specs/spec-004-sectigo-authentication.md) | Sectigo authentication | proposed | OAuth 2.0 client-credentials grant; token fetched per call (cached 4 min); credentials handed in; test_auth |
| [CA-SPEC-005](specs/spec-005-sectigo-configuration-sources.md) | Sectigo configuration sources | proposed | Env variable, JSON key and requirement for each Sectigo setting; precedence; abort cases |
| [CA-SPEC-006](specs/spec-006-sectigo-endpoints.md) | Sectigo REST endpoints | proposed | List profiles, submit, attach description, collect, search and details endpoints; no redirects |
| [CA-SPEC-007](specs/spec-007-collect-format-mapping.md) | Collection format mapping | proposed | CollectFormat variants, CLI/IPC tokens and Sectigo format tokens; Vec<u8> result |
| [CA-SPEC-008](specs/spec-008-term-selection.md) | Sectigo term selection | proposed | submit_csr selects a term: explicit term_days as-is, else the largest profile term |
| [CA-SPEC-009](specs/spec-009-csr-formatting.md) | CSR formatting for Sectigo | proposed | PEM armor stripped and body concatenated into one base64 blob |
| [CA-SPEC-010](specs/spec-010-error-surface-and-retries.md) | Sectigo error surface and retries | proposed | No automatic retry; non-2xx returns anyhow error with status and body; 401 propagates |
| [CA-SPEC-011](specs/spec-011-search-and-pagination.md) | Sectigo search, enrichment and pagination | proposed | include_dates enrichment, size/position paging capped at 200, maybe-more inference, sslId as collect ID |
| [CA-SPEC-012](specs/spec-012-token-cache-and-timeouts.md) | Sectigo token reuse and request timeouts | proposed | Bearer token cached 4 minutes; test_auth bypasses the cache; every request has a 30 s timeout |

## Plans

None yet.

## Efforts

None yet.
