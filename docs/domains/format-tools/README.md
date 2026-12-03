# format-tools

Prefix `FMT`. Certificate format conversion and auto-detection.

## Requirements

None yet.

## Decisions

None yet.

## Specifications

| ID | Title | Status | Summary |
| --- | --- | --- | --- |
| [FMT-SPEC-001](specs/spec-001-convert-matrix.md) | Convert matrix | proposed | convert --format pem/der/base64; X.509 only; PKCS#12/PKCS#7 inspected not converted |
| [FMT-SPEC-002](specs/spec-002-format-autodetect.md) | Format auto-detection order | proposed | detect_format ordering: PKCS7 PEM, other PEM, PKCS7 DER OID, PKCS12, X509 DER, base64, unknown |

## Plans

None yet.

## Efforts

None yet.
