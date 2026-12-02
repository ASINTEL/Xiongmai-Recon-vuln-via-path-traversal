# Xiongmai uc-httpd — Unauthenticated Path Traversal and Information Disclosure

> **Patch Status:** This vulnerability has been patched in newer firmware releases and primarily affects legacy firmware builds.
>
> **Important:** The account information exposed through this vulnerability consists exclusively of factory-default account configurations. These accounts cannot be used to authenticate to the actual device. The active account database remains inaccessible through this vulnerability.

## Vulnerability Overview

| Attribute | Details |
|---|---|
| Severity | **MEDIUM** |
| CVSS 3.1 | 5.3 |
| Patch Status | Patched in newer firmware |
| Vendor | Xiongmai |
| Affected Component | `uc-httpd` |
| Affected Build | Sofia — February 26, 2019 |
| Architecture | ARM32 |
| Vulnerability Type | Path Traversal / Information Disclosure |
| Attack Vector | Network |
| Authentication Required | None |
| User Interaction | None |
| CWE-22 | Improper Limitation of a Pathname to a Restricted Directory |
| CWE-200 | Exposure of Sensitive Information to an Unauthorized Actor |

## Description

An unauthenticated path traversal vulnerability exists within legacy versions of the Xiongmai `uc-httpd` embedded HTTP daemon.

The vulnerability allows remote users to access certain files outside the intended web root due to insufficient filesystem path validation and the absence of effective path canonicalization.

The affected implementation relies on substring-based filtering rather than enforcing strict filesystem boundaries. Consequently, internal device configuration files and hardware information can be exposed without authentication.

This vulnerability primarily serves as an information-disclosure and device-reconnaissance primitive rather than a direct device compromise.

## Root Cause

Reverse engineering of the Sofia firmware identified insufficient path validation within the HTTP request dispatcher.

The implementation constructs filesystem paths using user-controlled request data without adequately resolving and validating the resulting destination.

Although the dispatcher implements a directory blacklist, this mechanism does not provide comprehensive protection against directory traversal.

## Proof of Concept

`poc_traversal_recon.py` demonstrates the vulnerability and assesses the extent of information disclosure on affected devices.

The PoC provides the following functionality:

- Unauthenticated filesystem exposure assessment.
- Hardware and firmware identification.
- Device configuration analysis.
- Factory account configuration analysis.
- Structured reporting and JSON output.
- Evidence collection for responsible disclosure.

The implementation uses raw TCP sockets and Python's standard library, requiring no external dependencies.

## Exposed Information

| Information | Security Impact |
|---|---|
| Hardware identification | Device fingerprinting |
| Firmware metadata | Firmware identification |
| Board configuration | Internal hardware architecture disclosure |
| Flash geometry | Internal storage layout disclosure |
| Factory account configuration | Default account structure disclosure |
| Internal resources | Unauthorized access to non-public files |

## Security Impact

Successful exploitation may result in:

- Unauthorized disclosure of internal device configuration.
- Hardware and firmware fingerprinting.
- Exposure of internal flash partition information.
- Disclosure of factory account configurations.
- Increased effectiveness of subsequent vulnerability research.

The vulnerability does not directly provide administrative access or control over the affected device.

## Known Limitations

- Newer firmware releases have patched this vulnerability.
- Exposed accounts are factory configurations, not active device accounts.
- Disclosed factory credentials cannot be used to authenticate to the actual device.
- The active account database remains inaccessible.
- Unrestricted filesystem access has not been demonstrated.
- Arbitrary file modification is not supported.
- Authentication bypass and remote code execution have not been demonstrated.

## Severity Assessment

**MEDIUM — CVSS 3.1: 5.3**

`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`

The severity reflects the limited confidentiality impact of the vulnerability. Although internal device information can be retrieved without authentication, the exposed information does not directly enable device compromise.

No direct integrity or availability impact has been established.

## Recommended Remediation

- Upgrade affected devices to newer, patched firmware.
- Enforce strict document-root containment.
- Canonicalize filesystem paths before processing file requests.
- Replace substring-based filtering with robust path validation.
- Prevent unauthenticated access to internal configuration resources.
- Restrict network access to legacy device management interfaces.

## Requirements

- Python 3
- Network connectivity to an authorized test device
- An affected legacy Xiongmai firmware build

## Disclaimer

This proof of concept is provided exclusively for legitimate security research, authorized vulnerability assessments, and historical vulnerability documentation.
