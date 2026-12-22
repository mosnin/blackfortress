# Notice

BlackFortress
Copyright (c) 2026 mosnin
Licensed under the MIT License (see LICENSE).

## Vulnerability data

When BlackFortress checks dependencies it queries the OSV.dev API (https://osv.dev), operated by Google, and may cache the responses under `.blackfortress/cache/`. BlackFortress does not ship any vulnerability data. The records it fetches remain under the licenses chosen by their original sources, and reports that include advisory text or identifiers should keep the attribution below.

- GitHub Advisory Database (GHSA): CC-BY-4.0. "Contains data from the GitHub Advisory Database, https://github.com/advisories, licensed under CC-BY-4.0."
- Python Packaging Advisory Database (PYSEC): CC-BY-4.0.
- Go Vulnerability Database (GO): CC-BY-4.0.
- RustSec Advisory Database (RUSTSEC): CC0-1.0.
- Ruby Advisory Database: public domain (see its repository for terms).
- Other OSV sources: see https://google.github.io/osv.dev/data/ for the per-source license list.

Records from sources whose data license restricts commercial use are dropped before they are stored or reported (currently ids starting with `CGA-` and `WOLFI-`).

Many OSV records carry CVE identifiers and CVSS vectors that originate from the National Vulnerability Database. "This product uses data from the NVD API but is not endorsed or certified by the NVD." BlackFortress does not call the NVD API directly.

To order findings, BlackFortress may also download the Known Exploited Vulnerabilities catalog of the U.S. Cybersecurity and Infrastructure Security Agency (CISA), which is published under CC0-1.0, and cache it. This is not an endorsement by CISA or the Department of Homeland Security. THIRD_PARTY_NOTICES.md has the terms.

CVE is a registered trademark of The MITRE Corporation.

See THIRD_PARTY_NOTICES.md for optional external tools and development dependencies.
