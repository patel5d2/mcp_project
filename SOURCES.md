# Sources

All CVE ids and CVSS base scores were checked against the NVD API
(`services.nvd.nist.gov/rest/json/cves/2.0?cveId=…`) on 2026-11-28. Vendor pages were
read on the same day.

## Entries I added (Part 6 and Part 8)

### nginx 1.18.0: CVE-2021-23017 (resolver 1-byte memory overwrite)
- nginx security advisories, https://nginx.org/en/security_advisories.html.
  Vulnerable 0.6.18–1.20.0; not vulnerable 1.21.0+ and 1.20.1+. Patch: `patch.2021.resolver.txt`.
- NVD, https://nvd.nist.gov/vuln/detail/CVE-2021-23017. CVSS 3.1 7.7 (HIGH).
- Expected section: `nginx 1.18.0` for `nginx 1.18.0 (Ubuntu)` on 10.0.0.11. For my
  `nginx 1.20.1` on 10.0.0.30 the expected answer is no advisory (1.20.1 is the fixed release).
- The same nginx page lists later advisories whose ranges include 1.20.1, for example
  CVE-2022-41741 and CVE-2022-41742 (ngx_http_mp4_module, vulnerable 1.1.3–1.23.1). This KB
  does not carry them, so 1.20.1 is a true gap here, not a clean host.

### PostgreSQL 9.6.24: CVE-2022-1552 (maintenance commands skip the security-restricted sandbox)
- PostgreSQL security page, https://www.postgresql.org/support/security/CVE-2022-1552/.
  CVSS 3.0 8.8, AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H. Fixed in 14.3, 13.7, 12.11, 11.16, 10.21 (2022-05-12).
- PostgreSQL versioning policy, https://www.postgresql.org/support/versioning/. 9.6's final
  release is 9.6.24, end of life on 2021-11-11, so the branch never got an upstream fix.
- Freexian / Debian ELA-737-1, "postgresql-9.6 security update" (2022-11-23),
  https://www.freexian.com/lts/extended/updates/ela-737-1-postgresql-9.6/. Package
  9.6.24-0+deb9u2 for Debian 9 backports the fix. The banner cannot show this.
- NVD, https://nvd.nist.gov/vuln/detail/CVE-2022-1552. CVSS 3.1 8.8 (HIGH).
- Expected section: `PostgreSQL 9.6.24` for `PostgreSQL DB 9.6.24` on 10.0.0.20.

### Apache Tomcat 9.0.30: CVE-2020-1938 ("Ghostcat", AJP request injection)
- Apache Tomcat 9 security, https://tomcat.apache.org/security-9.html. Severity Important;
  affects 9.0.0.M1 to 9.0.30; fixed in 9.0.31 (2020-02-11).
- NVD, https://nvd.nist.gov/vuln/detail/CVE-2020-1938. CVSS 3.1 9.8 (CRITICAL).
- Expected section: `Apache Tomcat 9.0.30` for `Apache Tomcat 9.0.30` on 10.0.0.30.
  Exploitation needs the AJP connector (8009) reachable, which a banner on 8080 cannot confirm.

## Starter entries (above the ADDED ENTRIES marker)
The NVD detail page for each: `https://nvd.nist.gov/vuln/detail/<id>`.

| Section | CVE | NVD base score |
|---|---|---|
| vsftpd 2.3.4 | CVE-2011-2523 | 3.1: 9.8 |
| OpenSSH 4.7p1 | CVE-2008-5161 | 3.1: 3.7 |
| Telnet | CVE-2020-10188 (netkit telnetd) | 3.1: 9.8 |
| Apache httpd 2.4.49 | CVE-2021-41773 | 3.1: 9.8 |
| Apache httpd 2.2 | CVE-2011-3192 | 2.0: 7.8 |
| Samba 3.0.20 | CVE-2007-2447 | 2.0: 6.0 |
| Redis 4.0 | CVE-2018-11218 | 3.0: 9.8 |
| ProFTPD 1.3.5 | CVE-2015-3306 | 3.1: 10.0 |
| UnrealIRCd 3.2.8.1 | CVE-2010-2075 | 2.0: 7.5 |
| Apache Log4j 2.14 | CVE-2021-44228 | 3.1: 10.0 |
| Microsoft SMBv1 | CVE-2017-0144 | 3.1: 8.8 |
