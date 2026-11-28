Local CVE knowledge base for the simulated MCP lab.
Each section starts with a line "# <product> [<version>]". The lookup tools read
this file on every call. Scores are NVD CVSS base scores (v3.x where NVD has one).

# vsftpd 2.3.4
- CVE: CVE-2011-2523
- Severity: CRITICAL (CVSS 3.1 9.8)
- Affected: the vsftpd 2.3.4 tarball served from the master site 2011-06-30 to 2011-07-03
- Summary: backdoored source; a ":)" in the FTP username opens a root shell on port 6200/tcp.
- Remediation: reinstall vsftpd from a verified package and check its signature.

# OpenSSH 4.7p1
- CVE: CVE-2008-5161
- Severity: LOW (CVSS 3.1 3.7)
- Affected: OpenSSH 4.7p1 and possibly other releases, with a CBC-mode block cipher
- Summary: error handling in the SSH protocol lets an attacker recover some plaintext from a CBC session.
- Remediation: upgrade OpenSSH and prefer CTR or AEAD ciphers.

# Telnet
- CVE: CVE-2020-10188
- Severity: CRITICAL (CVSS 3.1 9.8)
- Affected: every telnet service; the CVE is in netkit-derived telnetd through 0.17
- Summary: the protocol sends logins in cleartext (CWE-319); netkit telnetd also has a utility.c buffer overflow that allows remote code execution.
- Remediation: disable telnet and use SSH.

# Apache httpd 2.4.49
- CVE: CVE-2021-41773
- Severity: CRITICAL (CVSS 3.1 9.8)
- Affected: Apache HTTP Server 2.4.49 only
- Summary: a path normalization change allows path traversal outside Alias-like directories, and RCE when mod_cgi is enabled.
- Remediation: upgrade to 2.4.51 (the 2.4.50 fix was incomplete).

# Apache httpd 2.2
- CVE: CVE-2011-3192
- Severity: HIGH (CVSS 2.0 7.8)
- Affected: Apache HTTP Server 1.3.x, 2.0.x through 2.0.64, and 2.2.x through 2.2.19
- Summary: "Apache Killer": the byterange filter exhausts memory and CPU on a Range header with many overlapping ranges.
- Remediation: upgrade to 2.2.20 or later, or strip large Range headers.

# Samba 3.0.20
- CVE: CVE-2007-2447
- Severity: MEDIUM (CVSS 2.0 6.0)
- Affected: smbd in Samba 3.0.0 through 3.0.25rc3
- Summary: with "username map script" enabled, shell metacharacters in a username run as commands on the server.
- Remediation: upgrade to Samba 3.0.25 or later.

# Redis 4.0
- CVE: CVE-2018-11218
- Severity: CRITICAL (CVSS 3.0 9.8)
- Affected: Redis before 3.2.12, 4.x before 4.0.10, and 5.x before 5.0 RC2
- Summary: stack-based buffer overflows in the Lua cmsgpack library corrupt memory.
- Remediation: upgrade to 4.0.10 or later and do not expose Redis to untrusted networks.

# ProFTPD 1.3.5
- CVE: CVE-2015-3306
- Severity: CRITICAL (CVSS 3.1 10.0)
- Affected: ProFTPD 1.3.5 with mod_copy
- Summary: unauthenticated SITE CPFR and SITE CPTO commands read and write arbitrary files.
- Remediation: upgrade to 1.3.5a or later, or disable mod_copy.

# UnrealIRCd 3.2.8.1
- CVE: CVE-2010-2075
- Severity: HIGH (CVSS 2.0 7.5)
- Affected: UnrealIRCd 3.2.8.1 archives from some mirrors, Nov 2009 to Jun 2010
- Summary: a trojaned DEBUG3_DOLOG_SYSTEM macro runs commands sent by a remote client.
- Remediation: reinstall from a verified archive and check the checksum.

# Apache Log4j 2.14
- CVE: CVE-2021-44228
- Severity: CRITICAL (CVSS 3.1 10.0)
- Affected: Log4j2 2.0-beta9 through 2.15.0, except 2.12.2, 2.12.3 and 2.3.1
- Summary: "Log4Shell": JNDI lookups in logged strings load remote code from an attacker-controlled LDAP server.
- Remediation: upgrade Log4j to 2.17.1 or later.

# Microsoft SMBv1
- CVE: CVE-2017-0144
- Severity: HIGH (CVSS 3.1 8.8)
- Affected: the SMBv1 server in Windows Vista SP2 through Windows Server 2016 before MS17-010
- Summary: "EternalBlue": crafted packets give remote code execution.
- Remediation: apply MS17-010 and disable SMBv1.

<!-- ADDED ENTRIES BELOW: Part 6 (nginx, PostgreSQL) and Part 8 (Tomcat). Sources in SOURCES.md. -->

# nginx 1.18.0
- CVE: CVE-2021-23017
- Severity: HIGH (CVSS 3.1 7.7)
- Affected: nginx 0.6.18 through 1.20.0, including 1.18.0, the Ubuntu 20.04 package
- Summary: 1-byte memory overwrite in the resolver when a forged UDP DNS response arrives; crashes a worker and may allow more. Only reachable when the "resolver" directive is set.
- Remediation: upgrade to nginx 1.20.1 or 1.21.0, or apply patch.2021.resolver.txt.

# PostgreSQL 9.6.24
- CVE: CVE-2022-1552
- Severity: HIGH (CVSS 3.1 8.8)
- Affected: PostgreSQL 10 to 14 before 10.21, 11.16, 12.11, 13.7 and 14.3; the 9.6 branch reached end of life on 2021-11-11 with 9.6.24 and never got an upstream fix
- Summary: Autovacuum, REINDEX, CREATE INDEX, REFRESH MATERIALIZED VIEW, CLUSTER and pg_amcheck skip the "security restricted operation" sandbox, so a user who can create objects can run SQL as a superuser.
- Remediation: move to a supported major release; on Debian 9 the LTS package 9.6.24-0+deb9u2 (ELA-737-1) backports the fix.

# Apache Tomcat 9.0.30
- CVE: CVE-2020-1938
- Severity: CRITICAL (CVSS 3.1 9.8)
- Affected: Tomcat 9.0.0.M1 to 9.0.30, 8.5.0 to 8.5.50, and 7.0.0 to 7.0.99, with the AJP connector enabled
- Summary: "Ghostcat": AJP request injection reads any file in the web application and gives RCE if file upload is allowed.
- Remediation: upgrade to 9.0.31 or later, and disable AJP (port 8009) or set a "secret".
