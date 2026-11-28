"""project_mcp_server.py: a simulated CVE-lookup MCP server for the IT7075 mini project.

Everything here is simulated and read-only. There are no real scans, no network
traffic and no model. Tools look up service banners in a local markdown
knowledge base (project_cve_kb.md).

Run it on its own over stdio with:  python project_mcp_server.py
The notebook starts it as a subprocess, so edits here take effect on the next
client connection.
"""
import os
import re
from pathlib import Path

from fastmcp import FastMCP

mcp = FastMCP("cve-lab-server")
HERE = Path(__file__).parent.resolve()

# Simulated nmap -sV results: host -> name and {port: service banner}.
_SIMULATED_HOSTS = {
    "10.0.0.10": {"name": "legacy-ftp", "ports": {
        21: "vsftpd 2.3.4",
        22: "OpenSSH 4.7p1 Debian 8ubuntu1 (protocol 2.0)",
        23: "Linux telnetd",
    }},
    "10.0.0.11": {"name": "web-01", "ports": {
        80: "Apache httpd 2.4.49 ((Unix))",
        443: "nginx 1.18.0 (Ubuntu)",
    }},
    "10.0.0.12": {"name": "intranet", "ports": {
        80: "Apache httpd 2.2.8 ((Ubuntu) DAV/2)",
        139: "Samba smbd 3.0.20-Debian",
        6379: "Redis key-value store 4.0.9",
    }},
    "10.0.0.20": {"name": "db-01", "ports": {
        21: "ProFTPD 1.3.5",
        5432: "PostgreSQL DB 9.6.24",
        6667: "UnrealIRCd 3.2.8.1",
    }},
    # Part 8, my host: an edge appliance in front of a Java app. Each banner tests
    # something different (see README.md and expected_cves.json).
    "10.0.0.30": {"name": "edge-appliance", "ports": {
        23: "BusyBox telnetd",        # covered by the Telnet entry, but never says "telnet service"
        80: "nginx 1.20.1",           # the release that fixed CVE-2021-23017: a true gap by design
        8080: "Apache Tomcat 9.0.30",  # last vulnerable 9.0.x for Ghostcat; covered by my entry
    }},
}

# Port policy used by triage_host. Simulated policy, not an industry standard.
_PORT_POLICY = {
    21: "cleartext login (FTP)",
    23: "cleartext login (telnet)",
    3306: "database port exposed (MySQL)",
    5432: "database port exposed (PostgreSQL)",
    6379: "Redis exposed (no authentication by default)",
    8009: "AJP connector exposed (Ghostcat surface)",
}

# Version pattern used by TODO 1, as the assignment gives it.
VERSION_RE = r"\d[\d.p]*"


# ---------------------------------------------------------------- knowledge base
def _kb_path() -> Path:
    """Path of the KB file. CVE_KB_PATH overrides it, which lets the notebook replay
    the starter KB and the vague KB through the same server without editing the real
    file. That is fine over stdio, where the client sets the environment. Remove it
    before serving over HTTP."""
    return Path(os.environ.get("CVE_KB_PATH", HERE / "project_cve_kb.md"))


def _sections() -> list[dict]:
    """Parse the KB into [{title, body, fields}] with one entry per '# ' section."""
    sections, cur = [], None
    for line in _kb_path().read_text(encoding="utf-8").splitlines():
        if line.startswith("# "):
            cur = {"title": line[2:].strip(), "body": "", "fields": {}}
            sections.append(cur)
        elif cur is not None and not line.startswith("<!--"):
            cur["body"] += line + "\n"
            m = re.match(r"-\s*(\w+):\s*(.*)", line)
            if m:
                cur["fields"][m.group(1).lower()] = m.group(2).strip()
    return sections


def _format(secs: list[dict]) -> str:
    out = []
    for s in secs:
        f = s["fields"]
        out.append(f"[{s['title']}] {f.get('cve', '?')} | {f.get('severity', '?')}\n"
                   f"  {f.get('summary', '')}\n  Fix: {f.get('remediation', '')}")
    return "\n".join(out)


def _tokens(text: str) -> set[str]:
    return set(re.findall(r"[a-z0-9]+(?:[.\-][a-z0-9]+)*", text.lower()))


def _cvss(sec: dict) -> float:
    nums = re.findall(r"\d+\.\d+", sec["fields"].get("severity", ""))
    return float(nums[-1]) if nums else 0.0


def _clean(text: str, limit: int = 200) -> str:
    """Boundary check: tool arguments come from a model, so cap and strip them."""
    return str(text).strip()[:limit]


# ---------------------------------------------------------------- matching rules
def _v2_match(sec: dict, service: str) -> bool:
    s = service.lower()
    product = sec["title"].split()[0].lower()
    # TODO 1 (2 lines): a section matches only if its product word appears in the
    # banner and its version is either absent or also appears in the banner.
    version = re.search(VERSION_RE, sec["title"])
    return product in s and (version is None or version.group(0).lower() in s)


def _v2_sections(service: str) -> list[dict]:
    """The one version-aware rule. lookup_cve_v2 and triage_host both use it."""
    return [sec for sec in _sections() if _v2_match(sec, service)]


# ---------------------------------------------------------------- tools
@mcp.tool()
def list_targets() -> str:
    """List the simulated lab hosts this server knows, one per line as 'ip  name'."""
    return "\n".join(f"{ip}  {h['name']}" for ip, h in _SIMULATED_HOSTS.items())


@mcp.tool()
def port_scan(target: str) -> str:
    """Run a (simulated) network port scan of a target host and return its open ports with service banners."""
    host = _SIMULATED_HOSTS.get(_clean(target))
    # A real server would run: subprocess.run(["nmap", "-sV", target]), and only on hosts you are authorized to test.
    if host is None:
        return "(no open ports in the simulated environment)"
    return "\n".join(f"{p}/tcp open  {b}" for p, b in sorted(host["ports"].items()))


@mcp.tool()
def lookup_cve(service: str) -> str:
    """Look up known CVEs for a service, e.g. 'vsftpd 2.3.4' or 'Apache 2.4.49'.

    Lecture version: it matches on shared keywords, so it misses services it knows
    and answers with the wrong version. It stays unchanged as the baseline.
    """
    service = _clean(service)
    want = _tokens(service)
    for sec in _sections():
        if len(want & _tokens(sec["title"] + " " + sec["body"])) >= 2:
            return _format([sec])
    return f"No known CVEs for '{service}'."


@mcp.tool()
def lookup_cve_v2(service: str) -> str:
    """Look up known CVEs for one service banner, matching product AND version.

    Argument service: one banner as port_scan prints it, e.g. 'nginx 1.18.0'.
    Output: every KB section whose product word is in the banner and whose version
    is absent from the entry or also in the banner, as '[section] CVE-id | severity'
    plus a summary and a fix line. Otherwise "No known CVEs for '<service>'.", which
    means this KB is silent, not that the service is safe.
    Read-only: reads the local KB file. Side effects: none.
    """
    service = _clean(service)
    secs = _v2_sections(service)
    return _format(secs) if secs else f"No known CVEs for '{service}'."


@mcp.tool()
def triage_host(target: str) -> str:
    """Triage one simulated lab host: advisories, port-policy flags and a priority.

    Use this when an analyst asks "what is wrong with host X?" or "what should I
    fix first?". Call list_targets first if you do not know a valid IP.

    Argument target: an IPv4 address exactly as list_targets prints it, e.g.
    '10.0.0.30'. Any other string is refused, not scanned.

    Output is plain text: a header line, then for every open port
        '<port>/tcp  <banner>'
        '  match: <CVE-id> <SEVERITY> <cvss> [<KB section>]'   (one line per advisory)
        '  policy: <flag>'          (cleartext telnet/FTP, exposed DB/Redis, AJP)
        '  UNASSESSED: ...'         (no KB entry matched this banner)
    and a last line 'PRIORITY: CRITICAL|HIGH|MEDIUM|LOW|UNASSESSED (...)'.
    CRITICAL means any advisory with CVSS >= 9.0, HIGH >= 7.0, and MEDIUM any
    other advisory or policy flag.

    Limits:
      - Advisories come from lookup_cve_v2 on the local KB. UNASSESSED is NOT
        evidence that a service is safe. It only means this KB has no entry.
      - Banners can be wrong: distros backport fixes, and config-dependent flaws
        (nginx resolver, AJP reachability) cannot be confirmed from a banner.
      - An unknown target returns 'UNKNOWN TARGET' and nothing is scanned.

    Read-only: reads the simulated scan table and the local KB file.
    Side effects: none. No packets are sent.
    """
    target = _clean(target, 64)
    host = _SIMULATED_HOSTS.get(target)
    if host is None:
        valid = ", ".join(_SIMULATED_HOSTS)
        return f"UNKNOWN TARGET: '{target}' is not a lab host ({valid}). Nothing was scanned."

    lines = [f"TRIAGE {target} ({host['name']})"]
    n_adv, n_flag, n_unassessed, top = 0, 0, 0, 0.0
    for port, banner in sorted(host["ports"].items()):
        lines.append(f"{port}/tcp  {banner}")
        secs = _v2_sections(banner)
        for sec in secs:
            sev = sec["fields"].get("severity", "?").split()[0]
            lines.append(f"  match: {sec['fields'].get('cve', '?')} {sev} {_cvss(sec)} [{sec['title']}]")
            top = max(top, _cvss(sec))
        if port in _PORT_POLICY:
            lines.append(f"  policy: {_PORT_POLICY[port]}")
            n_flag += 1
        if not secs:
            lines.append("  UNASSESSED: no KB entry matched; NOT evidence the service is safe")
            n_unassessed += 1
        n_adv += len(secs)

    if top >= 9.0:
        level = "CRITICAL"
    elif top >= 7.0:
        level = "HIGH"
    elif n_adv or n_flag:
        level = "MEDIUM"
    else:
        level = "UNASSESSED" if n_unassessed else "LOW"
    lines.append(f"PRIORITY: {level} ({n_adv} advisor{'y' if n_adv == 1 else 'ies'}, max CVSS {top}; "
                 f"{n_flag} policy flag{'' if n_flag == 1 else 's'}; {n_unassessed} unassessed)")
    return "\n".join(lines)


# ---------------------------------------------------------------- resources
# TODO 2 (1 line): expose the knowledge base as a resource.
@mcp.resource("kb://cve", mime_type="text/markdown")
def cve_kb() -> str:
    """The local CVE knowledge base (markdown) that the lookup tools read."""
    return _kb_path().read_text(encoding="utf-8")


if __name__ == "__main__":
    mcp.run()
