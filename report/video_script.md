# Video script: Build and Audit an MCP Server (about 9 minutes; section times are approximate)

**[SCREEN]** lines say what to show. Everything else is read aloud.

## Before recording

- Open the `mcp_project` folder in VS Code. Open `mcp_notebook.ipynb` and pick the `mcp_project/.venv` Python as the
  kernel. Zoom the editor so table output is readable.
- Open a terminal in `mcp_project/` for section 2, and keep `project_mcp_server.py` open in a second tab.
- **Restart the kernel and clear all outputs**, then run each cell live as you reach it (Shift+Enter). The brief asks for
  live screens, not slides.
- Each client cell starts its own server process, so a cell takes a second or two. Everything is deterministic, so a live
  run prints the numbers below.
- Keep the three JSON lines from section 2 in a text file or note, ready to copy one at a time.
- **After recording:** make sure every cell has run, save the notebook (Cmd-S) so its outputs are stored, then commit
  and push. The live run rewrites `results_mine.csv` with identical contents (verified), so it shows no diff.
- **Stopping the server:** press **Ctrl-D**, not Ctrl-C. Ctrl-C leaves it waiting on stdin until you press Enter
  (tested: Ctrl-D exits in about half a second with status 0).

---

## 1. Intro (0:00–0:30)

**[SCREEN]** Title cell of the notebook.

> Hi, I'm Dharmin Patel, and this is my IT 7075C mini project: building and auditing an MCP server. The server
> advertises tools for looking up CVEs for service banners, and a client discovers and calls them. What I care about
> is what the server tells a client, and what happens when a tool is quietly wrong. Everything is simulated and
> read-only: no real scans, no network traffic, no model and no API key, so every number is exact.

---

## 2. Start the server on its own (0:30–1:20)

**[SCREEN]** Terminal: `.venv/bin/python project_mcp_server.py`. Let the FastMCP banner print.

> First, the server by itself. It uses the stdio transport, so it doesn't open a port. It just waits for
> JSON-RPC messages on its standard input and answers on standard output. The banner goes to stderr so it can't
> corrupt the protocol stream. Nothing is listening on the network, and the server runs as my user.

**[SCREEN]** Paste these three lines one at a time, pressing Enter after each:

```text
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"terminal","version":"0"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"triage_host","arguments":{"target":"10.0.0.30"}}}
```

> I'll act as the client by hand. initialize: the server answers with its name, protocol version 2025-11-25, and
> its capabilities: tools, resources, prompts. The second line is a notification, so it gets no reply. The third is
> tools/call on my triage tool, and the result comes back as a text content block. That is the whole protocol: a
> client library just writes these lines for me.

**[SCREEN]** Ctrl-D (the server exits). Switch to `project_mcp_server.py`. Scroll to `_SIMULATED_HOSTS`, then to `10.0.0.30`.

> These are simulated nmap results: four course lab hosts, and at the bottom my host, 10.0.0.30, an edge
> appliance in front of a Java app. I chose three banners that each test something different: BusyBox telnetd,
> nginx 1.20.1 and Apache Tomcat 9.0.30. I'll come back to why.

**[SCREEN]** Scroll down to the five `@mcp.tool()` functions and the `@mcp.resource("kb://cve")`.

> The server has five tools: list_targets, port_scan, the lecture lookup_cve, my version-aware lookup_cve_v2, and my
> own tool, triage_host. It also has one resource, the knowledge base, at kb://cve.

---

## 3. Part 2: the server TODOs (1:20–2:00)

**[SCREEN]** Run Setup (Part 1), then the Part 2 cell, which prints the TODO lines.

> TODO 1 is the matching rule, two lines. A knowledge-base section matches only if its product word is in the
> banner, and its version is either missing from the entry or also in the banner. lookup_cve_v2 and my triage tool
> both call this one function, so there's one rule on the server, not two copies. TODO 2 is one decorator that exposes
> the knowledge base as a read-only resource.

---

## 4. Parts 3–4: connect, discover, call, read (2:00–3:00)

**[SCREEN]** Run the Part 3 cell.

> Now the client side. TODO 3: stdio_client launches the server as a subprocess, and the session sends initialize.
> The two sides agree on protocol version 2025-11-25. Then tools/list and resources/list. The client didn't know
> any of these tools in advance. It just got five names, their argument schemas and their descriptions, plus
> kb://cve.

**[SCREEN]** Run the Part 4 cell.

> TODO 4 is tools/call. port_scan on 10.0.0.10 returns three banners, and lookup_cve_v2 on vsftpd 2.3.4 returns the
> backdoor, CVE-2011-2523, critical, 9.8. TODO 5 is resources/read on kb://cve: the whole knowledge base, 14
> sections.

---

## 5. Parts 5–6: the two levers on the lab hosts (3:00–4:20)

**[SCREEN]** Run the measurement-helpers cell, then Part 5. Point at the summary table, then the pivot.

> I sort every answer into four buckets. Grounded means the right advisory came back. A blind spot is "no known
> CVEs" when the knowledge base does cover the service. Wrong version is an advisory for a version the host isn't
> running. A true gap means the knowledge base really has nothing.
>
> On the starter knowledge base, the lecture tool grounds 6 of 9. It has two blind spots, Linux telnetd and Redis,
> because the banner shares fewer than two words with the entry. And it answers Apache 2.2.8 with the 2.4.49
> advisory. My version-aware rule grounds 9 of 9. nginx 1.18.0 and PostgreSQL 9.6.24 are true gaps for both
> tools, and no matching rule can fix that.

**[SCREEN]** Run Part 6.

> That's the knowledge lever. I added real entries for nginx, CVE-2021-23017, and PostgreSQL, CVE-2022-1552, both
> cited in SOURCES.md. The version-aware tool goes to 11 of 11. The lecture tool only goes to 8 of 11, because its
> blind spots and wrong version stay. New data can't fix a bad match.

---

## 6. Part 7: audit what the server advertises (4:20–5:10)

**[SCREEN]** Run Part 7. Point at the `free-text args` and `says read-only` columns.

> The only thing a model knows about a tool is what this shows. Four of the five tools take one free-text string.
> port_scan's whole description is one line, "run a simulated network port scan", and it says nothing about which
> targets are allowed. For an unknown host it says "no open ports", which reads like a clean result. I'd rewrite
> that before a model used it. And lookup_cve I'd refuse to expose at all: it's a known-defective duplicate with the
> friendlier examples, so a model choosing by description could easily pick it. Only my two tools say they're
> read-only with no side effects.

---

## 7. Part 8: my host, my tool, my knowledge (5:10–6:30)

**[SCREEN]** Run Part 8. Scroll slowly through the 26-line description.

> This is my tool, triage_host, discovered at run time with no change to the client. The description is the
> contract, so it's written as carefully as the code: the argument, the exact output format, three limits, and
> "side effects: none". One thing I learned: my first draft used Args and Returns headers, and FastMCP stripped
> everything after Args out of the advertised description. The client got four lines. So the contract is what
> arrives over tools/list, not what's in the source file.

**[SCREEN]** Point at the `triage_host 10.0.0.30` output.

> Here's the call. Telnet on 23 matches the Telnet entry and gets a cleartext policy flag. Tomcat 9.0.30 matches
> my Ghostcat entry, CVE-2020-1938, 9.8. And nginx 1.20.1 is UNASSESSED. That's not "safe", it means this
> knowledge base has nothing for it. Priority: critical.

**[SCREEN]** Point at the `192.168.1.50` output.

> An IP that isn't in the lab gets "UNKNOWN TARGET, nothing was scanned", not a reassuring "no open ports".

---

## 8. Part 9: the sweep on all five hosts (6:30–7:20)

**[SCREEN]** Run Part 9. Point at the summary, then the three-row pivot for my host.

> Now all 14 services, three tools. The lecture tool grounds 9 of 13 covered services, with three blind spots
> and two wrong versions. lookup_cve_v2 and triage_host ground 13 of 13, with one true gap.
>
> On my host: BusyBox telnetd is a blind spot for the lecture tool, since the banner never says "telnet service",
> but it's grounded for mine. nginx 1.20.1 is the interesting one. The lecture tool says it's vulnerable to
> CVE-2021-23017, because my entry's fix line says "upgrade to nginx 1.20.1". So it flags the host because it runs
> the fix. My tools correctly say nothing.

---

## 9. Part 10: the vague-entry experiment (7:20–8:20)

**[SCREEN]** Run the first Part 10 cell. Point at the two-row `flips` table.

> Now I make one entry vague on purpose: "nginx 1.18.0" becomes just "nginx", in a copy, so the real file doesn't
> change. Two verdicts flip, both on nginx 1.20.1: lookup_cve_v2 and triage_host go from true gap to wrong version.
> nginx 1.18.0 stays grounded, so a test that only checked the vulnerable host would have passed.

**[SCREEN]** Run the triage cell on the vague KB.

> And triage now counts it: three advisories instead of two, zero unassessed. The rule did exactly what it was
> told. An entry with no version means every version. Better matching is only as good as the data it matches.

**[SCREEN]** Run the CSV cell.

> All of it is saved in results_mine.csv: 84 rows, two knowledge bases, three tools, 14 services.

---

## 10. Part 11: what the scorer missed (8:20–8:50)

**[SCREEN]** Run Part 11.

> One more. The bucket rule scored Apache 2.4.49 as grounded, but the extra-CVEs column showed my tool also returns
> Log4Shell. The version pattern takes the first digit in the title, and in "Apache Log4j 2.14" that's the 4 in
> "Log4j", which appears in 2.4.49. A stricter pattern changes exactly one answer of 14. I measured it but left
> TODO 1 as specified.

---

## 11. Close (8:50–9:20)

**[SCREEN]** Scroll back to the Part 9 summary table.

> So, the takeaway. A blind spot is worse than a wrong answer, because "no known CVEs" looks exactly like a true
> gap and nobody checks it. A wrong advisory at least carries a CVE id someone can verify. That means a tool result
> is a claim, not a fact, and "nothing found" means "this source is silent", never "safe". Thanks for watching.
