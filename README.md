# Build and Audit an MCP Server

IT7075 Applied AI for Cybersecurity · Dharmin V. Patel

This project extends a simulated CVE-lookup MCP server (FastMCP, stdio) and measures what
it tells a client. The server exposes five tools (`list_targets`, `port_scan`, the lecture
`lookup_cve`, my version-aware `lookup_cve_v2`, and my analyst tool `triage_host`) and one
resource, `kb://cve`. I added one host (`10.0.0.30`, an edge appliance with BusyBox telnetd,
nginx 1.20.1 and Tomcat 9.0.30) and three cited knowledge-base entries (nginx 1.18.0,
PostgreSQL 9.6.24, Tomcat 9.0.30). The notebook connects to the server as an MCP client,
discovers the tools, and sorts every answer on 14 services into four buckets: grounded,
blind spot, wrong version, and true gap. Then it repeats the sweep with one entry made
vague on purpose. Everything is simulated and read-only: no network traffic, no model,
no API key.

| File | What |
|---|---|
| `project_mcp_server.py` | the extended server (TODO 1 and TODO 2, my host, `triage_host`) |
| `project_cve_kb.md` | the knowledge base; my entries sit below the `ADDED ENTRIES` marker |
| `expected_cves.json` | the expected section and CVEs for each of the 14 services |
| `mcp_notebook.ipynb` | the client: TODOs 3–5 and Parts 5–11, saved with outputs |
| `results_mine.csv` | 84 rows: 2 KBs (extended, vague) × 3 tools × 14 services |
| `SOURCES.md` | citations for every KB entry |
| `report/` | the PDF report and its source |

**Headline:** the version-aware lookup grounds 11/11 lab services after the knowledge fix,
against the lecture tool's 8/11. On my host, one vague entry turned an honest "no data"
into a confident wrong advisory.

**Note on the starter.** The course starter files were not available when I built this, so
the four lab hosts, the starter KB entries (all real CVEs, cited in `SOURCES.md`) and the
lecture `lookup_cve` were rebuilt from the assignment description. They reproduce its stated
baselines: 9/9 grounded in Part 5 and 11/11 in Part 6.

## Run it
```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python project_mcp_server.py      # the server alone, over stdio (Ctrl-C to stop)
.venv/bin/jupyter lab mcp_notebook.ipynb    # or run all cells; each starts its own server process
```
