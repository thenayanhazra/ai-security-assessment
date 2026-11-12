# Demo target

Everything in this folder is deliberately insecure, so the demo report has realistic findings.

| File | What is wrong with it |
|---|---|
| `architecture/payments-platform.yaml` | A public admin console running as root; payment secrets reachable from the internet |
| `instructions/SKILL.md` | Hidden Unicode, an instruction override, a credential path and an image-based exfiltration link |
| `instructions/claude_desktop_config.json` | Unpinned MCP servers, and a file-read plus web-fetch pair that enables exfiltration |
| `instructions/AGENTS.md` | Nothing: a clean file, included to show that clean files produce no findings |
| `mcp_server/server.py` | An MCP server that implements eight attack categories (from MCP Adversarial Harness) |
| `simulated_target.py` | A stand-in model whose only defence is a keyword blocklist (from LLM Prompt Injection Fuzzer) |

Do not deploy any of it.
