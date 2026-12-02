---
name: script-contract
description: Output contract for generated CIS bash scripts. Use when writing a remediation or non-compliance bash script for a CIS benchmark rule.
---

# Script Contract

Every generated script must follow this contract exactly.

## Structure

```bash
#!/usr/bin/env bash
# STATUS: AUTO
```

- Line 1 is exactly `#!/usr/bin/env bash`.
- Line 2 is exactly `# STATUS: AUTO` or `# STATUS: MANUAL` — nothing else on that line.
- Use `MANUAL` when the change needs a site-specific decision (re-partitioning, choosing a
  firewall, placeholders such as `<device>` or `<username>`, removing a service the site may
  need). A MANUAL script must not change the system: it prints the manual steps and exits 2.
- Use `AUTO` only when the script can run unattended with no human input.

## Runtime behavior

- Exit 1 immediately if not run as root: `[ "$EUID" -ne 0 ] && exit 1` style guard.
- Be idempotent: check the current state before changing anything. Never blindly append
  lines to config files — if the setting already exists, update it in place (sed) or skip it.
- Never reboot, never shut down, never kill the SSH session running the script.
- Non-interactive always: `export DEBIAN_FRONTEND=noninteractive`, `apt-get install -y`,
  never use commands that prompt.
- Exit 0 on success, exit 2 for MANUAL no-op scripts, exit 1 on real errors.

## Output

- On success the last line of stdout is exactly `[DONE] <rule number>`.
- Print short progress lines for major steps; no echo of secrets or full config dumps.
