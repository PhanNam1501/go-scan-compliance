# go-scan-compliance

CLI tools to remediate CIS benchmark findings (CIS Ubuntu Linux 22.04 LTS).

- `genfix`: a worker pool of AI agents (Devin CLI) reads the benchmark XML and writes one bash script per rule
  (`--mode fix` fixes the rule, `--mode fail` breaks it on a test VM).
- `genaudit`: parses the audit checks in the benchmark XML into one `audit.sh` that prints PASS/FAIL per rule.
- `scp`: copies the generated scripts to a server.
- `ssh`: runs a command on the server (for example `fix-all.sh` or `audit.sh`).
- `fetch`: downloads files (e.g. `audit.log`) from the server into `reports/`.

## Requirements

- Go 1.26+
- `devin` CLI, logged in (only for `genfix`; installed in WSL: `~/.local/bin/devin`)
- SSH key access to the target server; the `ubuntu` user needs passwordless `sudo` to run the fixes

## Project layout

```
main.go                        entry point, calls cmd.Execute()
cmd/root.go                    cobra root command, registers the subcommands
cmd/genfix/genfix.go           genfix subcommand
cmd/genaudit/genaudit.go       genaudit subcommand
cmd/plan/plan.go               plan subcommand (AUTO/MANUAL/SKIP per rule)
cmd/scp/send.go                scp subcommand
cmd/fetch/fetch.go             fetch subcommand (download logs)
cmd/ssh/ssh.go                 ssh subcommand + shared connection flags (AddConnFlags, ConnFromFlags)
internal/benchmark/            parses benchmarks/<name>/benchmark.xml into rules (items with a SOLUTION);
                               tree.go parses the full PARENT/XID hierarchy including section headers
internal/decide/               conflict resolution: benchmark tree + conflicts.yml + policy.yml + facts
                               -> per-rule AUTO/MANUAL/SKIP decision with a reason
internal/workerpool/           generic worker pool on fluid-core-sdk resizablechannel,
                               with runtime scaling (Engine + Controller interface)
internal/remediation/agent.go  AI agent: prompt -> devin -p -> extract bash block -> bash -n -> write script
internal/remediation/prompts/  prompt templates, one <mode>.tmpl per genfix --mode (embedded in the binary)
internal/remediation/skills/   agent skills copied into each devin workspace (embedded in the binary)
internal/audit/                parses the COMMANDEXECUTE checks into one audit.sh (PASS/FAIL per rule)
benchmarks/<name>/             benchmark.xml + conflicts.yml + policy.yml per benchmark target
benchmarks/common/             conflicts.yml + policy.yml shared across benchmarks
internal/target/               resolves a benchmark NAME (e.g. ubuntu_22.04) to those paths;
                               every command takes --benchmark <name>
fixes/<name>/                  generated fix scripts (output of genfix --mode fix)
fails/<name>/                  generated scripts that break the rules (output of genfix --mode fail)
audits/<name>/                 generated audit.sh (output of genaudit)
reports/                       downloaded logs (output of fetch)
plan/                          remediation plan (output of plan)
```

## Usage

Typical flow: audit -> fix -> audit again.

### 1. Generate fix scripts (run in WSL)

```bash
cd /mnt/d/vrteam/go-scan-compliance
go run . genfix --agents 2 --out fixes

# try the first 10 rules only
go run . genfix --limit 10 --out /tmp/genfix-test

# scripts that make the rules FAIL, to test audit.sh / the scanner on a test VM
go run . genfix --mode fail
```

| Flag | Default | Description |
|---|---|---|
| `--mode` | `fix` | Prompt mode, the name of a file in `internal/remediation/prompts/` (`fix`, `fail`) |
| `--prompt-file` | | Use this template instead of the built-in one for `--mode` |
| `--agents` | `2` | Number of AI agents running in parallel |
| `--model` | `swe-2-high` | Devin model (free); list with `devin models` |
| `--benchmark` | `ubuntu_22.04` | Benchmark name; resolves to `benchmarks/<name>/benchmark.xml` |
| `--out` | `fixes/<name>` / `<mode>s/<name>` | Output folder (`fixes` for fix, `fails` for fail) |
| `--limit` | `0` (all) | Only process the first N rules |
| `--only-audited` | `false` | Only rules with audit commands (198 of 300), so every script can be checked by `audit.sh` |
| `--force` | `false` | Regenerate scripts that already exist |
| `--timeout` | `5m` | Timeout for one devin call |
| `--retries` | `1` | Retries when devin returns no script or `bash -n` fails |

Output:

- `fixes/<rule>_<title>.sh`: one script per rule. Line 2 is `# STATUS: AUTO` or `# STATUS: MANUAL`.
  MANUAL scripts (partitioning, firewall choice, placeholders...) change nothing; they print the steps and exit 2.
- `fixes/fix-all.sh`: runs every AUTO script in benchmark order, logs to `fix-all.log`, lists the MANUAL ones.

Re-running the same command skips rules that already have a script, so an interrupted run continues where it stopped.

`<mode>-all.sh` is only written when every selected rule finished successfully. If generation is
interrupted (Ctrl-C) or any rule is missing/failed, the run-all script is left untouched and the
command exits non-zero — so it never points at an incomplete script set.

#### Scaling the agent pool while genfix is running

While a generation run is in flight, type on the same terminal:

```
workers +3   add 3 agents (takes effect immediately if jobs are still queued)
workers -2   remove 2 agents (they stop after finishing their current rule)
workers      show how many agents are in the pool
```

Adding workers spawns extra devin processes in parallel right away. Removing does not kill the
rule currently being generated — each removed agent exits after its current rule finishes.

`--mode fail` gives the same layout in `fails/` with `fail-all.sh` / `fail-all.log`.
Run it only on a disposable test VM: it undoes the hardening (the prompt tells the agent not to break ssh access).

#### Agent skills

Each rule is generated by a separate `devin` process in a fresh empty workspace. Before spawning it,
genfix copies the embedded skills from `internal/remediation/skills/` into the workspace as project
skills (`.devin/skills/<name>/SKILL.md`), which the devin CLI discovers from its working directory:

- `script-contract`: the output contract (STATUS line, exit codes, `[DONE]` marker, idempotency).
- `ubuntu-2204-hardening`: correct Ubuntu 22.04 mechanics (modprobe.d, sysctl --system, augenrules, ...).
- `vm-safety`: backup/validate/restore and never locking out SSH or sudo.

The skills are embedded in the binary with `go:embed`; edit the SKILL.md files and rebuild to change them.

#### Prompt modes

Each mode is a Go `text/template` file in `internal/remediation/prompts/<mode>.tmpl`.
It can use `{{.Number}}`, `{{.Rule}}`, `{{.Level}}` and `{{.Solution}}`. To add a mode, add a file
(e.g. `explain.tmpl`) and run `go run . genfix --mode explain`. To test a prompt without changing the
built-in ones, use `--prompt-file my.tmpl --out /tmp/test`. An unknown field such as `{{.Foo}}` is reported
before any devin call.

### 2. Generate the audit script

```bash
go run . genaudit --out audits
```

| Flag | Default | Description |
|---|---|---|
| `--benchmark` | `ubuntu_22.04` | Benchmark name; resolves to `benchmarks/<name>/benchmark.xml` |
| `--out` | `audits/<name>` | Output folder; the script is written to `<out>/audit.sh` |

No AI is involved. Each benchmark rule with a SOLUTION is read from the XML:

- `SETTINGS` -> `COMMANDEXECUTE` holds one or more `<cmd>` (the CIS audit script, as `echo <base64> | base64 -d | gzip -dc | bash`)
  with `EXPECT` (regex, e.g. `.*PASS.*`) and `INVERT`.
- A command passes when its output matches `EXPECT` (or does not match, when `INVERT` is true).
- A rule passes when all its commands pass, or at least one when `COMMANDEXECUTEREQUIREONE` is true.
- Rules without `COMMANDEXECUTE` are listed as `NO AUDIT`.

`audit.sh` prints `PASS <rule>` / `FAIL <rule>` per rule, then the `NO AUDIT` and `FAILED rules` lists,
and exits 1 if any rule fails. The output of every command goes to `audit.log` next to the script.

### 3. Build the remediation plan

```bash
go run . plan
go run . plan --facts facts.json   # once a probe file exists
```

`plan` decides per rule whether it runs (AUTO), is skipped because a conflicting
alternative was chosen (SKIP), or needs a human (MANUAL), and writes `plan/plan.md`
(review) + `plan/plan.json` (machine-readable). It changes nothing on any server.

Inputs, in priority order:

1. `--facts file.json`: what the server actually runs, e.g. `{"firewall.active_backend": "nftables"}`
   flips the plan to the nftables branch; `"conflict"` (several backends active) forces MANUAL.
2. `benchmarks/<name>/policy.yml` (resolved from `--benchmark`, default `ubuntu_22.04`):
   site preferences, overriding `benchmarks/common/policy.yml` per key.
3. `benchmarks/<name>/conflicts.yml`: which benchmark branches exclude each other
   (4.1 ufw vs 4.2 nftables vs 4.3 iptables), the deciding fact key and the default.

Scripts' own `# STATUS:` line is read from `--fixes` (default `fixes`): MANUAL scripts
and rules without a script stay MANUAL even on the winning branch.

### 4. Copy the scripts to the server

```bash
# first time only: trust the server host key
ssh-keyscan -H 10.210.1.53 >> ~/.ssh/known_hosts

go run . ssh --host 10.210.1.53 --command "mkdir -p /home/ubuntu/fixes /home/ubuntu/audits"
go run . scp --host 10.210.1.53 --src fixes --dest /home/ubuntu/fixes
go run . scp --host 10.210.1.53 --src audits --dest /home/ubuntu/audits
```

### 5. Audit, fix, audit again

```bash
# current state of the server
go run . ssh --host 10.210.1.53 --command "sudo bash /home/ubuntu/audits/audit.sh"

# apply the fixes
go run . ssh --host 10.210.1.53 --command "sudo bash /home/ubuntu/fixes/fix-all.sh"
go run . ssh --host 10.210.1.53 --command "cat /home/ubuntu/fixes/fix-all.log"

# confirm
go run . ssh --host 10.210.1.53 --command "sudo bash /home/ubuntu/audits/audit.sh"
go run . ssh --host 10.210.1.53 --command "cat /home/ubuntu/audits/audit.log"
```

`ssh` prints the output after the command finishes, and returns an error when the remote command exits non-zero.

If any AUTO script exits non-zero, `fix-all.sh` ends with a `FAILED scripts:` list (file name and exit code)
and exits 1, so `ssh` reports an error. The details for each script are in `fix-all.log`.
A fix script that passes only means it exited 0; use `audit.sh` to confirm the CIS rule is met.

### 6. Download the logs

```bash
go run . fetch --host 10.210.1.53   # /home/ubuntu/audits/audit.log -> reports/
go run . fetch --host 10.210.1.53 --src /home/ubuntu/audits/audit.log --src /home/ubuntu/fixes/fix-all.log --dest reports
```

Each run saves `reports/<host>_<YYYYMMDD-HHMMSS>_<file>`, so the logs from before and after the fix are both kept.
`fetch` uses the same connection flags as `ssh`; `--src` must be a file readable by the ssh user.

### 7. Test the audit with fail scripts (test VM only)

Full flow: generate scripts that break the rules, run them, and check that `audit.sh` now reports FAIL.
Example host `10.210.1.53`; take a snapshot of the VM first so you can revert.

```bash
# ===== In WSL (needs devin) =====
cd /mnt/d/vrteam/go-scan-compliance
export PATH=$PATH:$HOME/.local/bin:/usr/local/go/bin

# 1. Generate fail scripts for the 198 rules that audit.sh can check
#    (existing scripts are skipped; delete a script, or use --force, to regenerate it)
go run . genfix --mode fail --only-audited --agents 4

# 2. Generate audit.sh
go run . genaudit --out audits

# ===== In PowerShell or WSL =====
# 3. Check ssh access
go run . ssh --host 10.210.1.53

# 4. Copy fails + audits to the VM
go run . ssh --host 10.210.1.53 --command "mkdir -p /home/ubuntu/fails /home/ubuntu/audits"
go run . scp --host 10.210.1.53 --src fails  --dest /home/ubuntu/fails
go run . scp --host 10.210.1.53 --src audits --dest /home/ubuntu/audits

# 5. Baseline audit, saved to audit-before.log
go run . ssh --host 10.210.1.53 --command "sudo LOG=/home/ubuntu/audits/audit-before.log bash /home/ubuntu/audits/audit.sh"

# 6. Break the rules (follow progress from another terminal with the tail command)
go run . ssh --host 10.210.1.53 --command "sudo bash /home/ubuntu/fails/fail-all.sh"
go run . ssh --host 10.210.1.53 --command "tail -f /home/ubuntu/fails/fail-all.log"

# 7. Audit again: rules that passed in step 5 should now fail
go run . ssh --host 10.210.1.53 --command "sudo bash /home/ubuntu/audits/audit.sh"

# 8. Download the logs to reports/
go run . fetch --host 10.210.1.53 --src /home/ubuntu/audits/audit-before.log --src /home/ubuntu/audits/audit.log --src /home/ubuntu/fails/fail-all.log
```

- Steps 5 and 7 end with `exit status 1` when any rule fails; this is expected.
- In WSL, add `--keyfile /mnt/c/Users/admin/.ssh/id_ed25519` to `ssh`, `scp` and `fetch`.
- If step 3 fails with `unable to authenticate`, stop and fix the VM first.
- Review the scripts before step 6. A fail script that makes a home directory group/world-writable
  (e.g. `chmod o+w /home/ubuntu`) makes sshd (`StrictModes yes`) reject every key. Fix it from the VM console
  with `sudo chmod 755 /home/ubuntu`, or revert the snapshot. `fail.tmpl` now tells the agent to break a
  dedicated test user/file instead of existing users, their homes, `~/.ssh` or the sshd/PAM/sudo login settings.
- `fail.tmpl` also forbids `umount`, editing `/etc/fstab` and masking mount units: "separate partition" rules
  are MANUAL, and mount option rules (nodev/nosuid/noexec) only use a live `mount -o remount`, undone by a reboot.

### Connection flags (`ssh`, `scp`, `fetch`)

| Flag | Default | Description |
|---|---|---|
| `--host` | required | Server host or IP |
| `--port` | `22` | SSH port |
| `--user` | `ubuntu` | SSH user |
| `--keyfile` | `~/.ssh/id_ed25519` | Private key (no passphrase) |
| `--known-hosts` | `~/.ssh/known_hosts` | Used to verify the server host key |
| `--insecure` | `false` | Skip host key verification (test only) |
| `--timeout` | `30s` | Connection timeout |

`scp` also has `--src` (default `fixes`) and `--dest` (default `/home/ubuntu/`, must exist).
`ssh` also has `--command` (default `cat /etc/os-release`).

In WSL the Windows key is not in `~`, so add `--keyfile /mnt/c/Users/admin/.ssh/id_ed25519`.

## Adding a subcommand

1. Create `cmd/<name>/<name>.go` with `package <name>` and an exported `var Cmd = &cobra.Command{...}`.
2. Register it in `cmd/root.go`: `rootCmd.AddCommand(<name>.Cmd)`.

## Notes

- Fix scripts are written by an AI model from the benchmark SOLUTION text. `bash -n` only checks syntax, not whether a fix is correct.
  Review the scripts and run them on a test VM or a snapshot first.
- Some CIS rules change sshd or the firewall and can cut the ssh connection; check those scripts before running `fix-all.sh`.
- `audit.sh` and the fix scripts need root (`sudo`).
