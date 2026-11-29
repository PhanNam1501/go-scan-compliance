# go-scan-compliance

CLI tools to remediate CIS benchmark findings (CIS Ubuntu Linux 22.04 LTS).

- `genfix`: a worker pool of AI agents (Devin CLI) reads the benchmark XML and writes one bash fix script per rule.
- `scp`: copies the generated scripts to a server.
- `ssh`: runs a command on the server (for example `fix-all.sh`).

## Requirements

- Go 1.26+
- `devin` CLI, logged in (only for `genfix`; installed in WSL: `~/.local/bin/devin`)
- SSH key access to the target server; the `ubuntu` user needs passwordless `sudo` to run the fixes

## Project layout

```
main.go                        entry point, calls cmd.Execute()
cmd/root.go                    cobra root command, registers the subcommands
cmd/genfix/genfix.go           genfix subcommand
cmd/scp/send.go                scp subcommand
cmd/ssh/ssh.go                 ssh subcommand + shared connection flags (AddConnFlags, ConnFromFlags)
internal/benchmark/            parses benchmarks/generated_benchmark.xml into rules (items with a SOLUTION)
internal/workerpool/           generic worker pool on fluid-core-sdk resizablechannel (manual resize only)
internal/remediation/agent.go  AI agent: prompt -> devin -p -> extract bash block -> bash -n -> write script
internal/audit/                parses the COMMANDEXECUTE checks into one audit.sh (PASS/FAIL per rule)
benchmarks/                    benchmark XML input
fixes/                         generated scripts (output of genfix)
```

## Usage

### 1. Generate fix scripts (run in WSL)

```bash
cd /mnt/d/vrteam/go-scan-compliance
go run . genfix --agents 2 --out fixes

# try the first 10 rules only
go run . genfix --limit 10 --out /tmp/genfix-test
```

| Flag | Default | Description |
|---|---|---|
| `--agents` | `2` | Number of AI agents running in parallel |
| `--model` | `swe-2-high` | Devin model (free); list with `devin models` |
| `--benchmark` | `benchmarks/generated_benchmark.xml` | Input XML |
| `--out` | `fixes` | Output folder |
| `--limit` | `0` (all) | Only process the first N rules |
| `--force` | `false` | Regenerate scripts that already exist |
| `--timeout` | `5m` | Timeout for one devin call |
| `--retries` | `1` | Retries when devin returns no script or `bash -n` fails |

Output:

- `fixes/<rule>_<title>.sh`: one script per rule. Line 2 is `# STATUS: AUTO` or `# STATUS: MANUAL`.
  MANUAL scripts (partitioning, firewall choice, placeholders...) change nothing; they print the steps and exit 2.
- `fixes/fix-all.sh`: runs every AUTO script in benchmark order, logs to `fix-all.log`, lists the MANUAL ones.

Re-running the same command skips rules that already have a script, so an interrupted run continues where it stopped.

### 2. Copy the scripts to the server

```bash
# first time only: trust the server host key
ssh-keyscan -H 10.90.0.113 >> ~/.ssh/known_hosts

go run . ssh --command "mkdir -p /home/ubuntu/fixes"
go run . scp --src fixes --dest /home/ubuntu/fixes
```

### 3. Run the fixes

```bash
go run . ssh --command "sudo bash /home/ubuntu/fixes/fix-all.sh"
go run . ssh --command "cat /home/ubuntu/fixes/fix-all.log"
```

`ssh` prints the output after the command finishes.

If any AUTO script exits non-zero, `fix-all.sh` ends with a `FAILED scripts:` list (file name and exit code)
and exits 1, so `ssh` reports an error. The details for each script are in `fix-all.log`.
A script that passes only means it exited 0; rescan the server to confirm the CIS rule is met.

### Connection flags (`ssh` and `scp`)

| Flag | Default | Description |
|---|---|---|
| `--host` | `10.90.0.113` | Server host or IP |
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

- Scripts are written by an AI model from the benchmark SOLUTION text. `bash -n` only checks syntax, not whether a fix is correct.
  Review the scripts and run them on a test VM or a snapshot first.
- Some CIS rules change sshd or the firewall and can cut the ssh connection; check those scripts before running `fix-all.sh`.
