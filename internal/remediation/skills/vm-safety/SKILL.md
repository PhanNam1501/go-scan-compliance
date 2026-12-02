---
name: vm-safety
description: Safety rules for scripts that modify a live VM over SSH — backup/validate/restore, never lock out SSH or sudo. Use when writing any bash script that changes system configuration on a remote machine.
---

# VM Safety

Scripts run as root on a live VM reached over SSH. A mistake can brick access.
Every script that touches authentication, networking or boot config must follow
the backup-validate-restore pattern.

## Backup, validate, restore

When editing a config file that has a validation tool:

```bash
cp -a /etc/ssh/sshd_config /etc/ssh/sshd_config.bak   # only if .bak does not exist yet
# ... make the change ...
if ! sshd -t; then
    cp -a /etc/ssh/sshd_config.bak /etc/ssh/sshd_config
    echo "validation failed, restored backup" >&2
    exit 1
fi
systemctl reload sshd
```

Validators per subsystem:

| Subsystem | Validate with |
|---|---|
| sshd | `sshd -t` |
| sudoers | `visudo -cf <file>` |
| auditd rules | `augenrules --check` |
| sysctl | `sysctl --system` exit code |
| crontab | `crontab -T` style check or parse |

## Never lock out access

- Never stop, disable or mask `ssh.service`/`sshd`.
- Never block port 22 in any firewall change; when reordering firewall rules,
  insert the SSH allow rule before any drop/deny policy.
- Use `systemctl reload sshd` instead of `restart` — reload keeps existing sessions.
- Never change these sshd settings in a way that differs from the running state
  without a validator pass first: UsePAM, PubkeyAuthentication, AuthorizedKeysFile,
  StrictModes, AuthenticationMethods, PermitRootLogin, PasswordAuthentication.
- Never modify the account running the script (password, shell, lock state, groups),
  its home directory permissions, `~/.ssh` or `authorized_keys` — sshd StrictModes
  rejects keys if the home becomes group/world-writable.
- Never edit `/etc/passwd`, `/etc/shadow`, `/etc/group` with sed/awk — use `usermod`,
  `chage`, `passwd` so locking stays consistent.

## If the rule cannot be applied safely

Mark the script `# STATUS: MANUAL`, print the steps a human must take, exit 2.
It is always better to be MANUAL than to risk locking the operator out of the VM.
