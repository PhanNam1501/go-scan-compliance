#!/bin/sh
# READ-ONLY server probe. Never installs, writes, restarts or modifies anything.
# Runs as root via: sudo sh -s   (script piped through stdin, nothing left on disk)
#
# Output wire format per probe:
#   @@<key>@@
#   <command output, possibly multiple lines, stdout+stderr merged>
#   @@rc=<exit code>@@
# Ends with @@end@@ so the parser can detect truncation.

probe() {
    echo "@@$1@@"
    shift
    "$@" 2>&1
    echo "@@rc=$?@@"
}

# --- identity ---
probe os-release cat /etc/os-release
probe virt systemd-detect-virt

# --- firewall backends ---
probe ufw-installed dpkg-query -W -f=${Status} ufw
probe ufw-status ufw status
probe nft-installed dpkg-query -W -f=${Status} nftables
probe nft-active systemctl is-active nftables
probe nft-ruleset nft list ruleset
probe iptables-save iptables-save

# --- sshd effective config (root required) ---
probe sshd-effective sshd -T

# --- network ---
probe listening ss -lntup

echo "@@end@@"