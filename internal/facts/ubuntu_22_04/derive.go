package ubuntu2204

import (
	"fmt"
	"go-scan-compliance/internal/facts"
	"strings"
)

// Derive turns raw probe sections into semantic facts.
// Golden rule: absent is better than wrong — a fact is only emitted
// when the evidence is unambiguous; otherwise the key stays missing
// and the reason goes into errs.
func Derive(sections map[string]facts.Section) (facts map[string]string, errs map[string]string) {
	facts = make(map[string]string)
	errs = make(map[string]string)

	deriveOS(sections, facts, errs)
	deriveFirewall(sections, facts, errs)
	return facts, errs
}

func deriveOS(sections map[string]facts.Section, facts, errs map[string]string) {
	// --- os-release ---
	sec, ok := sections["os-release"]
	if !ok || sec.RC != 0 {
		errs["os.platform"] = "os-release probe missing or failed"
	} else {
		for _, line := range strings.Split(sec.Output, "\n") {
			if v, found := strings.CutPrefix(line, "ID="); found {
				facts["os.platform"] = strings.Trim(v, `"`)
			}
			if v, found := strings.CutPrefix(line, "VERSION_ID="); found {
				facts["os.version"] = strings.Trim(v, `"`)
			}
		}
	}

	// --- virt ---
	if sec, ok := sections["virt"]; ok {
		switch {
		case sec.RC == 0:
			facts["os.virtualization"] = strings.TrimSpace(sec.Output)
		case sec.RC == 1:
			facts["os.virtualization"] = "none" // bare metal
		}
		// rc khác: không emit — không chắc
	}
}

func deriveFirewall(sections map[string]facts.Section, facts, errs map[string]string) {
	// --- installed flags: dpkg-query nói hết qua exit code ---
	for _, probe := range []struct {
		section string
		fact    string
	}{
		{"ufw-installed", "firewall.ufw.installed"},
		{"nft-installed", "firewall.nft.installed"},
	} {
		sec, ok := sections[probe.section]
		switch {
		case !ok:
			errs[probe.fact] = probe.section + " probe missing"
		case sec.RC == 1:
			facts[probe.fact] = "false" // package chưa từng cài
		case sec.RC != 0:
			errs[probe.fact] = fmt.Sprintf("dpkg-query unexpected rc=%d", sec.RC)
		default:
			// rc=0 alone is NOT proof of installation: a removed-but-not-purged
			// package still returns rc=0 with status "deinstall ok config-files"
			// and an empty version. Only the Status field tells the truth.
			switch status := strings.TrimSpace(sec.Output); {
			case strings.Contains(status, "install ok installed"):
				facts[probe.fact] = "true"
			case strings.Contains(status, "deinstall"), strings.Contains(status, "not-installed"):
				facts[probe.fact] = "false"
			default:
				errs[probe.fact] = "unrecognized dpkg status: " + status
			}
		}
	}

	// --- ufw active ---
	sec, ok := sections["ufw-status"]
	switch {
	case !ok:
		errs["firewall.ufw.active"] = "ufw-status probe missing"
	case sec.RC != 0:
		errs["firewall.ufw.active"] = fmt.Sprintf("ufw status rc=%d", sec.RC)
	case strings.Contains(sec.Output, "Status: active"):
		facts["firewall.ufw.active"] = "true"
	case strings.Contains(sec.Output, "Status: inactive"):
		facts["firewall.ufw.active"] = "false"
	default:
		errs["firewall.ufw.active"] = "unrecognized ufw status output"
	}

	// --- nft active ---
	sec, ok = sections["nft-active"]
	switch {
	case !ok:
		errs["firewall.nft.active"] = "nft-active probe missing"
	case sec.RC == 127:
		errs["firewall.nft.active"] = "systemctl not found"
	default:
		out := strings.TrimSpace(sec.Output)
		switch out {
		case "active":
			facts["firewall.nft.active"] = "true"
		case "inactive", "failed":
			facts["firewall.nft.active"] = "false"
		default:
			errs["firewall.nft.active"] = "unrecognized is-active output: " + out
		}
	}

	// suy luận an toàn: package không cài thì chắc chắn không active,
	// kể cả khi probe trạng thái service không chạy được (binary thiếu)
	if facts["firewall.ufw.installed"] == "false" {
		if _, ok := facts["firewall.ufw.active"]; !ok {
			delete(errs, "firewall.ufw.active")
			facts["firewall.ufw.active"] = "false"
		}
	}
	if facts["firewall.nft.installed"] == "false" {
		if _, ok := facts["firewall.nft.active"]; !ok {
			delete(errs, "firewall.nft.active")
			facts["firewall.nft.active"] = "false"
		}
	}

	// --- tổng hợp: active_backend ---
	// CHỈ suy từ ufw.active + nft.active. TUYỆT ĐỐI không nhìn nft-ruleset
	// hay iptables-save: ufw đổ rules vào nftables backend nên ruleset
	// non-empty KHÔNG có nghĩa nftables là backend.
	ufwActive, ufwOK := facts["firewall.ufw.active"]
	nftActive, nftOK := facts["firewall.nft.active"]
	if !ufwOK || !nftOK {
		// một đầu vắng mặt → không đoán, key không tồn tại
		errs["firewall.active_backend"] = "cannot determine: ufw or nft active state unknown"
		return
	}
	switch {
	case ufwActive == "true" && nftActive == "true":
		facts["firewall.active_backend"] = "conflict"
	case ufwActive == "true":
		facts["firewall.active_backend"] = "ufw"
	case nftActive == "true":
		facts["firewall.active_backend"] = "nftables"
	default:
		facts["firewall.active_backend"] = "none"
	}
}
