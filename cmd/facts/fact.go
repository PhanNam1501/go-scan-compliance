package facts

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"
	gossh "golang.org/x/crypto/ssh"

	"go-scan-compliance/cmd/ssh"
	"go-scan-compliance/internal/facts"
	debian12 "go-scan-compliance/internal/facts/debian_12"
	ubuntu2204 "go-scan-compliance/internal/facts/ubuntu_22_04"
)

// Cmd is the facts subcommand; register it on the root command.
var Cmd = &cobra.Command{
	Use:   "facts",
	Short: "Probe a server read-only and write facts/<host>_<timestamp>.json",
	RunE:  run,
}

func init() {
	// Reuses the shared connection flags and auth from cmd/ssh:
	// --host --port --user --keyfile --known-hosts --insecure --timeout
	ssh.AddConnFlags(Cmd)
	Cmd.Flags().String("benchmark", "ubuntu_22.04", "Benchmark target selecting probe script and derive logic")
}

// target bundles everything a benchmark target needs: what to probe
// and how to interpret the result.
type target struct {
	probeScript string
	derive      func(map[string]facts.Section) (map[string]string, map[string]string)
}

// selectTarget wires each supported benchmark to its probe + derive.
// Adding a new platform/benchmark = adding one case here.
func selectTarget(benchmark string) (target, error) {
	switch benchmark {
	case "ubuntu_22.04":
		return target{probeScript: ubuntu2204.ProbeScript, derive: ubuntu2204.Derive}, nil
	case "debian_12":
		return target{probeScript: debian12.ProbeScript, derive: debian12.Derive}, nil
	default:
		return target{}, fmt.Errorf("unsupported benchmark %q (supported: ubuntu_22.04, debian_12)", benchmark)
	}
}

func run(cmd *cobra.Command, args []string) error {
	benchmark, _ := cmd.Flags().GetString("benchmark")
	tgt, err := selectTarget(benchmark)
	if err != nil {
		return err
	}

	conn, err := ssh.ConnFromFlags(cmd)
	if err != nil {
		return err
	}

	client, err := gossh.Dial("tcp", conn.Addr, conn.Config)
	if err != nil {
		return fmt.Errorf("connect %s: %w", conn.Addr, err)
	}
	defer client.Close()

	fmt.Printf("connected to %s\n", conn.Addr)

	session, err := client.NewSession()
	if err != nil {
		return fmt.Errorf("open session: %w", err)
	}
	defer session.Close()

	session.Stdin = strings.NewReader(tgt.probeScript)

	var stdout bytes.Buffer
	session.Stdout = &stdout

	var stderr bytes.Buffer
	session.Stderr = &stderr

	if err := session.Run("sudo sh -s"); err != nil {
		return fmt.Errorf("probe failed: %w: %s", err, stderr.String())
	}

	raw := stdout.String()

	sections, err := facts.ParseSections(strings.NewReader(raw))
	if err != nil {
		return fmt.Errorf("parse probe output: %w", err)
	}

	derived, errMap := tgt.derive(sections)
	fmt.Printf("\nderived %d facts:\n", len(derived))
	keys := make([]string, 0, len(derived))
	for k := range derived {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Printf("  %s = %s\n", k, derived[k])
	}
	for k, v := range errMap {
		fmt.Printf("  ! %s: %s\n", k, v)
	}

	host, _ := cmd.Flags().GetString("host")
	now := time.Now()
	out := map[string]any{
		"host":         host,
		"collected_at": now.UTC().Format(time.RFC3339),
		"benchmark":    benchmark,
		"facts":        derived,
		"errors":       errMap,
	}

	data, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal facts: %w", err)
	}

	// facts are namespaced per benchmark like fixes/ and audits/: a host
	// scanned for two benchmarks must not mix its envelopes in one pile.
	dir := "facts/" + benchmark
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create facts dir: %w", err)
	}
	base := fmt.Sprintf("%s/%s_%s", dir, host, now.Format("20060102-150405"))

	// raw probe output goes alongside the json: evidence for debugging
	// derive without re-probing the server.
	if err := os.WriteFile(base+".raw.txt", []byte(raw), 0o644); err != nil {
		return fmt.Errorf("write %s.raw.txt: %w", base, err)
	}
	if err := os.WriteFile(base+".json", data, 0o644); err != nil {
		return fmt.Errorf("write %s.json: %w", base, err)
	}

	fmt.Printf("\nwrote %s.json and %s.raw.txt\n", base, base)
	return nil
}
