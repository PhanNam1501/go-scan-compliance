package genaudit

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"go-scan-compliance/internal/audit"
	"go-scan-compliance/internal/target"
)

// Cmd generates one audit script from the benchmark COMMANDEXECUTE checks.
var Cmd = &cobra.Command{
	Use:     "genaudit",
	Short:   "Generate audit.sh that checks every benchmark rule (PASS/FAIL)",
	Example: `  go-scan-compliance genaudit --out audits`,
	RunE:    genaudit,
}

func init() {
	f := Cmd.Flags()
	f.String("benchmark", "ubuntu_22.04", "Benchmark name; resolves to benchmarks/<name>/benchmark.xml")
	f.String("out", "", "Output folder for audit.sh (default: audits/<benchmark>)")
}

func genaudit(cmd *cobra.Command, args []string) error {
	benchName, _ := cmd.Flags().GetString("benchmark")
	out, _ := cmd.Flags().GetString("out")
	paths := target.Resolve(benchName)
	if out == "" {
		out = paths.AuditDir
	}

	checks, err := audit.Load(paths.XML)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	path := filepath.Join(out, "audit.sh")
	if err := audit.WriteScript(path, checks); err != nil {
		return err
	}
	fmt.Printf("wrote %s (%d rules)\n", path, len(checks))
	return nil
}
