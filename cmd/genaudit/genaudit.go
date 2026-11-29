package genaudit

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"go-scan-compliance/internal/audit"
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
	f.String("benchmark", "benchmarks/generated_benchmark.xml", "Benchmark XML file")
	f.String("out", "audits", "Output folder for audit.sh")
}

func genaudit(cmd *cobra.Command, args []string) error {
	benchmark, _ := cmd.Flags().GetString("benchmark")
	out, _ := cmd.Flags().GetString("out")

	checks, err := audit.Load(benchmark)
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
