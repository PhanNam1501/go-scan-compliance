package genfix

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/spf13/cobra"

	"go-scan-compliance/internal/benchmark"
	"go-scan-compliance/internal/remediation"
	"go-scan-compliance/internal/workerpool"
)

// Cmd is the genfix subcommand; register it on the root command.
var Cmd = &cobra.Command{
	Use:   "genfix",
	Short: "Generate bash fix scripts for benchmark rules",
	Long: `Read remediation text from a benchmark XML and have a pool of AI agents
(each calling the devin CLI) write one bash fix script per rule.

Output: -out/<rule>_<title>.sh plus fix-all.sh, which runs every AUTO script
in benchmark order and lists the MANUAL ones that need a human.`,
	Example: `  go-scan-compliance genfix
  go-scan-compliance genfix --agents 4 --model swe-2-flash-max
  go-scan-compliance genfix --benchmark benchmarks/generated_benchmark.xml --out fixes`,
	RunE: runGenfix,
}

func init() {
	f := Cmd.Flags()
	f.String("benchmark", "benchmarks/generated_benchmark.xml", "Path to benchmark XML")
	f.String("out", "fixes", "Output directory for the generated bash scripts")
	f.Int("agents", 2, "Number of AI agents (workers) in the pool")
	f.String("devin", "devin", "Path to the devin CLI")
	f.String("model", "swe-2-high", "Model passed to devin --model (free model by default, list with: devin models)")
	f.Duration("timeout", 5*time.Minute, "Timeout for one devin call")
	f.Int("retries", 1, "Retries when devin output has no script or fails bash -n")
	f.Bool("force", false, "Regenerate scripts that already exist in --out")
	f.Int("limit", 0, "Only process the first N rules (0 = all)")
}

func runGenfix(cmd *cobra.Command, args []string) error {
	flags := cmd.Flags()
	benchPath, _ := flags.GetString("benchmark")
	outDir, _ := flags.GetString("out")
	agents, _ := flags.GetInt("agents")
	devinBin, _ := flags.GetString("devin")
	model, _ := flags.GetString("model")
	timeout, _ := flags.GetDuration("timeout")
	retries, _ := flags.GetInt("retries")
	force, _ := flags.GetBool("force")
	limit, _ := flags.GetInt("limit")

	rules, err := benchmark.Load(benchPath)
	if err != nil {
		return err
	}
	if limit > 0 && limit < len(rules) {
		rules = rules[:limit]
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return fmt.Errorf("create %s: %w", outDir, err)
	}
	log.Printf("loaded %d rules with a solution from %s", len(rules), benchPath)

	agent := remediation.Agent{
		OutDir:   outDir,
		DevinBin: devinBin,
		Model:    model,
		Timeout:  timeout,
		Retries:  retries,
		Force:    force,
	}
	results := workerpool.Run[benchmark.Rule, remediation.Script](cmd.Context(), agents, rules, agent)
	sort.Slice(results, func(i, j int) bool { return results[i].Job.Order < results[j].Job.Order })

	scripts := make([]remediation.Script, 0, len(results))
	byStatus := map[remediation.Status]int{}
	byAgent := map[int]int{}
	existing, failed := 0, 0
	for _, r := range results {
		if r.Err != nil {
			failed++
			log.Printf("FAILED %s (agent-%d): %v", r.Job.Number, r.WorkerID, r.Err)
			continue
		}
		scripts = append(scripts, r.Value)
		byStatus[r.Value.Status]++
		if r.Value.Existing {
			existing++
		} else {
			byAgent[r.WorkerID]++
		}
	}

	runAll, err := remediation.WriteRunAll(outDir, scripts)
	if err != nil {
		return err
	}

	fmt.Printf("\n%d scripts in %s (AUTO %d, MANUAL %d, already existed %d, failed %d)\n",
		len(scripts), outDir, byStatus[remediation.Auto], byStatus[remediation.Manual], existing, failed)
	ids := make([]int, 0, len(byAgent))
	for id := range byAgent {
		ids = append(ids, id)
	}
	sort.Ints(ids)
	for _, id := range ids {
		fmt.Printf("agent-%d generated %d scripts\n", id, byAgent[id])
	}
	if failed > 0 {
		fmt.Println("re-run the same command to retry the failed rules")
	}
	fmt.Printf("run all AUTO fixes: sudo bash %s\n", filepath.ToSlash(runAll))
	return nil
}
