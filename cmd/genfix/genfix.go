package genfix

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"go-scan-compliance/internal/audit"
	"go-scan-compliance/internal/benchmark"
	"go-scan-compliance/internal/remediation"
	"go-scan-compliance/internal/target"
	"go-scan-compliance/internal/workerpool"
)

// Cmd is the genfix subcommand; register it on the root command.
var Cmd = &cobra.Command{
	Use:   "genfix",
	Short: "Generate bash scripts (fix, fail, ...) for benchmark rules",
	Long: `Read remediation text from a benchmark XML and have a pool of AI agents
(each calling the devin CLI) write one bash script per rule.

The prompt comes from --mode, i.e. internal/remediation/prompts/<mode>.tmpl:
  fix   apply the remediation (default, output in fixes/)
  fail  break the rule on a test VM so the audit reports FAIL (output in fails/)
Add a .tmpl file to add a mode, or pass --prompt-file to try a prompt without rebuilding.

Output: --out/<rule>_<title>.sh plus <mode>-all.sh, which runs every AUTO script
in benchmark order and lists the MANUAL ones that need a human.

While generation is running you can scale the agent pool from the terminal:
  workers +3   add 3 agents
  workers -2   remove 2 agents (they stop after their current job)
  workers      show the current number of agents`,
	Example: `  go-scan-compliance genfix
  go-scan-compliance genfix --mode fail
  go-scan-compliance genfix --mode fix --prompt-file my-prompt.tmpl --out fixes-test
  go-scan-compliance genfix --agents 4 --model swe-2-flash-max`,
	RunE: runGenfix,
}

func init() {
	f := Cmd.Flags()
	f.String("benchmark", "ubuntu_22.04", "Benchmark name; resolves to benchmarks/<name>/benchmark.xml")
	f.String("mode", "fix", "Prompt mode: "+strings.Join(remediation.Modes(), ", "))
	f.String("prompt-file", "", "Use this prompt template instead of the built-in one for --mode")
	f.String("out", "", "Output directory (default: fixes for --mode fix, <mode>s otherwise)")
	f.Int("agents", 2, "Number of AI agents (workers) in the pool")
	f.String("devin", "devin", "Path to the devin CLI")
	f.String("model", "swe-2-high", "Model passed to devin --model (free model by default, list with: devin models)")
	f.Duration("timeout", 5*time.Minute, "Timeout for one devin call")
	f.Int("retries", 1, "Retries when devin output has no script or fails bash -n")
	f.Bool("force", false, "Regenerate scripts that already exist in --out")
	f.Int("limit", 0, "Only process the first N rules (0 = all)")
	f.Bool("only-audited", false, "Only rules that have audit commands (COMMANDEXECUTE), i.e. the ones audit.sh can check")
	f.Bool("allow-incomplete", false, "Write <mode>-all.sh even when some rules failed or are missing (they are skipped in the run-all script)")
}

func keepAudited(benchPath string, rules []benchmark.Rule) ([]benchmark.Rule, error) {
	checks, err := audit.Load(benchPath)
	if err != nil {
		return nil, err
	}
	audited := map[string]bool{}
	for _, c := range checks {
		if len(c.Commands) > 0 {
			audited[c.Number] = true
		}
	}
	kept := rules[:0]
	for _, r := range rules {
		if audited[r.Number] {
			kept = append(kept, r)
		}
	}
	return kept, nil
}

func validateUniqueRuleNumbers(rules []benchmark.Rule) error {
	seen := make(map[string]bool, len(rules))
	duplicates := map[string]bool{}
	for _, rule := range rules {
		if seen[rule.Number] {
			duplicates[rule.Number] = true
			continue
		}
		seen[rule.Number] = true
	}
	if len(duplicates) == 0 {
		return nil
	}

	list := make([]string, 0, len(duplicates))
	for number := range duplicates {
		list = append(list, number)
	}
	sort.Strings(list)
	return fmt.Errorf("duplicate rule numbers in benchmark: %s", strings.Join(list, ", "))
}

func runGenfix(cmd *cobra.Command, args []string) error {
	flags := cmd.Flags()
	benchName, _ := flags.GetString("benchmark")
	benchPath := target.Resolve(benchName).XML
	outDir, _ := flags.GetString("out")
	mode, _ := flags.GetString("mode")
	promptFile, _ := flags.GetString("prompt-file")
	agents, _ := flags.GetInt("agents")
	devinBin, _ := flags.GetString("devin")
	model, _ := flags.GetString("model")
	timeout, _ := flags.GetDuration("timeout")
	retries, _ := flags.GetInt("retries")
	force, _ := flags.GetBool("force")
	limit, _ := flags.GetInt("limit")
	onlyAudited, _ := flags.GetBool("only-audited")
	allowIncomplete, _ := flags.GetBool("allow-incomplete")

	prompt, err := remediation.LoadPrompt(mode, promptFile)
	if err != nil {
		return err
	}
	if outDir == "" {
		outDir = mode + "s"
		if mode == "fix" {
			outDir = "fixes"
		}
		outDir = filepath.Join(outDir, benchName)
	}

	rules, err := benchmark.Load(benchPath)
	if err != nil {
		return err
	}
	if onlyAudited {
		if rules, err = keepAudited(benchPath, rules); err != nil {
			return err
		}
	}
	if limit > 0 && limit < len(rules) {
		rules = rules[:limit]
	}
	if len(rules) == 0 {
		return fmt.Errorf("no rules selected")
	}
	if err := validateUniqueRuleNumbers(rules); err != nil {
		return err
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return fmt.Errorf("create %s: %w", outDir, err)
	}
	log.Printf("loaded %d rules with a solution from %s, mode %s", len(rules), benchPath, mode)

	agent := remediation.Agent{
		Prompt:   prompt,
		OutDir:   outDir,
		DevinBin: devinBin,
		Model:    model,
		Timeout:  timeout,
		Retries:  retries,
		Force:    force,
	}
	engine := workerpool.NewEngine[benchmark.Rule, remediation.Script](cmd.Context(), agents, agent)
	fmt.Println(`type "workers +N" or "workers -N" while generating to scale the agent pool`)
	go watchWorkerCommands(os.Stdin, engine.Controller())

	results := make([]workerpool.Result[benchmark.Rule, remediation.Script], 0, len(rules))
	collected := make(chan struct{})
	go func() {
		defer close(collected)
		for r := range engine.Results() {
			results = append(results, r)
		}
	}()

	for _, rule := range rules {
		if !engine.Consume(rule) {
			break
		}
	}
	engine.Close()
	<-collected
	sort.Slice(results, func(i, j int) bool { return results[i].Job.Order < results[j].Job.Order })

	scripts := make([]remediation.Script, 0, len(results))
	byStatus := map[remediation.Status]int{}
	byAgent := map[int]int{}
	seen := make(map[string]bool, len(results))
	failedRules := []string{}

	existing, failed := 0, 0
	for _, r := range results {
		seen[r.Job.Number] = true

		if r.Err != nil {
			failed++
			failedRules = append(failedRules, r.Job.Number)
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

	missingRules := []string{}
	for _, rule := range rules {
		if !seen[rule.Number] {
			missingRules = append(missingRules, rule.Number)
		}
	}

	printSummary(scripts, outDir, byStatus, byAgent, existing, failed)

	if len(missingRules) > 0 {
		log.Printf("missing results for %d rules: %s", len(missingRules), strings.Join(missingRules, ", "))
	}
	if len(failedRules) > 0 {
		log.Printf("failed rules: %s", strings.Join(failedRules, ", "))
	}

	if err := cmd.Context().Err(); err != nil {
		return fmt.Errorf("generation interrupted; %s-all.sh not updated: %w", mode, err)
	}

	if len(missingRules) > 0 || failed > 0 {
		if !allowIncomplete {
			return fmt.Errorf(
				"generation incomplete: %d missing, %d failed; %s-all.sh not updated (use --allow-incomplete to skip failed rules)",
				len(missingRules), failed, mode,
			)
		}
		log.Printf("WARNING: writing incomplete %s-all.sh; %d rules are not covered: %s",
			mode, len(missingRules)+len(failedRules), strings.Join(append(missingRules, failedRules...), ", "))
	}

	runAll, err := remediation.WriteRunAll(outDir, mode, scripts)
	if err != nil {
		return err
	}

	fmt.Printf("run all AUTO scripts: sudo bash %s\n", filepath.ToSlash(runAll))
	return nil
}

func printSummary(scripts []remediation.Script, outDir string, byStatus map[remediation.Status]int, byAgent map[int]int, existing, failed int) {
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
}
