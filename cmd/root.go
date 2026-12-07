package cmd

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"go-scan-compliance/cmd/apply"
	"go-scan-compliance/cmd/facts"
	"go-scan-compliance/cmd/fetch"
	"go-scan-compliance/cmd/genaudit"
	"go-scan-compliance/cmd/genfix"
	"go-scan-compliance/cmd/plan"
	"go-scan-compliance/cmd/scp"
	"go-scan-compliance/cmd/ssh"
)

var rootCmd = &cobra.Command{
	Use:   "go-scan-compliance",
	Short: "Tools to scan and remediate CIS benchmark findings",
	Long: `go-scan-compliance groups the compliance tools for our services.

Each command is a separate service:
  genfix    generate bash remediation scripts from a benchmark XML
  genaudit  generate audit.sh that checks every benchmark rule (PASS/FAIL)
  ssh       run a command on a remote server over ssh
  scp       copy the generated scripts to a remote server
  fetch     download files (e.g. audit.log) from a remote server
`,
	SilenceUsage: true,
}

func init() {
	rootCmd.AddCommand(genfix.Cmd)
	rootCmd.AddCommand(genaudit.Cmd)
	rootCmd.AddCommand(plan.Cmd)
	rootCmd.AddCommand(ssh.Cmd)
	rootCmd.AddCommand(scp.Cmd)
	rootCmd.AddCommand(fetch.Cmd)
	rootCmd.AddCommand(facts.Cmd)
	rootCmd.AddCommand(apply.Cmd)
}

// Execute runs the root command. Call it from main().
func Execute() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := rootCmd.ExecuteContext(ctx); err != nil {
		os.Exit(1)
	}
}
