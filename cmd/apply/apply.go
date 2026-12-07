// Package apply executes a remediation plan on a server: it audits the
// baseline, copies the plan's apply.sh plus the fix scripts over, runs them,
// audits again and downloads the evidence. It only runs what plan decided —
// nothing is decided at runtime here.
package apply

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	goscp "github.com/bramvdbogaerde/go-scp"
	"github.com/spf13/cobra"
	gossh "golang.org/x/crypto/ssh"

	"go-scan-compliance/cmd/ssh"
	"go-scan-compliance/internal/target"
)

// Cmd is the apply subcommand; register it on the root command.
var Cmd = &cobra.Command{
	Use:   "apply",
	Short: "Run the plan's apply.sh on a server, with audit before/after evidence",
	Example: `  go-scan-compliance apply --benchmark debian_12 --host <ip> --user debian`,
	RunE: run,
}

var remoteDir = "scancompliance"

func init() {
	ssh.AddConnFlags(Cmd)
	Cmd.Flags().String("benchmark", "ubuntu_22.04", "Benchmark name; must match the plan and fixes")
	Cmd.Flags().String("plan", "plan", "Directory with apply.sh written by the plan command")
	Cmd.Flags().String("reports", "reports", "Local directory the audit/apply logs are downloaded into")
}

func run(cmd *cobra.Command, args []string) error {
	benchName, _ := cmd.Flags().GetString("benchmark")
	planDir, _ := cmd.Flags().GetString("plan")
	reportsDir, _ := cmd.Flags().GetString("reports")
	host, _ := cmd.Flags().GetString("host")
	user, _ := cmd.Flags().GetString("user")

	paths := target.Resolve(benchName)
	applyScript := filepath.Join(planDir, "apply.sh")
	if _, err := os.Stat(applyScript); err != nil {
		return fmt.Errorf("no %s — run the plan command first", applyScript)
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

	home := "/home/" + user
	if user == "root" {
		home = "/root"
	}
	dest := home + "/" + remoteDir

	// 1. prepare remote dir and copy everything needed
	mustSSH(client, "mkdir -p "+dest)

	scpClient := goscp.NewClient(conn.Addr, conn.Config)
	if err := scpClient.Connect(); err != nil {
		return fmt.Errorf("scp connect %s: %w", conn.Addr, err)
	}
	defer scpClient.Close()

	// one tarball over the wire instead of one scp round-trip per script —
	// 300+ individual copies take minutes, this takes seconds.
	fmt.Println("packing scripts...")
	bundle, err := buildBundle(paths.FixesDir, filepath.Join(paths.AuditDir, "audit.sh"), applyScript)
	if err != nil {
		return err
	}
	defer os.Remove(bundle)
	fmt.Println("copying bundle...")
	if err := scpCopy(cmd, &scpClient, bundle, dest+"/bundle.tar.gz"); err != nil {
		return fmt.Errorf("copy bundle: %w", err)
	}
	if err := mustSSH(client, fmt.Sprintf("cd %s && tar xzf bundle.tar.gz && rm bundle.tar.gz", dest)); err != nil {
		return fmt.Errorf("extract bundle on server: %w", err)
	}

	// 2. baseline audit
	fmt.Println("auditing baseline...")
	if err := sshRun(client, fmt.Sprintf("cd %s && sudo LOG=%s/audit-before.log bash audit.sh > audit-before.out 2>&1; true", dest, dest)); err != nil {
		return fmt.Errorf("baseline audit: %w", err)
	}

	// 3. run the plan
	fmt.Println("running apply.sh (this takes a while)...")
	start := time.Now()
	if err := sshRun(client, fmt.Sprintf("cd %s && sudo bash apply.sh", dest)); err != nil {
		// apply.sh exits nonzero when scripts fail; the evidence is in the logs,
		// so continue to the after-audit rather than aborting the whole run.
		fmt.Fprintf(os.Stderr, "apply.sh reported failures: %v\n", err)
	}
	fmt.Printf("apply finished in %s\n", time.Since(start).Round(time.Second))

	// 4. audit after
	fmt.Println("auditing after...")
	if err := sshRun(client, fmt.Sprintf("cd %s && sudo LOG=%s/audit-after.log bash audit.sh > audit-after.out 2>&1; true", dest, dest)); err != nil {
		return fmt.Errorf("after audit: %w", err)
	}

	// 5. download evidence
	local := filepath.Join(reportsDir, host)
	if err := os.MkdirAll(local, 0o755); err != nil {
		return err
	}
	for _, f := range []string{"audit-before.out", "audit-after.out", "apply.log"} {
		if err := download(client, path.Join(dest, f), filepath.Join(local, f)); err != nil {
			fmt.Fprintf(os.Stderr, "download %s: %v\n", f, err)
		}
	}

	// 6. diff
	return printDiff(local)
}

func mustSSH(client *gossh.Client, command string) error {
	sess, err := client.NewSession()
	if err != nil {
		return err
	}
	defer sess.Close()
	var stderr bytes.Buffer
	sess.Stderr = &stderr
	if err := sess.Run(command); err != nil {
		return fmt.Errorf("%s: %w: %s", command, err, stderr.String())
	}
	return nil
}

func sshRun(client *gossh.Client, command string) error {
	sess, err := client.NewSession()
	if err != nil {
		return err
	}
	defer sess.Close()
	sess.Stdout = os.Stdout
	sess.Stderr = os.Stderr
	return sess.Run(command)
}

func scpCopy(cmd *cobra.Command, client *goscp.Client, localPath, remotePath string) error {
	f, err := os.Open(localPath)
	if err != nil {
		return err
	}
	defer f.Close()
	return client.CopyFromFile(cmd.Context(), *f, remotePath, "0755")
}

// buildBundle tars the fix scripts, audit.sh and apply.sh into one gzip
// archive in a temp file and returns its path.
func buildBundle(fixesDir, auditScript, applyScript string) (string, error) {
	tmp, err := os.CreateTemp("", "apply-bundle-*.tar.gz")
	if err != nil {
		return "", err
	}
	gz := gzip.NewWriter(tmp)
	tw := tar.NewWriter(gz)

	addFile := func(src, name string) error {
		data, err := os.ReadFile(src)
		if err != nil {
			return err
		}
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(data))}); err != nil {
			return err
		}
		_, err = tw.Write(data)
		return err
	}

	entries, err := os.ReadDir(fixesDir)
	if err != nil {
		tmp.Close()
		return "", err
	}
	count := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sh") {
			continue
		}
		if err := addFile(filepath.Join(fixesDir, e.Name()), e.Name()); err != nil {
			tmp.Close()
			return "", err
		}
		count++
	}
	if err := addFile(auditScript, "audit.sh"); err != nil {
		tmp.Close()
		return "", err
	}
	if err := addFile(applyScript, "apply.sh"); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tw.Close(); err != nil {
		tmp.Close()
		return "", err
	}
	if err := gz.Close(); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	fmt.Printf("bundled %d fix scripts\n", count)
	return tmp.Name(), nil
}

// download pulls a remote file by cat-ing it over ssh — simpler than the
// scp download API and fine for audit logs of this size. Files contain
// sensitive server state, hence 0600.
func download(client *gossh.Client, remotePath, localPath string) error {
	sess, err := client.NewSession()
	if err != nil {
		return err
	}
	defer sess.Close()
	var stdout bytes.Buffer
	sess.Stdout = &stdout
	if err := sess.Run("sudo cat " + remotePath); err != nil {
		return err
	}
	return os.WriteFile(localPath, stdout.Bytes(), 0o600)
}

// failSet parses an audit output file into the set of FAILed rule numbers.
func failSet(path string) map[string]bool {
	fails := map[string]bool{}
	data, err := os.ReadFile(path)
	if err != nil {
		return fails
	}
	for _, line := range strings.Split(string(data), "\n") {
		if num, ok := strings.CutPrefix(line, "FAIL "); ok {
			fails[strings.Fields(num)[0]] = true
		}
	}
	return fails
}

func printDiff(local string) error {
	before := failSet(filepath.Join(local, "audit-before.out"))
	after := failSet(filepath.Join(local, "audit-after.out"))

	fixed, regressions, still := []string{}, []string{}, []string{}
	for num := range before {
		if !after[num] {
			fixed = append(fixed, num)
		}
	}
	for num := range after {
		if !before[num] {
			regressions = append(regressions, num)
		} else {
			still = append(still, num)
		}
	}
	sort.Strings(fixed)
	sort.Strings(regressions)
	sort.Strings(still)

	fmt.Printf("\n=== audit diff ===\nbefore: %d FAIL → after: %d FAIL\n", len(before), len(after))
	fmt.Printf("fixed: %d, still failing: %d, regressions: %d\n", len(fixed), len(still), len(regressions))
	if len(regressions) > 0 {
		fmt.Println("REGRESSIONS (was PASS, now FAIL):")
		for _, n := range regressions {
			fmt.Println("  " + n)
		}
	}
	fmt.Printf("evidence in %s\n", local)
	if len(regressions) > 0 {
		return fmt.Errorf("%d regressions detected", len(regressions))
	}
	return nil
}
