package fetch

import (
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	goscp "github.com/bramvdbogaerde/go-scp"
	"github.com/spf13/cobra"

	sshcmd "go-scan-compliance/cmd/ssh"
)

// Cmd downloads files (e.g. audit.log, fix-all.log) from a remote server.
var Cmd = &cobra.Command{
	Use:   "fetch",
	Short: "Download files (e.g. audit.log, fix-all.log) from a remote server",
	Example: `  go-scan-compliance fetch --host <server-ip>
  go-scan-compliance fetch --host <server-ip> --src /home/ubuntu/audits/audit.log --src /home/ubuntu/fixes/fix-all.log --dest reports`,
	RunE: fetch,
}

func init() {
	sshcmd.AddConnFlags(Cmd)
	f := Cmd.Flags()
	f.StringSlice("src", []string{"/home/ubuntu/audits/audit.log"}, "Remote file to download (repeatable)")
	f.String("dest", "reports", "Local folder for the downloaded files")
}

func fetch(cmd *cobra.Command, args []string) error {
	srcs, _ := cmd.Flags().GetStringSlice("src")
	dest, _ := cmd.Flags().GetString("dest")
	host, _ := cmd.Flags().GetString("host")

	conn, err := sshcmd.ConnFromFlags(cmd)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dest, 0o755); err != nil {
		return err
	}

	client := goscp.NewClient(conn.Addr, conn.Config)
	if err := client.Connect(); err != nil {
		return fmt.Errorf("connect %s: %w", conn.Addr, err)
	}
	defer client.Close()

	// host_YYYYMMDD-HHMMSS_<file>: one name per run, so earlier downloads are kept.
	prefix := strings.ReplaceAll(host, ":", "_") + "_" + time.Now().Format("20060102-150405") + "_"
	failed := 0
	for _, src := range srcs {
		local := filepath.Join(dest, prefix+path.Base(src))
		if err := download(cmd.Context(), &client, src, local); err != nil {
			failed++
			fmt.Fprintf(os.Stderr, "fetch %s: %v\n", src, err)
			continue
		}
		fmt.Printf("%s:%s -> %s\n", host, src, local)
	}
	if failed > 0 {
		return fmt.Errorf("%d files failed to download", failed)
	}
	return nil
}

func download(ctx context.Context, client *goscp.Client, remote, local string) error {
	f, err := os.Create(local)
	if err != nil {
		return err
	}
	err = client.CopyFromRemote(ctx, f, remote)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(local)
	}
	return err
}
