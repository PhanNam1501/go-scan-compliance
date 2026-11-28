package scp

import (
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"

	goscp "github.com/bramvdbogaerde/go-scp"
	"github.com/spf13/cobra"

	sshcmd "go-scan-compliance/cmd/ssh"
)

// Cmd copies the generated fix scripts to a remote server.
var Cmd = &cobra.Command{
	Use:     "scp",
	Short:   "Copy the generated fix scripts to a remote server",
	Example: `  go-scan-compliance scp --host 10.90.0.113 --src fixes --dest /home/ubuntu/fixes`,
	RunE:    send,
}

func init() {
	sshcmd.AddConnFlags(Cmd)
	f := Cmd.Flags()
	f.String("src", "fixes", "Local folder with the scripts to copy")
	f.String("dest", "/home/ubuntu/", "Destination folder on the server (must exist)")
}

func send(cmd *cobra.Command, args []string) error {
	src, _ := cmd.Flags().GetString("src")
	dest, _ := cmd.Flags().GetString("dest")

	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	conn, err := sshcmd.ConnFromFlags(cmd)
	if err != nil {
		return err
	}

	client := goscp.NewClient(conn.Addr, conn.Config)
	if err := client.Connect(); err != nil {
		return fmt.Errorf("connect %s: %w", conn.Addr, err)
	}
	defer client.Close()

	copied, failed := 0, 0
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		remote := path.Join(dest, e.Name())
		if err := copyFile(cmd.Context(), &client, filepath.Join(src, e.Name()), remote); err != nil {
			failed++
			fmt.Fprintf(os.Stderr, "copy %s: %v\n", e.Name(), err)
			continue
		}
		copied++
	}

	fmt.Printf("copied %d files to %s:%s\n", copied, conn.Addr, dest)
	if failed > 0 {
		return fmt.Errorf("%d files failed to copy", failed)
	}
	return nil
}

func copyFile(ctx context.Context, client *goscp.Client, local, remote string) error {
	f, err := os.Open(local)
	if err != nil {
		return err
	}
	defer f.Close()
	return client.CopyFromFile(ctx, *f, remote, "0755")
}
