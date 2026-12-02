package ssh

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	gossh "golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// Cmd runs a command on a remote server over ssh.
var Cmd = &cobra.Command{
	Use:   "ssh",
	Short: "Run a command on a remote server over ssh",
	Example: `  go-scan-compliance ssh --host <server-ip>
  go-scan-compliance ssh --host <server-ip> --command "uname -a"`,
	RunE: run,
}

func init() {
	AddConnFlags(Cmd)
	Cmd.Flags().String("command", "cat /etc/os-release", "Command to run on the remote server")
}

// AddConnFlags adds the flags needed to connect to a server. Other commands (scp) reuse them.
func AddConnFlags(cmd *cobra.Command) {
	home, _ := os.UserHomeDir()
	f := cmd.Flags()
	f.String("host", "", "Server host name or IP (required)")
	f.Int("port", 22, "SSH port")
	f.String("user", "ubuntu", "SSH user")
	f.String("keyfile", filepath.Join(home, ".ssh", "id_ed25519"), "Private key for ssh")
	f.String("known-hosts", filepath.Join(home, ".ssh", "known_hosts"), "known_hosts file used to verify the server key")
	f.Bool("insecure", false, "Skip server host key verification (unsafe, test only)")
	f.Duration("timeout", 30*time.Second, "Connection timeout")
}

// Conn is the server address and ssh client config built from the AddConnFlags flags.
type Conn struct {
	Addr   string
	Config *gossh.ClientConfig
}

func ConnFromFlags(cmd *cobra.Command) (*Conn, error) {
	f := cmd.Flags()
	host, _ := f.GetString("host")
	host = strings.TrimSpace(host)
	if host == "" {
		return nil, fmt.Errorf("--host is required")
	}
	port, _ := f.GetInt("port")
	user, _ := f.GetString("user")
	keyFile, _ := f.GetString("keyfile")
	knownHostsFile, _ := f.GetString("known-hosts")
	insecure, _ := f.GetBool("insecure")
	timeout, _ := f.GetDuration("timeout")

	keyBytes, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, fmt.Errorf("read private key: %w", err)
	}
	signer, err := gossh.ParsePrivateKey(keyBytes)
	if err != nil {
		var missing *gossh.PassphraseMissingError
		if errors.As(err, &missing) {
			return nil, fmt.Errorf("private key %s has a passphrase, not supported yet", keyFile)
		}
		return nil, fmt.Errorf("parse private key %s: %w", keyFile, err)
	}

	hostKeyCallback := gossh.InsecureIgnoreHostKey()
	if !insecure {
		hostKeyCallback, err = knownhosts.New(knownHostsFile)
		if err != nil {
			return nil, fmt.Errorf("load %s: %w (add the server with: ssh-keyscan -H %s >> %s, or use --insecure)",
				knownHostsFile, err, host, knownHostsFile)
		}
	}

	return &Conn{
		Addr: net.JoinHostPort(host, strconv.Itoa(port)),
		Config: &gossh.ClientConfig{
			User:            user,
			Auth:            []gossh.AuthMethod{gossh.PublicKeys(signer)},
			HostKeyCallback: hostKeyCallback,
			Timeout:         timeout,
		},
	}, nil
}

func run(cmd *cobra.Command, args []string) error {
	command, _ := cmd.Flags().GetString("command")
	conn, err := ConnFromFlags(cmd)
	if err != nil {
		return err
	}

	client, err := gossh.Dial("tcp", conn.Addr, conn.Config)
	if err != nil {
		return fmt.Errorf("connect %s: %w", conn.Addr, err)
	}
	defer client.Close()

	session, err := client.NewSession()
	if err != nil {
		return fmt.Errorf("open session: %w", err)
	}
	session.Stdout = os.Stdout
	session.Stderr = os.Stderr
 
	done := make(chan struct{})
	go func() {
		select {
		case <-cmd.Context().Done():
			_ = session.Close()
			_ = client.Close()
		case <-done:
		}
	}()
	defer close(done)

	if err := session.Run(command); err != nil {
		return fmt.Errorf("run %q: %w", command, err)
	}
	return nil
}
