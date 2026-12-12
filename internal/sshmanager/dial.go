package sshmanager

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/hightemp/http_ssh_proxy/internal/config"
	"github.com/hightemp/http_ssh_proxy/internal/logutil"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// hostKeyAlgorithmGroups lists plain host key algorithms in order of
// preference. Algorithms of one group share a key type, or differ only in a
// parameter of it, so a server holds at most one key per group in practice.
var hostKeyAlgorithmGroups = [][]string{
	{ssh.KeyAlgoED25519},
	{ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521},
	{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256},
}

func isDestinationDialError(err error) bool {
	var openChannelErr *ssh.OpenChannelError
	return errors.As(err, &openChannelErr)
}

func dialSSH(ctx context.Context, cfg *config.Config) (*ssh.Client, error) {
	verifier, err := newHostKeyVerifier(cfg)
	if err != nil {
		return nil, fmt.Errorf("configure SSH host key verification: %w", err)
	}

	var usedClientKey string
	var auth []ssh.AuthMethod
	if cfg.SSHPassword != "" {
		auth = append(auth, ssh.Password(cfg.SSHPassword))
	}
	if cfg.SSHKeyFile != "" {
		key, err := os.ReadFile(cfg.SSHKeyFile)
		if err != nil {
			return nil, fmt.Errorf("read SSH key file: %w", err)
		}
		signer, err := ssh.ParsePrivateKey(key)
		if err != nil {
			return nil, fmt.Errorf("parse SSH private key: %w", err)
		}
		auth = append(auth, ssh.PublicKeys(trackClientKey(signer, cfg.SSHKeyFile, &usedClientKey)))
	}
	if len(cfg.SSHDefaultKeyFiles) > 0 {
		signers, err := defaultClientKeySigners(cfg.SSHDefaultKeyFiles, &usedClientKey)
		if err != nil {
			return nil, err
		}
		auth = append(auth, ssh.PublicKeys(signers...))
	}

	source := "pinned fingerprint"
	if path := strings.TrimSpace(cfg.SSHKnownHostsFile); path != "" {
		source = "known_hosts file " + path
	}
	var presentedKeyType string
	verify := func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		presentedKeyType = key.Type()
		if err := verifier.callback(hostname, remote, key); err != nil {
			return err
		}
		log.Printf("[SSH] Host key verified for %s: %s %s by %s", knownhosts.Normalize(hostname), key.Type(), ssh.FingerprintSHA256(key), source)
		return nil
	}

	sshConfig := &ssh.ClientConfig{
		User:            cfg.SSHUser,
		Auth:            auth,
		HostKeyCallback: verify,
		Timeout:         10 * time.Second,
	}

	address := net.JoinHostPort(cfg.SSHHost, fmt.Sprintf("%d", cfg.SSHPort))
	deadline := time.Now().Add(sshConfig.Timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	attempts := [][]string{nil}
	if strings.TrimSpace(cfg.SSHHostKeyFingerprint) != "" {
		attempts = append(attempts, hostKeyAlgorithmGroups...)
	}
	var rejected []error
	var unsupported error
	var tried []string
	for _, algorithms := range attempts {
		if slices.ContainsFunc(algorithms, func(algorithm string) bool { return slices.Contains(tried, algorithm) }) {
			continue
		}
		presentedKeyType = ""
		sshConfig.HostKeyAlgorithms = algorithms
		client, err := handshakeSSH(ctx, address, sshConfig, verifier, deadline)
		switch {
		case err == nil:
			if usedClientKey == "" {
				log.Printf("[SSH] Authenticated without a client key")
			} else {
				log.Printf("[SSH] Authenticated with client key %s", usedClientKey)
			}
			return client, nil
		case len(attempts) == 1:
			return nil, err
		case isHostKeyError(err):
			tried = append(tried, algorithmsForKeyType(presentedKeyType)...)
			rejected = append(rejected, err)
		case isHostKeyNegotiationError(err):
			unsupported = err
		default:
			return nil, err
		}
	}
	if len(rejected) > 0 {
		return nil, errors.Join(rejected...)
	}
	return nil, fmt.Errorf("%w for %s: no supported host key type: %w", errHostKeyRejected, knownhosts.Normalize(address), unsupported)
}

// defaultClientKeySigners rereads the default client keys for each connection.
// A key that stopped being usable since startup is skipped.
func defaultClientKeySigners(paths []string, used *string) ([]ssh.Signer, error) {
	var signers []ssh.Signer
	for _, path := range paths {
		key, err := os.ReadFile(path)
		if err != nil {
			log.Printf("[SSH] Skipping default client key %s: %v", path, err)
			continue
		}
		signer, err := ssh.ParsePrivateKey(key)
		if err != nil {
			log.Printf("[SSH] Skipping default client key %s: %v", path, err)
			continue
		}
		signers = append(signers, trackClientKey(signer, path, used))
	}
	if len(signers) == 0 {
		return nil, fmt.Errorf("no usable default SSH client key in %s", strings.Join(paths, ", "))
	}
	return signers, nil
}

// trackedClientKey records the client key used to authenticate. The library
// signs only after the server has agreed to consider a key, so the last key that
// signed before authentication succeeded is the one the server accepted.
type trackedClientKey struct {
	ssh.AlgorithmSigner
	description string
	used        *string
}

func trackClientKey(signer ssh.Signer, path string, used *string) ssh.Signer {
	algorithmSigner, ok := signer.(ssh.AlgorithmSigner)
	if !ok {
		return signer
	}
	publicKey := signer.PublicKey()
	return trackedClientKey{
		AlgorithmSigner: algorithmSigner,
		description:     fmt.Sprintf("%s: %s %s", path, publicKey.Type(), ssh.FingerprintSHA256(publicKey)),
		used:            used,
	}
}

func (k trackedClientKey) Sign(random io.Reader, data []byte) (*ssh.Signature, error) {
	*k.used = k.description
	return k.AlgorithmSigner.Sign(random, data)
}

func (k trackedClientKey) SignWithAlgorithm(random io.Reader, data []byte, algorithm string) (*ssh.Signature, error) {
	*k.used = k.description
	return k.AlgorithmSigner.SignWithAlgorithm(random, data, algorithm)
}

func isHostKeyNegotiationError(err error) bool {
	var negotiationErr *ssh.AlgorithmNegotiationError
	return errors.As(err, &negotiationErr) && negotiationErr.What == "host key"
}

func handshakeSSH(ctx context.Context, address string, sshConfig *ssh.ClientConfig, verifier *hostKeyVerifier, deadline time.Time) (*ssh.Client, error) {
	netDialer := &net.Dialer{Deadline: deadline}
	conn, err := netDialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, fmt.Errorf("dial SSH transport: %w", err)
	}
	closeOnCancel := context.AfterFunc(ctx, func() {
		logutil.Close("canceled SSH transport", conn)
	})
	defer closeOnCancel()

	if err := conn.SetDeadline(deadline); err != nil {
		return nil, closeAfterError(conn, fmt.Errorf("set SSH handshake deadline: %w", err))
	}

	if verifier.algorithms != nil {
		sshConfig.HostKeyAlgorithms = verifier.algorithms(address, conn.RemoteAddr())
	}

	clientConn, channels, requests, err := ssh.NewClientConn(conn, address, sshConfig)
	if err != nil {
		handshakeErr := fmt.Errorf("SSH handshake: %w", err)
		if ctx.Err() != nil {
			handshakeErr = fmt.Errorf("SSH handshake canceled: %w", ctx.Err())
		} else if ctxDeadline, ok := ctx.Deadline(); ok && !time.Now().Before(ctxDeadline) {
			// A socket deadline can wake NewClientConn just before the context
			// timer publishes its error. Preserve the context-aware contract in
			// that narrow race instead of leaking an incidental net timeout.
			handshakeErr = fmt.Errorf("SSH handshake canceled: %w", context.DeadlineExceeded)
		}
		// NewClientConn has already closed conn.
		return nil, handshakeErr
	}
	if !closeOnCancel() && ctx.Err() != nil {
		return nil, closeAfterError(clientConn, fmt.Errorf("SSH handshake canceled: %w", ctx.Err()))
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return nil, closeAfterError(clientConn, fmt.Errorf("clear SSH handshake deadline: %w", err))
	}

	return ssh.NewClient(clientConn, channels, requests), nil
}

// closeAfterError closes closer after operationErr and reports close failures.
// An already closed connection is not a failure: ssh.NewClientConn and the
// cancellation hook both close the transport themselves.
func closeAfterError(closer io.Closer, operationErr error) error {
	if closeErr := closer.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
		return errors.Join(operationErr, fmt.Errorf("close after failure: %w", closeErr))
	}
	return operationErr
}
