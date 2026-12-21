// Package proxykey loads the proxy's private key, which is its on-chain identity.
package proxykey

import (
	"cmp"
	"context"
	"crypto/ecdsa"
	"encoding/base64"
	"errors"
	"fmt"
	"hash/crc32"
	"net/http"
	"os"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/flare-foundation/fcc-proxy/pkg/config"
	"github.com/flare-foundation/go-flare-common/pkg/logger"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
	secretmanager "google.golang.org/api/secretmanager/v1"
)

const (
	fetchTimeout    = 30 * time.Second
	firstRetryDelay = 500 * time.Millisecond
	maxRetryDelay   = 5 * time.Second
)

var (
	errBothSources     = errors.New("private key is configured both in Secret Manager and in the environment")
	errAddressMismatch = errors.New("private key does not have the expected address")
	errNoPayload       = errors.New("secret version has no payload")
	errChecksum        = errors.New("secret payload checksum mismatch")
)

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

// Load returns the proxy's private key: from Secret Manager when cfg names a secret
// version, otherwise from the environment. The key must have cfg's address, if set.
// opts configure the Secret Manager client; without them it uses Application Default Credentials.
func Load(ctx context.Context, cfg *config.Proxy, opts ...option.ClientOption) (*ecdsa.PrivateKey, error) {
	variable := cmp.Or(cfg.PrivateKeyVariable, config.DefaultPrivateKeyVariable)

	var (
		key    *ecdsa.PrivateKey
		source string
		err    error
	)
	if cfg.PrivateKeySecretVersion == "" {
		source = "env variable " + variable
		key, err = config.PrivateKeyFromEnv(variable)
	} else {
		if v, ok := os.LookupEnv(variable); ok && v != "" {
			return nil, fmt.Errorf("%w: unset %s or private_key_secret_version", errBothSources, variable)
		}
		source = "Secret Manager " + cfg.PrivateKeySecretVersion
		ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
		defer cancel()
		key, err = fetch(ctx, cfg.PrivateKeySecretVersion, firstRetryDelay, opts...)
	}
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", source, err)
	}

	address := crypto.PubkeyToAddress(key.PublicKey)
	if cfg.PrivateKeyAddress != (common.Address{}) && address != cfg.PrivateKeyAddress {
		return nil, fmt.Errorf("%w: %s has %s, private_key_address is %s", errAddressMismatch, source, address, cfg.PrivateKeyAddress)
	}
	logger.Infof("proxy private key read from %s, address %s", source, address)

	return key, nil
}

// fetch reads the key from the secret version name, retrying transient failures until ctx ends.
func fetch(ctx context.Context, name string, delay time.Duration, opts ...option.ClientOption) (*ecdsa.PrivateKey, error) {
	svc, err := secretmanager.NewService(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("creating Secret Manager client: %w", err)
	}

	var last error
	for {
		resp, err := svc.Projects.Secrets.Versions.Access(name).Context(ctx).Do()
		if err == nil {
			return parse(resp.Payload)
		}
		if ctx.Err() != nil {
			// the earlier failure explains the timeout better than the cut-off request
			return nil, cmp.Or(last, err)
		}
		if !transient(err) {
			return nil, err
		}
		last = err
		logger.Warnf("reading Secret Manager %s: %v; retrying in %s", name, err, delay)

		select {
		case <-ctx.Done():
			return nil, err
		case <-time.After(delay):
		}
		delay = min(2*delay, maxRetryDelay)
	}
}

// transient reports whether err may clear on retry: a 429 or 5xx, or any failure before an
// API response, such as a token fetch from a new GKE pod's metadata server.
func transient(err error) bool {
	if apiErr, ok := errors.AsType[*googleapi.Error](err); ok {
		return apiErr.Code == http.StatusTooManyRequests || apiErr.Code >= http.StatusInternalServerError
	}
	return true
}

// parse decodes the key from a secret payload; errors never include the payload.
func parse(p *secretmanager.SecretPayload) (*ecdsa.PrivateKey, error) {
	if p == nil {
		return nil, errNoPayload
	}
	data, err := base64.StdEncoding.DecodeString(p.Data)
	if err != nil {
		return nil, fmt.Errorf("decoding payload: %w", err)
	}
	// an absent checksum decodes as 0, so a real 0 skips the check
	if p.DataCrc32c != 0 && int64(crc32.Checksum(data, castagnoli)) != p.DataCrc32c {
		return nil, errChecksum
	}

	return config.ParsePrivateKey(string(data))
}
