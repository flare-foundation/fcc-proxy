package proxykey

import (
	"context"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"hash/crc32"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/flare-foundation/fcc-proxy/pkg/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
	secretmanager "google.golang.org/api/secretmanager/v1"
)

const version = "projects/p/secrets/proxy-key/versions/3"

// unsetVariable names an env variable the tests never set, so a developer's PRIVATE_KEY
// cannot leak in.
const unsetVariable = "FCCPROXY_TEST_UNSET_PRIVATE_KEY"

func newKey(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	key, err := crypto.GenerateKey()
	require.NoError(t, err)
	return key, hex.EncodeToString(crypto.FromECDSA(key))
}

func payload(data string) *secretmanager.SecretPayload {
	return &secretmanager.SecretPayload{
		Data:       base64.StdEncoding.EncodeToString([]byte(data)),
		DataCrc32c: int64(crc32.Checksum([]byte(data), castagnoli)),
	}
}

// fakeServer answers access calls for version with the replies in order, repeating the
// last; a reply is a payload or an HTTP status.
func fakeServer(t *testing.T, replies ...any) (*atomic.Int32, []option.ClientOption) {
	t.Helper()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := int(calls.Add(1))
		if r.URL.Path != "/v1/"+version+":access" {
			http.Error(w, `{"error":{"code":404,"message":"not found"}}`, http.StatusNotFound)
			return
		}
		switch reply := replies[min(n, len(replies))-1].(type) {
		case int:
			http.Error(w, `{"error":{"code":0,"message":"fake"}}`, reply)
		case *secretmanager.SecretPayload:
			w.Header().Set("Content-Type", "application/json")
			err := json.NewEncoder(w).Encode(&secretmanager.AccessSecretVersionResponse{Name: version, Payload: reply})
			assert.NoError(t, err)
		}
	}))
	t.Cleanup(srv.Close)

	return &calls, []option.ClientOption{option.WithEndpoint(srv.URL + "/"), option.WithoutAuthentication()}
}

func TestLoadSecretManager(t *testing.T) {
	key, hexKey := newKey(t)
	calls, opts := fakeServer(t, payload("0x"+hexKey+"\n"))

	cfg := config.Proxy{PrivateKeyVariable: unsetVariable, PrivateKeySecretVersion: version}
	got, err := Load(t.Context(), &cfg, opts...)
	require.NoError(t, err)
	require.True(t, got.Equal(key))
	require.EqualValues(t, 1, calls.Load())
}

func TestLoadEnv(t *testing.T) {
	key, hexKey := newKey(t)
	t.Setenv("FCCPROXY_TEST_PRIVATE_KEY", hexKey)

	cfg := config.Proxy{PrivateKeyVariable: "FCCPROXY_TEST_PRIVATE_KEY"}
	got, err := Load(t.Context(), &cfg)
	require.NoError(t, err)
	require.True(t, got.Equal(key))
}

func TestLoadBothSources(t *testing.T) {
	_, hexKey := newKey(t)
	t.Setenv("FCCPROXY_TEST_PRIVATE_KEY", hexKey)
	calls, opts := fakeServer(t, payload(hexKey))

	cfg := config.Proxy{PrivateKeyVariable: "FCCPROXY_TEST_PRIVATE_KEY", PrivateKeySecretVersion: version}
	_, err := Load(t.Context(), &cfg, opts...)
	require.ErrorIs(t, err, errBothSources)
	require.Zero(t, calls.Load())
}

func TestLoadAddress(t *testing.T) {
	key, hexKey := newKey(t)
	_, opts := fakeServer(t, payload(hexKey))
	t.Setenv("FCCPROXY_TEST_PRIVATE_KEY", hexKey)

	tests := []struct {
		name    string
		cfg     config.Proxy
		wantErr error
	}{
		{"env, matching", config.Proxy{PrivateKeyVariable: "FCCPROXY_TEST_PRIVATE_KEY", PrivateKeyAddress: crypto.PubkeyToAddress(key.PublicKey)}, nil},
		{"env, other address", config.Proxy{PrivateKeyVariable: "FCCPROXY_TEST_PRIVATE_KEY", PrivateKeyAddress: common.HexToAddress("0x1")}, errAddressMismatch},
		{"secret, matching", config.Proxy{PrivateKeyVariable: unsetVariable, PrivateKeySecretVersion: version, PrivateKeyAddress: crypto.PubkeyToAddress(key.PublicKey)}, nil},
		{"secret, other address", config.Proxy{PrivateKeyVariable: unsetVariable, PrivateKeySecretVersion: version, PrivateKeyAddress: common.HexToAddress("0x1")}, errAddressMismatch},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Load(t.Context(), &tt.cfg, opts...)
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			require.True(t, got.Equal(key))
		})
	}
}

func TestFetch(t *testing.T) {
	key, hexKey := newKey(t)
	unchecked := payload(hexKey)
	unchecked.DataCrc32c = 0
	corrupted := payload(hexKey)
	corrupted.DataCrc32c++

	tests := []struct {
		name      string
		replies   []any
		wantErr   error
		wantCode  int
		wantCalls int32
	}{
		{name: "no checksum", replies: []any{unchecked}, wantCalls: 1},
		{name: "transient errors are retried", replies: []any{http.StatusServiceUnavailable, http.StatusTooManyRequests, payload(hexKey)}, wantCalls: 3},
		{name: "permission denied is not retried", replies: []any{http.StatusForbidden}, wantCode: http.StatusForbidden, wantCalls: 1},
		{name: "not found is not retried", replies: []any{http.StatusNotFound}, wantCode: http.StatusNotFound, wantCalls: 1},
		{name: "checksum mismatch", replies: []any{corrupted}, wantErr: errChecksum, wantCalls: 1},
		{name: "no payload", replies: []any{(*secretmanager.SecretPayload)(nil)}, wantErr: errNoPayload, wantCalls: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls, opts := fakeServer(t, tt.replies...)

			got, err := fetch(t.Context(), version, time.Millisecond, opts...)
			require.Equal(t, tt.wantCalls, calls.Load())
			switch {
			case tt.wantErr != nil:
				require.ErrorIs(t, err, tt.wantErr)
			case tt.wantCode != 0:
				var apiErr *googleapi.Error
				require.ErrorAs(t, err, &apiErr)
				require.Equal(t, tt.wantCode, apiErr.Code)
			default:
				require.NoError(t, err)
				require.True(t, got.Equal(key))
			}
		})
	}
}

func TestFetchGivesUpAtDeadline(t *testing.T) {
	calls, opts := fakeServer(t, http.StatusServiceUnavailable)

	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	_, err := fetch(ctx, version, time.Millisecond, opts...)

	var apiErr *googleapi.Error
	require.ErrorAs(t, err, &apiErr)
	require.Equal(t, http.StatusServiceUnavailable, apiErr.Code)
	require.Greater(t, calls.Load(), int32(1))
}

func TestFetchInvalidKey(t *testing.T) {
	_, opts := fakeServer(t, payload("not a key"))

	_, err := fetch(t.Context(), version, time.Millisecond, opts...)
	require.Error(t, err)
	require.NotContains(t, err.Error(), "not a key")
}
