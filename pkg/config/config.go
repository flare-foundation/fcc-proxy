package config

import (
	"cmp"
	"crypto/ecdsa"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/flare-foundation/go-flare-common/pkg/database"
	"github.com/flare-foundation/go-flare-common/pkg/logger"
	"github.com/flare-foundation/go-flare-common/pkg/toml"
)

const (
	DefaultPrivateKeyVariable   = "PRIVATE_KEY"
	DefaultDirectAPIKeyVariable = "DIRECT_API_KEY"
	DefaultChainURLVariable     = "NODE_URL"
	DefaultChainAPIKeyVariable  = "NODE_API_KEY"

	// ChainSourceIndexer reads on-chain data from the C-chain indexer database.
	ChainSourceIndexer = "indexer"
	// ChainSourceRPC reads on-chain data from a node's JSON-RPC endpoint.
	ChainSourceRPC = "rpc"

	defaultInitialInfoTimeout     = 5 * time.Minute
	defaultCycleInternal          = 10 * time.Second
	defaultCycleQueueResponseWait = 30 * time.Second
	// 3 × 30s wait + 2 × 5s delay stays under liveness' 140s info tolerance
	defaultInfoMaxAttempts = 3
	defaultInfoRetryDelay  = 5 * time.Second

	defaultSigningPolicyFetchInterval = 10 * time.Minute

	defaultMachinePathListFetchInterval = 10 * time.Minute

	defaultProposalExpiration  = 120 * time.Second
	defaultRestoreExpiration   = 8 * time.Hour
	defaultMaxPendingRequests  = uint(100)
	defaultVotingHistorySize   = 3
	defaultFinalizedBufferSize = 10

	defaultDBSyncMaxSleepTime = 10 * time.Minute

	// public Flare nodes cap eth_getLogs at 30 blocks
	defaultMaxLogsRange = 30
	defaultMaxBatchSize = 50
	defaultChainTimeout = 10 * time.Second

	defaultActionTTL       = 14 * 24 * time.Hour
	defaultResultTTL       = 14 * 24 * time.Hour
	defaultSubmitResultTTL = 30 * time.Minute
	defaultBackupTTL       = 8 * 24 * time.Hour
)

var (
	errSigningPolicyFetchIntervalPositive   = errors.New("signingPolicyFetchInterval has to be positive")
	errMachinePathListFetchIntervalPositive = errors.New("machinePathListFetchInterval has to be positive")
	errFlareSystemsManagerAddressNotSet     = errors.New("flareSystemsManager address not set")
	errRelayAddressNotSet                   = errors.New("relay address not set")
	errVoterRegistryAddressNotSet           = errors.New("voterRegistry address not set")
	errInternalPortNotSet                   = errors.New("internal port not set")
	errExternalPortNotSet                   = errors.New("external port not set")
	errProposalExpirationPositive           = errors.New("proposalExpiration has to be positive")
	errRestoreExpirationPositive            = errors.New("restoreExpiration has to be positive")
	errMaxPendingRequestsPositive           = errors.New("maxPendingRequests has to be positive")
	errHistorySizeTooSmall                  = errors.New("historySize has to be at least 2")
	errFinalizedBufferSizePositive          = errors.New("finalizedBufferSize has to be positive")
	errMaxProviderVoteOutOfRange            = errors.New("maxProviderVote must be in (0, 1] or 0 (unset)")
	errInvalidPrivateKeyString              = errors.New("invalid string for private key")
	errPrivateKeySecretVersionInvalid       = errors.New("private_key_secret_version must be projects/<project>/secrets/<secret>/versions/<number>; aliases such as latest are not accepted")
	errDirectAPIKeyNotSet                   = errors.New("direct_extension is enabled but no API key is configured (set direct_api_key in config or DIRECT_API_KEY env variable)")
	errStorageTTLPositive                   = errors.New("storage ttl values have to be positive")
	errAttestationCodeHashInvalid           = errors.New("attestation expected_code_hashes contains invalid hex")
	errAttestationMaxTokenAgeNegative       = errors.New("attestation max_token_age must be non-negative")
	errDirectMaxBodySizeNegative            = errors.New("direct max_body_size must be non-negative")
	errGCSBucketNotSet                      = errors.New("gcs is configured but bucket is not set")
	errGCSURLWithCredentials                = errors.New("gcs url (unauthenticated emulator endpoint) and credentials_file cannot both be set")
	errGovernanceIncomplete                 = errors.New("governance: signers and threshold must be set together")
	errGovernanceThresholdTooHigh           = errors.New("governance: threshold exceeds the number of signers")
	errGovernanceZeroSigner                 = errors.New("governance: signer is the zero address")
	errGovernanceSafePairing                = errors.New("governance: safe and tee_manager must be set together")
	errGovernanceWithoutManager             = errors.New("governance: set but addresses.machine_path_manager is unset")
	errMetricsNoGroups                      = errors.New("metrics enabled but all groups are disabled; enable at least one group or set enable = false")
	errChainSourceUnknown                   = errors.New(`chain source must be "indexer" or "rpc"`)
	errChainURLNotSet                       = errors.New("chain source is rpc but no URL is configured")
	errChainMaxLogsRangePositive            = errors.New("chain max_logs_range has to be positive")
	errChainMaxBatchSizePositive            = errors.New("chain max_batch_size has to be positive")
	errChainTimeoutPositive                 = errors.New("chain timeout has to be positive")
)

// GCS holds Google Cloud Storage connection configuration.
// Setting bucket enables GCS-backed persistent storage; empty means Redis-backed.
type GCS struct {
	Bucket          string `toml:"bucket"`           // Bucket holding the proxy's persistent data.
	Prefix          string `toml:"prefix"`           // Optional object-name prefix namespacing this proxy's data within the bucket.
	URL             string `toml:"url"`              // Endpoint override for emulators/tests. Empty means production Google Cloud Storage.
	CredentialsFile string `toml:"credentials_file"` // Path to service account JSON key. Empty means Application Default Credentials.
}

// validate checks that a non-empty GCS configuration names a bucket and does not
// combine the unauthenticated endpoint override with credentials.
func (g GCS) validate() error {
	if (g != GCS{}) && g.Bucket == "" {
		return errGCSBucketNotSet
	}
	if g.URL != "" && g.CredentialsFile != "" {
		return errGCSURLWithCredentials
	}
	return nil
}

// Proxy holds the full configuration for the FCC proxy service.
type Proxy struct {
	Chain                        Chain           `toml:"chain"`                            // Where on-chain data is read from. Defaults to the C-chain indexer.
	DB                           database.Config `toml:"db"`                               // C-chain indexer database config; used by chain source "indexer".
	RedisPort                    string          `toml:"redis_port"`                       // Redis database port.
	GCS                          GCS             `toml:"gcs"`                              // Google Cloud Storage connection configuration.
	ChainID                      uint64          `toml:"chain_id"`                         // EVM chain ID bound into TEE/FDC2 signed payloads. Must be a positive integer.
	Addresses                    Addresses       `toml:"addresses"`                        // Smart contract addresses.
	Governance                   Governance      `toml:"governance"`                       // TEE governance; required if Safe-backed, recommended otherwise.
	Ports                        Ports           `toml:"ports"`                            // Servers ports.
	InfoTiming                   InfoTiming      `toml:"info_timing"`                      // Timing configuration for TEE info updates (duration between periodic checks and response timeout)
	Voting                       Voting          `toml:"voting"`                           // Instruction voting configurations.
	PrivateKeyVariable           string          `toml:"private_key_variable"`             // Name of environment variable that stores proxy's private key. Defaults to PRIVATE_KEY.
	PrivateKeySecretVersion      string          `toml:"private_key_secret_version"`       // Secret Manager version holding the proxy's private key, instead of the environment variable.
	PrivateKeyAddress            common.Address  `toml:"private_key_address"`              // Optional address the proxy's private key must have.
	SigningPolicyFetchInterval   time.Duration   `toml:"signing_policy_fetch_interval"`    // Duration between periodic checks for a new signing policy.
	MachinePathListFetchInterval time.Duration   `toml:"machine_path_list_fetch_interval"` // Duration between periodic checks for a newly signed machine path list. Defaults to 10m.
	DBSyncMaxSleepTime           time.Duration   `toml:"db_sync_max_sleep_time"`           // Max sleep between chain-source sync retries on startup. Defaults to 10m.
	Logging                      logger.Config   `toml:"logging"`                          // Logging configurations. Default is "DEBUG" level.
	Direct                       Direct          `toml:"direct"`                           // Direct endpoint configuration.
	Storage                      Storage         `toml:"storage"`                          // TTLs applied to Redis/GCS-backed persistent storage.
	Attestation                  Attestation     `toml:"attestation"`                      // Bootstrap attestation verification configuration.
	Metrics                      Metrics         `toml:"metrics"`                          // Prometheus metrics. Off by default; opt-in via [metrics] enable.
}

// Chain selects where the proxy reads on-chain data from.
type Chain struct {
	Source         string        `toml:"source"`           // "indexer" (default) or "rpc".
	URL            string        `toml:"url"`              // JSON-RPC endpoint for source "rpc". Can also be set via env variable (see URLVariable).
	URLVariable    string        `toml:"url_variable"`     // Name of the environment variable that stores the endpoint. Defaults to NODE_URL.
	APIKey         string        `toml:"api_key"`          // Optional endpoint API key, sent as the x-apikey query parameter. Can also be set via env variable (see APIKeyVariable).
	APIKeyVariable string        `toml:"api_key_variable"` // Name of the environment variable that stores the API key. Defaults to NODE_API_KEY.
	MaxLogsRange   uint64        `toml:"max_logs_range"`   // Blocks per eth_getLogs request. Defaults to 30.
	MaxBatchSize   int           `toml:"max_batch_size"`   // Calls per JSON-RPC batch request. Defaults to 50.
	Timeout        time.Duration `toml:"timeout"`          // Per-request timeout. Defaults to 10s.
}

// RPC reports whether on-chain data is read from a JSON-RPC endpoint.
func (c Chain) RPC() bool {
	return c.Source == ChainSourceRPC
}

// validate normalizes an empty source to the indexer and checks the rpc settings,
// resolving the endpoint and API key from the environment.
func (c *Chain) validate() error {
	switch c.Source {
	case "", ChainSourceIndexer:
		c.Source = ChainSourceIndexer
		return nil
	case ChainSourceRPC:
	default:
		return errChainSourceUnknown
	}

	variable := cmp.Or(c.URLVariable, DefaultChainURLVariable)
	c.URL = resolveFromEnv(variable, DefaultChainURLVariable, c.URL)
	if c.URL == "" {
		return fmt.Errorf("%w (set chain.url or the %s env variable)", errChainURLNotSet, variable)
	}
	c.APIKey = resolveFromEnv(c.APIKeyVariable, DefaultChainAPIKeyVariable, c.APIKey)
	if c.MaxLogsRange == 0 {
		return errChainMaxLogsRangePositive
	}
	if c.MaxBatchSize <= 0 {
		return errChainMaxBatchSizePositive
	}
	if c.Timeout <= 0 {
		return errChainTimeoutPositive
	}

	return nil
}

// Attestation controls bootstrap attestation verification.
// Empty allowlists / zero values skip the corresponding check.
type Attestation struct {
	Enable bool `toml:"enable"`

	Audience              string   `toml:"audience"`                // expected aud claim; empty skips the audience check
	ExpectedCodeHashes    []string `toml:"expected_code_hashes"`    // 32-byte hex; accepts an optional 0x or sha256: prefix, but not both
	ExpectedPlatforms     []string `toml:"expected_platforms"`      // hwmodel strings, e.g. "AMD_SEV_SNP_VM"
	ExpectedDebugStatuses []string `toml:"expected_debug_statuses"` // dbgstat values, e.g. "disabled-since-boot"

	MaxTokenAge    time.Duration `toml:"max_token_age"`
	RequireSecBoot bool          `toml:"require_sec_boot"`

	// AllowMagicPass accepts the fcc-node sentinel; dev/test only.
	AllowMagicPass bool `toml:"allow_magic_pass"`
}

func (a Attestation) validate() error {
	if a.MaxTokenAge < 0 {
		return errAttestationMaxTokenAgeNegative
	}
	for _, h := range a.ExpectedCodeHashes {
		if _, err := parseCodeHash(h); err != nil {
			return fmt.Errorf("%w: %q: %v", errAttestationCodeHashInvalid, h, err)
		}
	}
	return nil
}

// ParsedCodeHashes decodes ExpectedCodeHashes; safe after validate() passes.
func (a Attestation) ParsedCodeHashes() ([]common.Hash, error) {
	out := make([]common.Hash, 0, len(a.ExpectedCodeHashes))
	for _, h := range a.ExpectedCodeHashes {
		parsed, err := parseCodeHash(h)
		if err != nil {
			return nil, fmt.Errorf("parsing %q: %w", h, err)
		}
		out = append(out, parsed)
	}
	return out, nil
}

func parseCodeHash(s string) (common.Hash, error) {
	switch {
	case strings.HasPrefix(s, "sha256:"):
		s = s[len("sha256:"):]
	case strings.HasPrefix(s, "0x"), strings.HasPrefix(s, "0X"):
		s = s[2:]
	}

	b, err := hex.DecodeString(s)
	if err != nil {
		return common.Hash{}, err
	}
	if len(b) != common.HashLength {
		return common.Hash{}, fmt.Errorf("expected %d bytes, got %d", common.HashLength, len(b))
	}
	return common.BytesToHash(b), nil
}

// Storage holds TTLs for persistent stores (Redis/GCS).
type Storage struct {
	ActionTTL       time.Duration `toml:"action_ttl"`        // Retention for queued action bodies. Defaults to 14 days.
	ResultTTL       time.Duration `toml:"result_ttl"`        // Retention for Threshold/End results. Defaults to 14 days.
	SubmitResultTTL time.Duration `toml:"submit_result_ttl"` // Retention for Submit results. Defaults to 30 minutes.
	BackupTTL       time.Duration `toml:"backup_ttl"`        // Retention for backup bodies and index. Defaults to 8 days.
}

func (s *Storage) SetDefault() {
	if s.ActionTTL <= 0 {
		s.ActionTTL = defaultActionTTL
	}
	if s.ResultTTL <= 0 {
		s.ResultTTL = defaultResultTTL
	}
	if s.SubmitResultTTL <= 0 {
		s.SubmitResultTTL = defaultSubmitResultTTL
	}
	if s.BackupTTL <= 0 {
		s.BackupTTL = defaultBackupTTL
	}
}

func (s *Storage) validate() error {
	if s.ActionTTL <= 0 || s.ResultTTL <= 0 || s.SubmitResultTTL <= 0 || s.BackupTTL <= 0 {
		return errStorageTTLPositive
	}
	return nil
}

// Metrics controls the Prometheus metrics subsystem, off by default.
// Each group is a *bool: unset inherits Enable, an explicit false omits just that group.
type Metrics struct {
	Enable bool `toml:"enable"` // Master switch. When false, the whole subsystem is inert.

	HTTP         *bool `toml:"http"`          // Per-request count and latency middleware.
	Storage      *bool `toml:"storage"`       // Generic Redis/GCS operation count and errors.
	Queue        *bool `toml:"queue"`         // Action enqueue/dequeue counters and queue-depth gauge.
	Voting       *bool `toml:"voting"`        // Instruction and votings-started counters, threshold-duration histogram.
	ActiveVoters *bool `toml:"active_voters"` // Per-epoch participant gauges (data-provider voters and weight, initiators, top providers, voting threshold).
	Result       *bool `toml:"result"`        // Result throughput, lost, discarded, rejected, and channel-dropped counters.
	Wallet       *bool `toml:"wallet"`        // Wallet key/proof sync-cycle outcome counter and cached-key gauge.
	Info         *bool `toml:"info"`          // TEE info per-stage refresh failures and end-to-end refresh-duration histogram.
	Attestation  *bool `toml:"attestation"`   // Attestation verify outcomes.
	Policy       *bool `toml:"policy"`        // Active signing-policy reward-epoch gauge.
	Liveness     *bool `toml:"liveness"`      // Readiness gauge and info-staleness gauge.
	Node         *bool `toml:"node"`          // FCC-node response-wait latency and outcomes (info, wallet, machinepath).
	Runtime      *bool `toml:"runtime"`       // Go runtime/process collectors and build info.
}

// validate rejects an enabled subsystem with every group turned off, which would
// run the endpoint while collecting nothing.
func (m Metrics) validate() error {
	if !m.Enable {
		return nil
	}

	// A nil group inherits Enable (on); only an explicit false omits it.
	for _, g := range []*bool{m.HTTP, m.Storage, m.Queue, m.Voting, m.ActiveVoters, m.Result, m.Wallet, m.Info, m.Attestation, m.Policy, m.Liveness, m.Node, m.Runtime} {
		if g == nil || *g {
			return nil
		}
	}

	return errMetricsNoGroups
}

// Direct holds configuration for the /direct endpoint.
type Direct struct {
	Enable         bool   `toml:"enable"`           // Enable registers the /direct endpoint on the external server.
	APIKey         string `toml:"api_key"`          // APIKey for the /direct endpoint. Can also be set via env variable (see APIKeyVariable).
	APIKeyVariable string `toml:"api_key_variable"` // APIKeyVariable is the name of environment variable that stores the /direct endpoint API key. Defaults to DIRECT_API_KEY.
	APIKeyOptional bool   `toml:"api_key_optional"` // APIKeyOptional disables the API key requirement for the /direct endpoint.
	MaxBodySize    int64  `toml:"max_body_size"`    // MaxBodySize limits the body of the request on the /direct endpoint. If 0, the server applies its 10 MiB default.
}

// Read reads Proxy configurations from toml file at path and validates them.
func Read(path string) (Proxy, error) {
	c := Proxy{
		InfoTiming: InfoTiming{
			Initial:                defaultInitialInfoTimeout,
			CycleInternal:          defaultCycleInternal,
			CycleQueueResponseWait: defaultCycleQueueResponseWait,
			MaxAttempts:            defaultInfoMaxAttempts,
			RetryDelay:             defaultInfoRetryDelay,
		},

		Voting: Voting{
			ProposalExpiration:  defaultProposalExpiration,
			RestoreExpiration:   defaultRestoreExpiration,
			MaxPendingRequests:  defaultMaxPendingRequests,
			HistorySize:         defaultVotingHistorySize,
			FinalizedBufferSize: defaultFinalizedBufferSize,
		},

		SigningPolicyFetchInterval:   defaultSigningPolicyFetchInterval,
		MachinePathListFetchInterval: defaultMachinePathListFetchInterval,
		DBSyncMaxSleepTime:           defaultDBSyncMaxSleepTime,

		Storage: Storage{
			ActionTTL:       defaultActionTTL,
			ResultTTL:       defaultResultTTL,
			SubmitResultTTL: defaultSubmitResultTTL,
			BackupTTL:       defaultBackupTTL,
		},

		Logging: logger.DefaultConfig(),

		Direct: Direct{},

		Chain: Chain{
			MaxLogsRange: defaultMaxLogsRange,
			MaxBatchSize: defaultMaxBatchSize,
			Timeout:      defaultChainTimeout,
		},
	}

	err := toml.ReadTo(path, &c, false)
	if err != nil {
		return c, err
	}

	if c.ChainID == 0 {
		return c, errors.New("chain ID must be a positive integer")
	}

	err = c.Chain.validate()
	if err != nil {
		return c, err
	}

	err = validateSecretVersion(c.PrivateKeySecretVersion)
	if err != nil {
		return c, err
	}

	err = c.Voting.validate()
	if err != nil {
		return c, err
	}

	err = c.Addresses.validate()
	if err != nil {
		return c, err
	}

	err = c.Governance.validate()
	if err != nil {
		return c, err
	}

	// governance configures machine-path pre-verification only; without the
	// manager address the whole block would be silently inert
	if c.Governance.IsSet() && c.Addresses.MachinePathManager == (common.Address{}) {
		return c, errGovernanceWithoutManager
	}

	err = c.Ports.validate()
	if err != nil {
		return c, err
	}

	err = c.InfoTiming.validate()
	if err != nil {
		return c, err
	}

	if c.SigningPolicyFetchInterval <= 0 {
		return c, errSigningPolicyFetchIntervalPositive
	}

	if c.MachinePathListFetchInterval <= 0 {
		return c, errMachinePathListFetchIntervalPositive
	}

	err = c.Storage.validate()
	if err != nil {
		return c, err
	}

	err = c.GCS.validate()
	if err != nil {
		return c, err
	}

	if c.Direct.MaxBodySize < 0 {
		return c, errDirectMaxBodySizeNegative
	}

	if c.Direct.Enable && !c.Direct.APIKeyOptional {
		c.Direct.APIKey = resolveFromEnv(c.Direct.APIKeyVariable, DefaultDirectAPIKeyVariable, c.Direct.APIKey)
		if c.Direct.APIKey == "" {
			return c, errDirectAPIKeyNotSet
		}
	}

	err = c.Attestation.validate()
	if err != nil {
		return c, err
	}

	err = c.Metrics.validate()
	if err != nil {
		return c, err
	}

	return c, nil
}

// resolveFromEnv returns the value of the environment variable variableName
// (defaultVariable when empty) if set, otherwise the TOML config value fallback.
func resolveFromEnv(variableName, defaultVariable, fallback string) string {
	if variableName == "" {
		variableName = defaultVariable
	}

	if v, ok := os.LookupEnv(variableName); ok && v != "" {
		return v
	}

	return fallback
}

// Addresses of the smart contracts.
type Addresses struct {
	FlareSystemsManager common.Address `toml:"flare_systems_manager"`
	Relay               common.Address `toml:"relay"`
	VoterRegistry       common.Address `toml:"voter_registry"`
	MachinePathManager  common.Address `toml:"machine_path_manager"` // optional: when unset, the machine path list service is disabled.
}

// validate checks that all required addresses have nonzero value.
func (a Addresses) validate() error {
	zero := common.Address{}

	if a.FlareSystemsManager.Cmp(zero) == 0 {
		return errFlareSystemsManagerAddressNotSet
	}

	if a.Relay.Cmp(zero) == 0 {
		return errRelayAddressNotSet
	}

	if a.VoterRegistry.Cmp(zero) == 0 {
		return errVoterRegistryAddressNotSet
	}

	return nil
}

// Governance is the extension's TEE governance, required if Safe-backed and recommended otherwise.
// Signers and Threshold are the governance signer set, or the Safe owners' snapshot when Safe-backed,
// which also sets Safe and TeeManager. When set, only Signers' signatures are forwarded, the hash must
// match the node's at startup, and addresses.machine_path_manager is required.
type Governance struct {
	Signers    []common.Address `toml:"signers"`
	Threshold  uint64           `toml:"threshold"`
	Safe       common.Address   `toml:"safe"`
	TeeManager common.Address   `toml:"tee_manager"`
}

// IsSet reports whether any governance field was configured.
func (g Governance) IsSet() bool {
	zero := common.Address{}
	return len(g.Signers) > 0 || g.Threshold != 0 || g.Safe != zero || g.TeeManager != zero
}

// SafeBacked reports whether the configured governance is Safe-backed.
func (g Governance) SafeBacked() bool {
	return g.Safe != (common.Address{})
}

// validate checks the internal consistency of a configured governance. An
// unset governance is valid (direct-signature governance runs without it).
func (g Governance) validate() error {
	if !g.IsSet() {
		return nil
	}
	if len(g.Signers) == 0 || g.Threshold == 0 {
		return errGovernanceIncomplete
	}
	if g.Threshold > uint64(len(g.Signers)) {
		return errGovernanceThresholdTooHigh
	}
	zero := common.Address{}
	if slices.Contains(g.Signers, zero) {
		return errGovernanceZeroSigner
	}
	if (g.Safe == zero) != (g.TeeManager == zero) {
		return errGovernanceSafePairing
	}
	return nil
}

// Ports holds the listen port configuration for the internal and external HTTP servers.
type Ports struct {
	Internal string `toml:"internal"`
	External string `toml:"external"`
}

func (a Ports) validate() error {
	if a.Internal == "" {
		return errInternalPortNotSet
	}
	if a.External == "" {
		return errExternalPortNotSet
	}
	return nil
}

// Voting holds tuning parameters for the instruction voting consensus.
type Voting struct {
	ProposalExpiration  time.Duration `toml:"proposal_expiration"`   // Duration the voting for a proposal is open for. Default is 120s
	RestoreExpiration   time.Duration `toml:"restore_expiration"`    // Duration the voting for a KEY_DATA_PROVIDER_RESTORE proposal is open for. Default is 8h.
	MaxPendingRequests  uint          `toml:"max_pending_request"`   // Maximal number of open (unfinalized) proposals per provider. It defaults to 100.
	HistorySize         int           `toml:"history_size"`          // Number of most recent signing policy rounds to keep in memory; also the policy history depth loaded at startup. Defaults to 3, minimum 2.
	FinalizedBufferSize int           `toml:"finalized_buffer_size"` // Buffer size for the finalized instructions channel. Defaults to 10.
	MaxProviderVote     float64       `toml:"max_provider_vote"`     // Max fraction (0,1] of total weight one provider can hold; caps a restore vote's variable message size. Unset: no cap.
	CosignerStart       bool          `toml:"cosigner_start"`        // Lets a cosigner the instruction names open a voting, not only a data provider. Defaults to false.
}

// SetDefault sets default values if applicable.
func (v *Voting) SetDefault() *Voting {
	if v == nil {
		v = new(Voting)
	}

	if v.MaxPendingRequests == 0 {
		v.MaxPendingRequests = defaultMaxPendingRequests
	}
	if v.ProposalExpiration <= 0 {
		v.ProposalExpiration = defaultProposalExpiration
	}
	if v.RestoreExpiration <= 0 {
		v.RestoreExpiration = defaultRestoreExpiration
	}
	if v.HistorySize <= 1 {
		v.HistorySize = defaultVotingHistorySize
	}
	if v.FinalizedBufferSize <= 0 {
		v.FinalizedBufferSize = defaultFinalizedBufferSize
	}

	return v
}

// validate checks that Voting holds viable values.
func (v *Voting) validate() error {
	if v.ProposalExpiration <= 0 {
		return errProposalExpirationPositive
	}

	if v.RestoreExpiration <= 0 {
		return errRestoreExpirationPositive
	}

	if v.MaxPendingRequests == 0 {
		return errMaxPendingRequestsPositive
	}

	if v.HistorySize <= 1 {
		return errHistorySizeTooSmall
	}

	if v.FinalizedBufferSize <= 0 {
		return errFinalizedBufferSizePositive
	}

	if v.MaxProviderVote < 0 || v.MaxProviderVote > 1 {
		return errMaxProviderVoteOutOfRange
	}

	return nil
}

// secretVersionName is a pinned Secret Manager version: an alias such as latest could
// change the proxy's on-chain identity on any restart.
var secretVersionName = regexp.MustCompile(`^projects/[^/]+/secrets/[^/]+/versions/[1-9][0-9]*$`)

// validateSecretVersion checks that a non-empty name is a numbered secret version.
func validateSecretVersion(name string) error {
	if name != "" && !secretVersionName.MatchString(name) {
		return fmt.Errorf("%w: %q", errPrivateKeySecretVersionInvalid, name)
	}
	return nil
}

// PrivateKeyFromEnv extracts ecdsa private key from env variable.
//
// The value is parsed by ParsePrivateKey.
func PrivateKeyFromEnv(variableName string) (*ecdsa.PrivateKey, error) {
	if len(variableName) == 0 {
		variableName = DefaultPrivateKeyVariable
	}
	skStr, exists := os.LookupEnv(variableName)

	if !exists {
		return nil, fmt.Errorf("no %s env variable stored", variableName)
	}

	return ParsePrivateKey(skStr)
}

// ParsePrivateKey decodes a 32-byte hex private key, 0x or 0X prefixed or not;
// surrounding whitespace is ignored.
func ParsePrivateKey(skStr string) (*ecdsa.PrivateKey, error) {
	skStr = strings.TrimSpace(skStr)
	skStr, _ = strings.CutPrefix(skStr, "0x")
	skStr, _ = strings.CutPrefix(skStr, "0X")

	if len(skStr)%2 != 0 {
		skStr = "0" + skStr
	}

	skB, err := hex.DecodeString(skStr)
	if err != nil {
		return nil, errInvalidPrivateKeyString
	}

	return crypto.ToECDSA(skB)
}
