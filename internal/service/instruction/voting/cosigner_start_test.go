package voting

import (
	"crypto/ecdsa"
	"fmt"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/flare-foundation/go-flare-common/pkg/tee/instruction"
	"github.com/flare-foundation/go-flare-common/pkg/tee/op"
	"github.com/stretchr/testify/require"

	"github.com/flare-foundation/fcc-proxy/internal/service/instruction/voting/limiter"
	"github.com/flare-foundation/fcc-proxy/internal/testutil"
	"github.com/flare-foundation/fcc-proxy/pkg/config"
	"github.com/flare-foundation/fcc-proxy/pkg/instruction/meta"
)

// cosignerMeta declares cos as every box's cosigners.
type cosignerMeta struct {
	testMeta
	cos map[common.Address]bool
}

func (m *cosignerMeta) Cosigners(_ *instruction.DataFixed) (map[common.Address]bool, uint64, error) {
	return m.cos, 0, nil
}

const cosignerStartCap = 10

func cosignerStartStorage(t *testing.T, start bool, cosigner common.Address) *Storage {
	t.Helper()

	s := NewStorage(t.Context(), (&config.Voting{
		ProposalExpiration: time.Minute,
		MaxPendingRequests: cosignerStartCap,
		CosignerStart:      start,
	}).SetDefault(), &cosignerMeta{cos: map[common.Address]bool{cosigner: true}}, nil)
	s.StoreNewRound(testutil.TestSigningPolicy)

	return s
}

func cosignerStartData(name string, command op.Command) *instruction.Data {
	return &instruction.Data{
		InstructionID:             crypto.Keccak256Hash([]byte(name)),
		TeeID:                     common.HexToAddress("dead"),
		Timestamp:                 uint64(time.Now().Unix()), //nolint:gosec // test
		RewardEpochID:             1,
		OPType:                    op.Type("EXT").Hash(),
		OPCommand:                 command.Hash(),
		OriginalMessage:           []byte("x"),
		AdditionalFixedMessage:    hexutil.Bytes{},
		AdditionalVariableMessage: hexutil.Bytes{},
	}
}

func pendingOf(r *Round, a common.Address) uint {
	for _, p := range r.limiter.TopPending(-1) {
		if p.Address == a {
			return p.Pending
		}
	}
	return 0
}

func TestCosignerStart(t *testing.T) {
	cosigner := common.HexToAddress("c0")
	outsider := common.HexToAddress("0b")

	tests := []struct {
		name    string
		start   bool
		command op.Command
		decline bool
		signer  common.Address
		opens   bool
	}{
		{"off", false, op.Command("RUN"), false, cosigner, false},
		{"off pay", false, op.Pay, false, cosigner, false},
		{"on", true, op.Command("RUN"), false, cosigner, true},
		{"on pay", true, op.Pay, false, cosigner, true},
		{"on restore", true, op.KeyDataProviderRestore, false, cosigner, true},
		{"on decline", true, op.Command("RUN"), true, cosigner, false},
		{"on outsider", true, op.Command("RUN"), false, outsider, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := cosignerStartStorage(t, tc.start, cosigner)
			d := cosignerStartData("cosigner start "+tc.name, tc.command)
			if tc.decline {
				d.AdditionalFixedMessage = []byte(meta.Decline)
			}
			round, _ := s.Get(1)

			_, err := s.AddVote(d, tc.signer, []byte{1})
			if !tc.opens {
				require.ErrorIs(t, err, limiter.ErrCannotInitialize)
				require.ErrorIs(t, round.limiter.Increment(tc.signer), limiter.ErrCannotInitialize, "a refused start leaves no limiter entry")
				return
			}
			require.NoError(t, err)
			require.Equal(t, uint(1), pendingOf(round, tc.signer))
		})
	}
}

// TestCosignerStartLimit: an admitted cosigner is capped like a provider.
func TestCosignerStartLimit(t *testing.T) {
	cosigner := common.HexToAddress("c0")
	s := cosignerStartStorage(t, true, cosigner)

	for i := range cosignerStartCap {
		_, err := s.AddVote(cosignerStartData(fmt.Sprint("limit ", i), op.Command("RUN")), cosigner, []byte{1})
		require.NoError(t, err)
	}
	_, err := s.AddVote(cosignerStartData("limit over", op.Command("RUN")), cosigner, []byte{1})
	require.ErrorIs(t, err, limiter.ErrLimitReached)
	round, _ := s.Get(1)
	require.Equal(t, uint(cosignerStartCap), pendingOf(round, cosigner))
}

func TestCosignerStartFinalizes(t *testing.T) {
	cosigner := common.HexToAddress("c0")
	s := cosignerStartStorage(t, true, cosigner)
	d := cosignerStartData("finalizes", op.Command("RUN"))

	_, err := s.AddVote(d, cosigner, []byte{1})
	require.NoError(t, err)
	for _, k := range []*ecdsa.PrivateKey{testutil.PrivKey2, testutil.PrivKey3} {
		_, err = s.AddVote(d, crypto.PubkeyToAddress(k.PublicKey), []byte{1})
		require.NoError(t, err)
	}

	round, _ := s.Get(1)
	require.Zero(t, pendingOf(round, cosigner), "finalizing frees the cosigner's slot")
	a := <-s.Out
	require.Len(t, a.Signatures, 3)
}
