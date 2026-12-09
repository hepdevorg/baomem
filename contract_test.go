package baomem_test

import (
	"testing"

	"github.com/hepdevorg/baomem"
	"github.com/hepdevorg/baomem/contract"
)

// TestContract runs the contract against a fresh double per case.
func TestContract(t *testing.T) {
	t.Parallel()

	contract.Run(t, func(t testing.TB) contract.Target {
		s := baomem.New(t)

		return contract.Target{Address: s.URL, RootToken: s.RootToken, Advance: s.Advance}
	})
}
