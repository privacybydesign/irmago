package sessiontest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/privacybydesign/irmago/client"
	"github.com/privacybydesign/irmago/eudi/credentials/mdoc/zk"
	"github.com/stretchr/testify/require"
)

// sidecarZkSystem is a zk.System served by testdata/zk-prover, so a test wallet
// proves with the real longfellow library without irmago linking it.
type sidecarZkSystem struct {
	base     string
	name     string
	circuits []zk.Circuit
}

// newSidecarZkSystem skips the test when the prover is not running.
func newSidecarZkSystem(t *testing.T) zk.System {
	t.Helper()
	base := os.Getenv("ZK_PROVER_URL")
	if base == "" {
		base = "http://localhost:8007"
	}
	httpClient := http.Client{Timeout: 3 * time.Second}
	response, err := httpClient.Get(base + "/circuits")
	if err != nil {
		t.Skipf("zk prover not reachable at %s: %v", base, err)
	}
	defer response.Body.Close()

	system := &sidecarZkSystem{base: base}
	require.NoError(t, json.NewDecoder(response.Body).Decode(&system.circuits))
	var name struct{ Name string }
	require.NoError(t, getJSON(base+"/name", &name))
	system.name = name.Name
	return system
}

func (s *sidecarZkSystem) Name() string           { return s.name }
func (s *sidecarZkSystem) Circuits() []zk.Circuit { return s.circuits }

func (s *sidecarZkSystem) Prove(request zk.ProofRequest) ([]byte, error) {
	var answer struct {
		Proof []byte `json:"proof"`
	}
	if err := postJSON(s.base+"/prove", request, &answer); err != nil {
		return nil, err
	}
	return answer.Proof, nil
}

func (s *sidecarZkSystem) Verify(request zk.VerificationRequest) error {
	return postJSON(s.base+"/verify", request, nil)
}

func postJSON(url string, body, into any) error {
	encoded, err := json.Marshal(body)
	if err != nil {
		return err
	}
	// Proving runs for seconds, more under emulation.
	httpClient := http.Client{Timeout: 5 * time.Minute}
	response, err := httpClient.Post(url, "application/json", bytes.NewReader(encoded))
	if err != nil {
		return err
	}
	defer response.Body.Close()
	return decodeAnswer(response, into)
}

func getJSON(url string, into any) error {
	response, err := http.Get(url)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	return decodeAnswer(response, into)
}

func decodeAnswer(response *http.Response, into any) error {
	if response.StatusCode >= 300 {
		body, _ := io.ReadAll(response.Body)
		return fmt.Errorf("zk prover: %s: %s", response.Status, body)
	}
	if into == nil {
		return nil
	}
	return json.NewDecoder(response.Body).Decode(into)
}

// createPidIssuerTestClientWithProver is createPidIssuerTestClient with a prover.
func createPidIssuerTestClientWithProver(t *testing.T, prover zk.System) (*client.Client, *MockSessionHandler) {
	t.Helper()
	c, _, sessionHandler := instantiateClientWithProver(t, readEudiPidIssuerPyCA(t), "en", prover)
	return c, sessionHandler
}
