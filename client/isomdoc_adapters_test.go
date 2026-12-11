package client

import (
	"encoding/json"
	"testing"

	"github.com/privacybydesign/irmago/common/clientmodels"
	"github.com/stretchr/testify/require"
)

// TestIsomdocPermissionRequestReachesTheUI: the adapter puts the plan and the
// requestor on the state, tells the app which exchange it is showing, and keeps
// the callback for HandleUserInteraction.
func TestIsomdocPermissionRequestReachesTheUI(t *testing.T) {
	session, spy := newFinishTestSession()
	adapter := &isomdocSessionAdapter{session: session}
	origin := "https://verifier.example.com"

	var granted bool
	adapter.RequestPermission(&clientmodels.DisclosurePlan{},
		&clientmodels.TrustedParty{Name: origin, Origin: &origin},
		func(g bool, _ []clientmodels.DisclosureDisconSelection) { granted = g })

	require.Equal(t, []clientmodels.SessionStatus{clientmodels.Status_RequestPermission}, spy.statuses)
	require.Equal(t, clientmodels.Protocol_ISO18013_5, session.State.Protocol,
		"the app is told which exchange it is showing")
	require.Equal(t, origin, session.State.Requestor.Name)
	require.NotNil(t, session.State.DisclosurePlan)

	session.isomdocPermissionHandler(true, nil)
	require.True(t, granted)
}

// TestDisclosureDurationOmittedWhenUnmeasured: omitempty has to drop an unset
// duration rather than hand the app a zero, which it would render as a proof
// that took no time. A disclosure genuinely completing inside a millisecond is
// not a case this transport has: the proof alone is seconds.
func TestDisclosureDurationOmittedWhenUnmeasured(t *testing.T) {
	measured, err := json.Marshal(clientmodels.SessionState{DisclosureDurationMs: 1234})
	require.NoError(t, err)
	require.Contains(t, string(measured), `"disclosure_duration_ms":1234`)

	unmeasured, err := json.Marshal(clientmodels.SessionState{})
	require.NoError(t, err)
	require.NotContains(t, string(unmeasured), "disclosure_duration_ms",
		"a zero must not reach the app as a measurement")
}
