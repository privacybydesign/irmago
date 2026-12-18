package client

import (
	"time"

	"github.com/privacybydesign/irmago/common/clientmodels"
	"github.com/privacybydesign/irmago/eudi"
	"github.com/privacybydesign/irmago/eudi/isomdoc"
	"github.com/privacybydesign/irmago/eudi/services"
)

// isomdocSessionAdapter adapts the session struct to the isomdoc client's Handler interface.
type isomdocSessionAdapter struct {
	session *session
}

func (a *isomdocSessionAdapter) Failure(err *clientmodels.SessionError) {
	a.session.State.Status = clientmodels.Status_Error
	a.session.State.Error = err
	a.session.finish()
}

func (a *isomdocSessionAdapter) Dismissed() {
	a.session.State.Status = clientmodels.Status_Dismissed
	a.session.finish()
}

func (a *isomdocSessionAdapter) DeliverDcApiResponse(response string) {
	a.session.State.DcApiResponse = response
}

// A failed log write does not fail the session: the response is already sealed
// and on its way to the verifier.
func (a *isomdocSessionAdapter) Success(logs []clientmodels.LogCredential, zeroKnowledge bool, disclosureDuration time.Duration) {
	a.session.State.ZeroKnowledge = zeroKnowledge
	// Zero when the consent callback never ran, which omitempty then drops.
	a.session.State.DisclosureDurationMs = disclosureDuration.Milliseconds()

	logService := services.NewEudiLogService(a.session.client.eudiStorage, a.session.client.locale())
	if err := logService.AddDisclosureLog(
		clientmodels.Protocol_ISO18013_5, a.session.State.Requestor, logs); err != nil {
		eudi.Logger.Errorf("failed to store org-iso-mdoc disclosure log: %v", err)
	}

	a.session.State.Status = clientmodels.Status_Success
	a.session.finish()
}

func (a *isomdocSessionAdapter) RequestPermission(
	plan *clientmodels.DisclosurePlan,
	requestor *clientmodels.TrustedParty,
	callback isomdoc.PermissionHandler,
) {
	a.session.State.Status = clientmodels.Status_RequestPermission
	a.session.State.Type = clientmodels.Type_Disclosure
	a.session.State.Protocol = clientmodels.Protocol_ISO18013_5
	a.session.State.Requestor = *requestor
	a.session.State.DisclosurePlan = plan
	a.session.isomdocPermissionHandler = callback
	a.session.dispatchState()
}
