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

// Success stores the disclosure log before finishing. A failure to log does not
// fail the session: the response has already been sealed and the verifier is
// waiting on it, and losing the record is worse than nothing but far better than
// losing the disclosure the user just approved.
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
