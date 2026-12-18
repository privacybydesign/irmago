package dcql

import (
	"fmt"

	"github.com/privacybydesign/irmago/common/clientmodels"
	"github.com/privacybydesign/irmago/eudi/scheme"
)

// DcqlHandler orchestrates the handling of a complete DCQL query by delegating
// individual credential queries to the appropriate DcqlCredentialQueryHandler
// based on credential format. It also handles credential_sets aggregation and
// disclosure plan building.
type DcqlHandler struct {
	credentialQueryHandlers []DcqlCredentialQueryHandler
}

// NewDcqlHandler creates a new DcqlHandler with the given credential query handlers.
func NewDcqlHandler(handlers []DcqlCredentialQueryHandler) *DcqlHandler {
	return &DcqlHandler{credentialQueryHandlers: handlers}
}

// DcqlResult contains the results of processing a full DCQL query.
type DcqlResult struct {
	// Per-query results keyed by credential query ID.
	QueryResults map[string]*CredentialQueryResult
}

// CandidateQuery is one option the user can pick in a pick-one: a credential the
// wallet holds, the DCQL query it would answer, and the claims it would reveal.
//
// All three identify it, because one credential can appear as several options:
//
//   - Across queries. A verifier asks age_over_18 in query "a" and age_over_21 in
//     query "b"; one age credential answers both, so it appears twice. QueryId
//     tells those apart — answered under the wrong id, the verifier sees its
//     other query unanswered and rejects the response.
//
//   - Within one query. Two options of a credential_sets choice can both be
//     satisfied by that same credential, differing only in which element they
//     reveal. Hash and QueryId are equal there, so PathKeys is the only tiebreak.
type CandidateQuery struct {
	// Hash identifies the stored credential this option would present.
	Hash string
	// QueryId is the DCQL credential query this option answers.
	QueryId string
	// PathKeys are the clientmodels.ClaimPathKey values this option would
	// disclose — the tiebreak when Hash and QueryId are both equal.
	PathKeys map[string]struct{}
}

// ChoiceQueryIds lists, in the order of one pick-one's owned options, which
// query each candidate answers. A list per pick-one rather than one map for the
// whole request, for the reason given on CandidateQuery.
type ChoiceQueryIds []CandidateQuery

// QueryIdFor resolves which query a selected credential answers: the candidate
// with this hash whose disclosed paths cover the ones selected. Falls back to
// the first candidate with the hash, and to "" when the choice holds none —
// which PrepareDisclosure reports as an unknown query rather than guessing.
func (c ChoiceQueryIds) QueryIdFor(hash string, selectedPaths [][]any) string {
	fallback := ""
	for _, candidate := range c {
		if candidate.Hash != hash {
			continue
		}
		if fallback == "" {
			fallback = candidate.QueryId
		}
		if candidate.covers(selectedPaths) {
			return candidate.QueryId
		}
	}
	return fallback
}

// covers reports whether this candidate would disclose every selected path.
func (c CandidateQuery) covers(paths [][]any) bool {
	for _, path := range paths {
		if _, ok := c.PathKeys[clientmodels.ClaimPathKey(path)]; !ok {
			return false
		}
	}
	return true
}

// FindCandidates processes a complete DCQL query by delegating each credential query
// to the handler matching its format. Returns the per-query results.
func (h *DcqlHandler) FindCandidates(query DcqlQuery) (*DcqlResult, error) {
	queryResults := make(map[string]*CredentialQueryResult, len(query.Credentials))

	for _, credQuery := range query.Credentials {
		handlers := h.findHandlersForQuery(credQuery)
		if len(handlers) == 0 {
			return nil, fmt.Errorf("credential query '%s': no credential query handler for query", credQuery.Id)
		}

		merged := &CredentialQueryResult{}
		for _, handler := range handlers {
			result, err := handler.FindCandidates(credQuery)
			if err != nil {
				return nil, fmt.Errorf("credential query '%s': failed to find candidates: %w", credQuery.Id, err)
			}
			merged.OwnedCandidates = append(merged.OwnedCandidates, result.OwnedCandidates...)
			merged.ObtainableDescriptors = append(merged.ObtainableDescriptors, result.ObtainableDescriptors...)
		}

		queryResults[credQuery.Id] = merged
	}

	return &DcqlResult{QueryResults: queryResults}, nil
}

// BuildDisclosurePlan builds a DisclosurePlan from the DCQL query and candidate results.
// previousPlan is used to track issuance-during-disclosure state across refreshes.
// preExistingHashes tracks which credentials existed at session start.
//
// The second return value runs parallel to the plan's DisclosureChoicesOverview,
// one entry per pick-one, naming the query each of that pick-one's candidates
// answers. It is built here rather than in FindCandidates because this is what
// decides how queries map onto pick-ones, and the two arrangements differ: one
// pick-one per credential query without credential_sets, one per credential set
// with them — and a set merges the candidates of several queries into a single
// pick-one.
func (h *DcqlHandler) BuildDisclosurePlan(
	query DcqlQuery,
	result *DcqlResult,
	previousPlan *clientmodels.DisclosurePlan,
	preExistingHashes map[string]struct{},
) (*clientmodels.DisclosurePlan, []ChoiceQueryIds, error) {
	if query.CredentialSets != nil {
		return buildPlanFromCredentialSets(result.QueryResults, query.CredentialSets, previousPlan, preExistingHashes)
	}
	return buildPlanFromCredentialQueries(query.Credentials, result.QueryResults, previousPlan, preExistingHashes)
}

// PrepareDisclosure prepares the selected credentials for the VP token by delegating
// to the appropriate handlers based on the credential query.
func (h *DcqlHandler) PrepareDisclosure(
	query DcqlQuery,
	selections []DisclosureSelection,
	nonce string,
	audience string,
	binding ResponseBinding,
) (*PreparedDisclosure, error) {
	// Build a map from queryId -> CredentialQuery
	queryById := make(map[string]CredentialQuery, len(query.Credentials))
	for _, cq := range query.Credentials {
		queryById[cq.Id] = cq
	}

	// Group selections by handler
	type handlerIndex int
	selectionsByHandler := make(map[handlerIndex][]DisclosureSelection)
	answered := make(map[string]struct{}, len(selections))
	for _, sel := range selections {
		credQuery, ok := queryById[sel.QueryId]
		if !ok {
			return nil, fmt.Errorf("unknown query id %q in selection", sel.QueryId)
		}
		// Without `multiple`, a query takes exactly one presentation (OpenID4VP
		// 1.0 § 8.1). A second one means the choice could not be mapped back onto
		// distinct queries: two queries of one credential set option that ask the
		// same claims of the same credential type. Sending it would leave the
		// other query unanswered, so the verifier would reject the response.
		if _, again := answered[sel.QueryId]; again && !credQuery.Multiple {
			return nil, fmt.Errorf(
				"credential query %q would be answered by more than one presentation, but it does not allow multiple; "+
					"two queries of one credential set option that ask the same claims of the same credential type are not supported yet",
				sel.QueryId,
			)
		}
		answered[sel.QueryId] = struct{}{}
		// Propagate the holder binding requirement from the credential query.
		sel.RequireHolderBinding = credQuery.NeedsHolderBinding()
		sel.Claims = credQuery.Claims
		// Propagate the transport binding -- only formats whose holder-binding
		// proof is bound to the session transcript (e.g. mso_mdoc) read these.
		sel.ResponseUri = binding.ResponseUri
		sel.ResponseEncryptionKeyThumbprint = binding.EncryptionKeyThumbprint
		sel.OverDcApi = binding.OverDcApi
		sel.Origin = binding.Origin

		handlers := h.findHandlersForQuery(credQuery)
		if len(handlers) == 0 {
			return nil, fmt.Errorf("no credential query handler for query %q", sel.QueryId)
		}
		// Use the first matching handler
		for i, handler := range h.credentialQueryHandlers {
			if handler.CanHandleCredentialQuery(credQuery) {
				selectionsByHandler[handlerIndex(i)] = append(selectionsByHandler[handlerIndex(i)], sel)
				break
			}
		}
	}

	result := &PreparedDisclosure{}

	for idx, sels := range selectionsByHandler {
		handler := h.credentialQueryHandlers[idx]
		prepared, err := handler.PrepareDisclosure(sels, nonce, audience)
		if err != nil {
			return nil, fmt.Errorf("failed to prepare disclosure: %w", err)
		}
		result.QueryResponses = append(result.QueryResponses, prepared.QueryResponses...)
		result.CredentialLogs = append(result.CredentialLogs, prepared.CredentialLogs...)
	}

	return result, nil
}

func (h *DcqlHandler) findHandlersForQuery(query CredentialQuery) []DcqlCredentialQueryHandler {
	var result []DcqlCredentialQueryHandler
	for _, handler := range h.credentialQueryHandlers {
		if handler.CanHandleCredentialQuery(query) {
			result = append(result, handler)
		}
	}
	return result
}

// CollectOwnedHashes extracts all credential hashes from query results.
func CollectOwnedHashes(queryResults map[string]*CredentialQueryResult) map[string]struct{} {
	hashes := make(map[string]struct{})
	for _, result := range queryResults {
		for _, owned := range result.OwnedCandidates {
			if owned.Hash != "" {
				hashes[owned.Hash] = struct{}{}
			}
		}
	}
	return hashes
}

// SelectionsFromChoices converts the user's disclosure choices into the
// DisclosureSelections a handler can act on.
//
// The choices arrive in the order of the plan's pick-ones, one entry each, so a
// choice's POSITION is what narrows down which DCQL query it answers, and the
// selected credential and its paths pick the candidate within that choice. A
// credential hash alone cannot do it: one credential can answer several queries,
// and looking the query up by hash across the whole request routed every
// presentation to whichever query was seen last — the other query went unanswered
// and the verifier rejected the response as not satisfying its request.
//
// Transport-neutral on purpose. The same user choice means the same thing whether
// the request arrived over OpenID4VP or ISO 18013-5 device retrieval, and the
// mapping above is subtle enough that a second copy of it would be a liability.
func SelectionsFromChoices(
	choices []clientmodels.DisclosureDisconSelection,
	queryIds []ChoiceQueryIds,
) []DisclosureSelection {
	var selections []DisclosureSelection
	for i, discon := range choices {
		// A choice with no matching entry leaves the query id empty, which
		// PrepareDisclosure reports as an unknown query rather than guessing.
		var choiceQueryIds ChoiceQueryIds
		if i < len(queryIds) {
			choiceQueryIds = queryIds[i]
		}
		for _, cred := range discon.Credentials {
			claimPaths := make([][]any, 0, len(cred.AttributePaths))
			for _, path := range cred.AttributePaths {
				if len(path) > 0 {
					claimPaths = append(claimPaths, path)
				}
			}
			selections = append(selections, DisclosureSelection{
				QueryId:        choiceQueryIds.QueryIdFor(cred.CredentialHash, cred.AttributePaths),
				CredentialHash: cred.CredentialHash,
				ClaimPaths:     claimPaths,
			})
		}
	}
	return selections
}

// CredentialQueryInfos converts a query's credential queries into the
// scheme-level representation the relying-party authorization check works on.
//
// Both the credential type and the attribute names have to be read in a
// format-aware way. mso_mdoc names its credential type with doctype_value rather
// than vct_values, and its claim paths carry a namespace component that is not an
// attribute — copying only vct_values and flattening every path component made the
// validator reject every mdoc query outright: first for a missing vct, and had one
// been supplied, for requesting the namespace as though it were an unregistered
// attribute.
//
// Lives here rather than in eudi/openid4vp because authorization is not specific to
// that protocol: an ISO 18013-5 proximity reader presents a certificate carrying the
// same authorized attribute sets, and a request it is not entitled to make must be
// refused on either transport. A second copy of this mapping would be a second place
// for the mdoc-shaped queries to be got wrong.
func CredentialQueryInfos(query DcqlQuery) []scheme.CredentialQueryInfo {
	result := make([]scheme.CredentialQueryInfo, len(query.Credentials))
	for i, cq := range query.Credentials {
		result[i] = scheme.CredentialQueryInfo{
			VctValues:      cq.VctValues(),
			DocTypeValue:   cq.DocTypeValue(),
			AttributeNames: cq.AuthorizationAttributeNames(),
		}
	}
	return result
}
