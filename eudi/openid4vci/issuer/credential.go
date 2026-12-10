package issuer

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/privacybydesign/irmago/eudi"
)

const proofTyp = "openid4vci-proof+jwt"

// iat in the future is allowed up to this much, for wallet clock drift.
const proofClockSkew = time.Minute

type credentialRequestBody struct {
	CredentialConfigurationId string `json:"credential_configuration_id"`
	Proofs                    *struct {
		Jwt []string `json:"jwt"`
	} `json:"proofs"`
}

func (s *Server) handleCredential(w http.ResponseWriter, r *http.Request) {
	token, session, ok := s.authenticate(r)
	if !ok {
		invalidToken(w)
		return
	}
	jwtProofs, errorCode := s.readCredentialRequest(r, session)
	if errorCode != "" {
		badRequest(w, errorCode)
		return
	}
	now := time.Now()
	keys, nonces, err := verifyProofs(jwtProofs, s.cfg.issuer(), now)
	if err != nil {
		eudi.Logger.Infof("openid4vci issuer: rejected key proof: %s", oneLine(err))
		badRequest(w, "invalid_proof")
		return
	}
	if !s.consumeNonces(nonces) {
		badRequest(w, "invalid_nonce")
		return
	}
	// Removing the token before signing makes it single-use, also under concurrent requests.
	if err := s.store.RemoveToken(accessTokenKey(token)); err != nil {
		invalidToken(w)
		return
	}

	cc := s.cfg.CredentialConfigurations[session.CredentialConfigurationId]
	credentials, err := s.signer.sign(cc.Metadata.Doctype, session.Claims, cc.ValidityDays, keys, now)
	if err != nil {
		eudi.Logger.Errorf("openid4vci issuer: sign credentials: %v", err)
		serverError(w)
		return
	}
	writeCredentials(w, credentials)
}

// authenticate returns the bearer access token and the session stored for it.
func (s *Server) authenticate(r *http.Request) (string, Session, bool) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || token == "" {
		return "", Session{}, false
	}
	raw, err := s.store.RetrieveToken(accessTokenKey(token))
	if err != nil {
		return "", Session{}, false
	}
	var session Session
	if err := json.Unmarshal([]byte(raw), &session); err != nil {
		eudi.Logger.Errorf("openid4vci issuer: invalid stored session: %v", err)
		return "", Session{}, false
	}
	return token, session, true
}

// readCredentialRequest returns the jwt proofs, or the OID4VCI §8.3.1.2 error code.
func (s *Server) readCredentialRequest(r *http.Request, session Session) ([]string, string) {
	var req credentialRequestBody
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.CredentialConfigurationId == "" {
		return nil, "invalid_credential_request"
	}
	if _, ok := s.cfg.CredentialConfigurations[req.CredentialConfigurationId]; !ok {
		return nil, "unknown_credential_configuration"
	}
	// The order was for one credential configuration; the same claims must not
	// end up in another.
	if req.CredentialConfigurationId != session.CredentialConfigurationId {
		return nil, "invalid_credential_request"
	}
	if req.Proofs == nil || len(req.Proofs.Jwt) == 0 || len(req.Proofs.Jwt) > int(s.cfg.BatchSize) {
		return nil, "invalid_proof"
	}
	return req.Proofs.Jwt, ""
}

// verifyProofs returns one device key per proof and the distinct nonces they use.
func verifyProofs(jwtProofs []string, issuer string, now time.Time) ([]*ecdsa.PublicKey, []string, error) {
	keys := make([]*ecdsa.PublicKey, 0, len(jwtProofs))
	var nonces []string
	seenKeys := map[string]bool{}
	for _, p := range jwtProofs {
		key, nonce, err := verifyProof(p, issuer, now)
		if err != nil {
			return nil, nil, err
		}
		// One key per credential, so the batch stays unlinkable.
		point, _ := key.Bytes()
		if seenKeys[string(point)] {
			return nil, nil, errors.New("proofs reuse a device key")
		}
		seenKeys[string(point)] = true
		keys = append(keys, key)
		if !slices.Contains(nonces, nonce) {
			nonces = append(nonces, nonce)
		}
	}
	return keys, nonces, nil
}

// consumeNonces removes each nonce; it fails if one was unknown or already used.
func (s *Server) consumeNonces(nonces []string) bool {
	for _, nonce := range nonces {
		if err := s.store.RemoveToken(nonceKey(nonce)); err != nil {
			return false
		}
	}
	return true
}

func writeCredentials(w http.ResponseWriter, credentials [][]byte) {
	out := make([]map[string]string, len(credentials))
	for i, c := range credentials {
		out[i] = map[string]string{"credential": base64.RawURLEncoding.EncodeToString(c)}
	}
	w.Header().Set(cacheControlHeader, noStoreHeader)
	writeJson(w, http.StatusOK, map[string]any{"credentials": out})
}

// verifyProof checks a jwt key proof (OID4VCI Appendix F.1) and returns the
// P-256 key from its jwk header and its nonce.
func verifyProof(proof, issuer string, now time.Time) (*ecdsa.PublicKey, string, error) {
	msg, err := jws.ParseString(proof)
	if err != nil {
		return nil, "", err
	}
	if len(msg.Signatures()) != 1 {
		return nil, "", errors.New("proof must have one signature")
	}
	headers := msg.Signatures()[0].ProtectedHeaders()
	if typ, _ := headers.Type(); typ != proofTyp {
		return nil, "", errors.New("proof typ must be " + proofTyp)
	}
	if alg, _ := headers.Algorithm(); alg != jwa.ES256() {
		return nil, "", errors.New("proof alg must be ES256")
	}
	headerKey, ok := headers.JWK()
	if !ok {
		return nil, "", errors.New("proof must carry its key in the jwk header")
	}
	key, err := jwk.Export[*ecdsa.PublicKey](headerKey)
	if err != nil {
		return nil, "", err
	}
	if key.Curve != elliptic.P256() {
		return nil, "", errors.New("proof key must be P-256")
	}

	claims, err := jwt.ParseString(proof,
		jwt.WithKey(jwa.ES256(), key),
		jwt.WithAudience(issuer),
		jwt.WithRequiredClaim(jwt.IssuedAtKey),
		jwt.WithAcceptableSkew(proofClockSkew),
		jwt.WithClock(jwt.ClockFunc(func() time.Time { return now })),
	)
	if err != nil {
		return nil, "", err
	}
	nonce, err := jwt.Get[string](claims, "nonce")
	if err != nil || nonce == "" {
		return nil, "", errors.New("proof must carry a nonce")
	}
	return key, nonce, nil
}
