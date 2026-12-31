package server

import (
	"bytes"
	"context"
	"crypto/rsa"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"reflect"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"github.com/go-chi/chi/v5/middleware"
	"github.com/go-errors/errors"
	"github.com/golang-jwt/jwt/v4"
	"github.com/privacybydesign/irmago/internal/common"
	"github.com/privacybydesign/irmago/irma"
	"github.com/sirupsen/logrus"
	prefixed "github.com/x-cray/logrus-prefixed-formatter"
)

var Logger *logrus.Logger = logrus.StandardLogger()

type SessionPackage struct {
	SessionPtr      *irma.Qr                     `json:"sessionPtr"`
	Token           irma.RequestorToken          `json:"token,omitempty"`
	FrontendRequest *irma.FrontendSessionRequest `json:"frontendRequest"`
}

// SessionResult contains session information such as the session status, type, possible errors,
// and disclosed attributes or attribute-based signature if appropriate to the session type.
type SessionResult struct {
	Token       irma.RequestorToken          `json:"token"`
	Status      irma.ServerStatus            `json:"status"`
	Type        irma.Action                  `json:"type"`
	ProofStatus irma.ProofStatus             `json:"proofStatus,omitempty"`
	Disclosed   [][]*irma.DisclosedAttribute `json:"disclosed,omitempty"`
	Signature   *irma.SignedMessage          `json:"signature,omitempty"`
	Err         *irma.RemoteError            `json:"error,omitempty"`
	NextSession irma.RequestorToken          `json:"nextSession,omitempty"`

	LegacySession bool `json:"-"` // true if request was started with legacy (i.e. pre-condiscon) session request
}

// SessionHandler is a function that can handle a session result
// once an IRMA session has completed.
type SessionHandler func(*SessionResult)

type LogOptions struct {
	Response, Headers, From, EncodeBinary bool
}

// LegacySessionResult is a pre-condiscon version of SessionResult.
// Remove this when dropping support for legacy pre-condiscon session requests.
type LegacySessionResult struct {
	Token       irma.RequestorToken        `json:"token"`
	Status      irma.ServerStatus          `json:"status"`
	Type        irma.Action                `json:"type"`
	ProofStatus irma.ProofStatus           `json:"proofStatus,omitempty"`
	Disclosed   []*irma.DisclosedAttribute `json:"disclosed,omitempty"`
	Signature   *irma.SignedMessage        `json:"signature,omitempty"`
	Err         *irma.RemoteError          `json:"error,omitempty"`
}

const (
	ComponentRevocation      = "revocation"
	ComponentSession         = "session"
	ComponentFrontendSession = "frontendsession"
	ComponentStatic          = "static"
)

const (
	ReadTimeout  = 2 * time.Second
	WriteTimeout = 2 * ReadTimeout
)

var PostSizeLimit int64 = 10 << 20 // 10 MB

// Legacy returns a pre-condiscon version of this SessionResult.
// Remove this when dropping support for legacy pre-condiscon session requests.
func (r *SessionResult) Legacy() *LegacySessionResult {
	var disclosed []*irma.DisclosedAttribute
	for _, l := range r.Disclosed {
		disclosed = append(disclosed, l[0])
	}
	return &LegacySessionResult{r.Token, r.Status, r.Type, r.ProofStatus, disclosed, r.Signature, r.Err}
}

// RemoteError converts an error and an explaining message to an *irma.RemoteError.
func RemoteError(err Error, message string) *irma.RemoteError {
	var stack string
	Logger.WithFields(logrus.Fields{
		"status":      err.Status,
		"description": err.Description,
		"error":       err.Type,
		"message":     common.SanitizeForLog(message),
	}).Warnf("Sending session error")
	if Logger.IsLevelEnabled(logrus.DebugLevel) {
		stack = string(debug.Stack())
		Logger.Warn(stack)
	}
	return &irma.RemoteError{
		Status:      err.Status,
		Description: err.Description,
		ErrorName:   string(err.Type),
		Message:     message,
		Stacktrace:  stack,
	}
}

// JsonResponse JSON-marshals the specified object or error
// and returns it along with a suitable HTTP status code
func JsonResponse(v any, err *irma.RemoteError) (int, []byte) {
	return encodeValOrError(v, err, json.Marshal)
}

func BinaryResponse(v any, err *irma.RemoteError) (int, []byte) {
	return encodeValOrError(v, err, irma.MarshalBinary)
}

func encodeValOrError(v any, err *irma.RemoteError, encoder func(any) ([]byte, error)) (int, []byte) {
	msg := v
	status := http.StatusOK
	if err != nil {
		msg = err
		status = err.Status
	}
	b, e := encoder(msg)
	if e != nil {
		Logger.Error("Failed to serialize response:", e.Error())
		return http.StatusInternalServerError, nil
	}
	return status, b
}

// WriteError writes the specified error and explaining message as JSON to the http.ResponseWriter.
func WriteError(w http.ResponseWriter, err Error, msg string) {
	WriteResponse(w, nil, RemoteError(err, msg))
}

// WriteJson writes the specified object as JSON to the http.ResponseWriter.
func WriteJson(w http.ResponseWriter, object any) {
	WriteResponse(w, object, nil)
}

func WriteBinaryResponse(w http.ResponseWriter, object any, rerr *irma.RemoteError) {
	status, bts := BinaryResponse(object, rerr)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(status)
	_, _ = w.Write(bts)
}

// WriteResponse writes the specified object or error as JSON to the http.ResponseWriter.
func WriteResponse(w http.ResponseWriter, object any, rerr *irma.RemoteError) {
	status, bts := JsonResponse(object, rerr)
	w.Header().Set("Content-Type", "application/json; charset=UTF-8")
	w.WriteHeader(status)
	_, err := w.Write(bts)
	if err != nil {
		_ = LogWarning(fmt.Errorf("failed to write response: %w", err))
	}
}

// WriteString writes the specified string to the http.ResponseWriter.
func WriteString(w http.ResponseWriter, str string) {
	w.Header().Set("Content-Type", "text/plain")
	w.WriteHeader(http.StatusOK)
	_, err := w.Write([]byte(str))
	if err != nil {
		_ = LogWarning(fmt.Errorf("failed to write response: %w", err))
	}
}

// ParseSessionRequest attempts to parse the input as an irma.RequestorRequest instance, accepting (skipping "irma.")
//   - RequestorRequest instances directly (ServiceProviderRequest, SignatureRequestorRequest, IdentityProviderRequest)
//   - SessionRequest instances (DisclosureRequest, SignatureRequest, IssuanceRequest)
//   - JSON representations ([]byte or string) of any of the above.
func ParseSessionRequest(request any) (irma.RequestorRequest, error) {
	rr, e := parseInput(request)
	if e != nil {
		return nil, e
	}
	rr.Base().SetDefaultsIfNecessary()

	return rr, e
}

func parseInput(request any) (irma.RequestorRequest, error) {
	switch r := request.(type) {
	case irma.RequestorRequest:
		return r, nil
	case irma.SessionRequest:
		return wrapSessionRequest(r)
	case string:
		return parseInput([]byte(r))
	case []byte:
		var isRequestorRequest bool
		ldContext, err := common.ParseLDContext(r)
		if err != nil {
			return nil, err
		}
		if ldContext == "" {
			ldContext, err = common.ParseNestedLDContext(r)
			if err != nil {
				return nil, err
			}
			if ldContext != "" {
				isRequestorRequest = true
			}
		}

		if ldContext == "" {
			return parseLegacySessionRequest(r)
		}

		if isRequestorRequest {
			var msg irma.RequestorRequest
			switch ldContext {
			case irma.LDContextDisclosureRequest:
				msg = &irma.ServiceProviderRequest{}
			case irma.LDContextSignatureRequest:
				msg = &irma.SignatureRequestorRequest{}
			case irma.LDContextIssuanceRequest:
				msg = &irma.IdentityProviderRequest{}
			default:
				return nil, errors.New("Invalid requestor request type")
			}
			if err := irma.UnmarshalValidate(r, msg); err != nil {
				return nil, err
			}
			return msg, nil
		} else {
			var msg irma.SessionRequest
			switch ldContext {
			case irma.LDContextDisclosureRequest:
				msg = &irma.DisclosureRequest{}
			case irma.LDContextSignatureRequest:
				msg = &irma.SignatureRequest{}
			case irma.LDContextIssuanceRequest:
				msg = &irma.IssuanceRequest{}
			default:
				return nil, errors.New("Invalid session request type")
			}
			if err := irma.UnmarshalValidate(r, msg); err != nil {
				return nil, err
			}
			return wrapSessionRequest(msg)
		}
	default:
		return nil, errors.New("Invalid request type")
	}
}

func wrapSessionRequest(request irma.SessionRequest) (irma.RequestorRequest, error) {
	switch r := request.(type) {
	case *irma.DisclosureRequest:
		return &irma.ServiceProviderRequest{Request: r}, nil
	case *irma.SignatureRequest:
		return &irma.SignatureRequestorRequest{Request: r}, nil
	case *irma.IssuanceRequest:
		return &irma.IdentityProviderRequest{Request: r}, nil
	default:
		return nil, errors.New("Invalid session type")
	}
}

// LocalIP returns the IP address of one of the (non-loopback) network interfaces
func LocalIP() (string, error) {
	// Based on https://play.golang.org/p/BDt3qEQ_2H from https://stackoverflow.com/a/23558495
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", err
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 {
			continue // interface down
		}
		if iface.Flags&net.FlagLoopback != 0 {
			continue // loopback interface
		}
		addrs, err := iface.Addrs()
		if err != nil {
			return "", err
		}
		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil || ip.IsLoopback() {
				continue
			}
			ip = ip.To4()
			if ip == nil {
				continue // not an ipv4 address
			}
			return ip.String(), nil
		}
	}
	return "", errors.New("No IP found")
}

func Verbosity(level int) logrus.Level {
	switch {
	case level == 1:
		return logrus.DebugLevel
	case level > 1:
		return logrus.TraceLevel
	default:
		return logrus.InfoLevel
	}
}

func TypeString(x any) string {
	return reflect.TypeOf(x).String()
}

func ResultJwt(sessionresult *SessionResult, issuer string, validity int, privatekey *rsa.PrivateKey) (string, error) {
	standardclaims := jwt.StandardClaims{
		Issuer:   issuer,
		IssuedAt: time.Now().Unix(),
		Subject:  string(sessionresult.Type) + "_result",
	}
	standardclaims.ExpiresAt = standardclaims.IssuedAt + int64(validity)

	var claims jwt.Claims
	if sessionresult.LegacySession {
		claims = struct {
			jwt.StandardClaims
			*LegacySessionResult
		}{standardclaims, sessionresult.Legacy()}
	} else {
		claims = struct {
			jwt.StandardClaims
			*SessionResult
		}{standardclaims, sessionresult}
	}

	// Sign the jwt and return it
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	return token.SignedString(privatekey)
}

func DoResultCallback(callbackUrl string, result *SessionResult, issuer string, validity int, privatekey *rsa.PrivateKey) {
	logger := Logger.WithFields(logrus.Fields{"session": result.Token, "callbackUrl": callbackUrl})
	if !strings.HasPrefix(callbackUrl, "https") {
		logger.Warn("POSTing session result to callback URL without TLS: attributes are unencrypted in traffic")
	} else {
		logger.Debug("POSTing session result")
	}

	var res any
	if privatekey != nil {
		var err error
		res, err = ResultJwt(result, issuer, validity, privatekey)
		if err != nil {
			_ = LogError(fmt.Errorf("failed to create JWT for result callback: %w", err))
			return
		}
	} else {
		res = result
	}

	if err := irma.NewHTTPTransport(callbackUrl, false).Post("", nil, res); err != nil {
		// not our problem, log it and go on
		logger.Warn(fmt.Errorf("failed to POST session result to callback URL: %w", err))
	}
}

func log(level logrus.Level, err error, msg ...string) error {
	writer := Logger.WithFields(logrus.Fields{"err": TypeString(err), "msg": strings.Join(msg, " ")}).WriterLevel(level)
	if e, ok := err.(*errors.Error); ok && Logger.IsLevelEnabled(logrus.DebugLevel) {
		_, _ = writer.Write([]byte(e.ErrorStack()))
	} else {
		_, _ = writer.Write([]byte(err.Error()))
	}
	return err
}

func LogFatal(err error, msg ...string) error {
	logger := Logger.WithFields(logrus.Fields{"err": TypeString(err), "msg": strings.Join(msg, " ")})
	// using log() for this doesn't seem to do anything
	if e, ok := err.(*errors.Error); ok && Logger.IsLevelEnabled(logrus.DebugLevel) {
		logger.Fatal(e.ErrorStack())
	} else {
		logger.Fatalf("%s", err.Error())
	}
	return err
}

func LogError(err error, msg ...string) error {
	return log(logrus.ErrorLevel, err, msg...)
}

func LogWarning(err error, msg ...string) error {
	return log(logrus.WarnLevel, err, msg...)
}

// loggableHeaders is the allowlist of HTTP header names that may be reported as
// present in logs. The header value is never logged: an allowlisted header is
// recorded with the constant marker "<present>", any other header with
// "[redacted]". Logging only constants (never a header value) is what clears the
// CodeQL clear-text-logging finding (CWE-312) — sanitizing the value is not a
// barrier, since stripping CR/LF does not make a value non-sensitive. An
// allowlist still fails closed: credentials and PII in unanticipated or
// deployment-specific headers (e.g. Proxy-Authorization, X-Api-Key,
// X-Forwarded-For, X-IRMA-Keyshare-Username) never leak into logs, and the
// protection does not silently degrade as new headers are introduced.
var loggableHeaders = map[string]struct{}{
	"accept":                    {},
	"accept-encoding":           {},
	"accept-language":           {},
	"cache-control":             {},
	"connection":                {},
	"content-length":            {},
	"content-type":              {},
	"host":                      {},
	"user-agent":                {},
	"x-irma-minprotocolversion": {},
	"x-irma-maxprotocolversion": {},
}

// filterHeaders returns a copy of headers in which no header value is ever
// retained: allowlisted headers are reported with the constant marker "<present>"
// (their presence is safe to record), every other header with "[redacted]". By
// logging only constant strings instead of header values, the data flow CodeQL
// traces for clear-text logging (CWE-312) is broken at the source.
func filterHeaders(headers http.Header) http.Header {
	filtered := make(http.Header, len(headers))
	for k := range headers {
		if _, ok := loggableHeaders[strings.ToLower(k)]; ok {
			filtered[k] = []string{"<present>"}
		} else {
			filtered[k] = []string{"[redacted]"}
		}
	}
	return filtered
}

func LogRequest(typ, proto, method, url, from string, headers http.Header, message []byte) {
	fields := logrus.Fields{
		"type":   typ,
		"proto":  proto,
		"method": method,
		"url":    common.SanitizeForLog(url),
	}
	if len(headers) > 0 {
		fields["headers"] = filterHeaders(headers)
	}
	if len(message) > 0 {
		if headers.Get("Content-Type") == "application/octet-stream" {
			fields["message"] = hex.EncodeToString(message)
		} else {
			fields["message"] = common.SanitizeForLog(string(message))
		}
	}
	if from != "" {
		fields["from"] = common.SanitizeForLog(from)
	}
	Logger.WithFields(fields).Tracef("=> request")
}

func LogResponse(url string, status int, duration time.Duration, binary bool, response []byte) {
	fields := logrus.Fields{
		"status":   status,
		"duration": duration.String(),
	}
	if len(response) > 0 {
		if binary {
			fields["response"] = hex.EncodeToString(response)
		} else {
			fields["response"] = string(response)
		}
	}
	l := Logger.WithFields(fields)
	if status < 400 {
		l.Trace("<= response")
	} else {
		l.WithField("url", common.SanitizeForLog(url)).Warn("<= response")
	}
}

func ToJson(o any) string {
	bts, _ := json.Marshal(o)
	return string(bts)
}

func NewLogger(verbosity int, quiet bool, json bool) *logrus.Logger {
	logger := logrus.New()

	if quiet {
		logger.Out = io.Discard
		return logger
	}

	logger.Level = Verbosity(verbosity)
	if json {
		logger.SetFormatter(&logrus.JSONFormatter{})
	} else {
		logger.SetFormatter(&prefixed.TextFormatter{
			FullTimestamp: true,
			DisableColors: runtime.GOOS == "windows",
		})
	}

	return logger
}

func SizeLimitMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, PostSizeLimit)
		next.ServeHTTP(w, r)
	})
}

func TimeoutMiddleware(except []string, timeout time.Duration) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			for _, e := range except {
				if strings.HasSuffix(r.URL.Path, e) {
					next.ServeHTTP(w, r)
					return
				}
			}

			// We set the timeout as deadline in the request's context such that the next handler
			// can abort its actions and return an appropriate error response. If the next handler does
			// not return a response within 200 milliseconds after the deadline expires, then we assume
			// it froze and invoke the http.TimeoutHandler, which will send a 503 Service Unavailable.
			nextHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ctx, cancel := context.WithTimeout(r.Context(), timeout)
				defer cancel()
				next.ServeHTTP(w, r.WithContext(ctx))
			})

			http.TimeoutHandler(nextHandler, timeout+200*time.Millisecond, "").ServeHTTP(w, r)
		})
	}
}

// LogMiddleware is middleware for logging HTTP requests and responses.
func LogMiddleware(typ string, opts LogOptions) func(next http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if Logger.IsLevelEnabled(logrus.TraceLevel) {
				var message []byte
				var err error

				// Read r.Body, and then replace with a fresh ReadCloser for the next handler
				if message, err = io.ReadAll(r.Body); err != nil {
					message = []byte("<failed to read body: " + err.Error() + ">")
				}
				_ = r.Body.Close()
				r.Body = io.NopCloser(bytes.NewBuffer(message))

				var headers http.Header
				var from string
				if opts.Headers {
					headers = r.Header
				}
				if opts.From {
					from = r.RemoteAddr
				}
				LogRequest(typ, r.Proto, r.Method, r.URL.String(), from, headers, message)
			}

			// copy output of HTTP handler to our buffer for later logging
			ww := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
			var buf *bytes.Buffer
			if opts.Response {
				buf = new(bytes.Buffer)
				ww.Tee(buf)
			}

			// print response afterwards
			var resp []byte
			var start time.Time
			defer func() {
				if ww.Header().Get("Content-Type") == "text/event-stream" {
					return
				}
				if opts.Response && ww.BytesWritten() > 0 {
					resp = buf.Bytes()
				}
				if ww.Status() >= 400 {
					resp = nil // avoid printing stacktraces and SSE in response
				}
				if strings.Contains(ww.Header().Get("Cache-Control"), "no-store") {
					resp = nil // may contain personal data or a token
				}
				var hexencode bool
				if opts.EncodeBinary && !strings.HasPrefix(ww.Header().Get("Content-Type"), "application/json") {
					hexencode = true
				}
				LogResponse(r.URL.String(), ww.Status(), time.Since(start), hexencode, resp)
			}()

			// start timer and preform request
			start = time.Now()
			next.ServeHTTP(ww, r)
		})
	}
}

// RecoverMiddleware is middleware that logs and returns a 500 error if something unhandled (panic) occurs
func RecoverMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			res := recover()
			if res != nil {
				LogError(errors.Errorf("Internal server error: %v", res))
				WriteError(w, ErrorInternal, "")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func ParseBody(r *http.Request, input any) error {
	defer common.Close(r.Body)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		Logger.WithField("error", err).Info("Malformed request: could not read request body")
		return err
	}

	switch i := input.(type) {
	case *string:
		*i = string(body)
	default:
		if err = json.Unmarshal(body, input); err != nil {
			Logger.WithField("error", err).Info("Malformed request: could not parse request body")
			return err
		}
	}
	return nil
}

func FilterStopError(err error) error {
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}

type HTTPResponseRecorder struct {
	wrapped http.ResponseWriter
	Flushed bool

	statusCode int
	header     http.Header
	body       []byte
}

func NewHTTPResponseRecorder(w http.ResponseWriter) *HTTPResponseRecorder {
	return &HTTPResponseRecorder{
		wrapped: w,
		header:  w.Header().Clone(),
	}
}

// Header implements http.ResponseWriter
func (r *HTTPResponseRecorder) Header() http.Header {
	return r.header
}

// Write implements http.ResponseWriter
func (r *HTTPResponseRecorder) Write(b []byte) (int, error) {
	r.body = append(r.body, b...)
	return len(b), nil
}

// WriteHeader implements http.ResponseWriter
func (r *HTTPResponseRecorder) WriteHeader(statusCode int) {
	r.statusCode = statusCode
}

// Flush implements http.Flusher.
func (r *HTTPResponseRecorder) Flush() {
	if !r.Flushed {
		maps.Copy(r.wrapped.Header(), r.Header())
		if r.statusCode > 0 {
			r.wrapped.WriteHeader(r.statusCode)
		}
		r.Flushed = true
	}
	if len(r.body) > 0 {
		r.wrapped.Write(r.body)
		if flusher, ok := r.wrapped.(http.Flusher); ok {
			flusher.Flush()
		}
		r.body = nil
	}
}
