package irma

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-errors/errors"
	"github.com/hashicorp/go-retryablehttp"
	"github.com/privacybydesign/gabi"
	"github.com/privacybydesign/gabi/revocation"
	sseclient "github.com/sietseringers/go-sse"
	"github.com/sirupsen/logrus"
	prefixed "github.com/x-cray/logrus-prefixed-formatter"

	"github.com/privacybydesign/irmago/internal/common"
	"github.com/privacybydesign/irmago/internal/disable_sigpipe"
)

const responseDeadline = 20 * time.Second

// HTTPTransport sends and receives JSON messages to a HTTP server.
type HTTPTransport struct {
	Server     string
	Binary     bool
	ForceHTTPS bool
	client     *retryablehttp.Client
	headers    http.Header
}

var HTTPHeaders = map[string]http.Header{}

// Logger is used for logging. If not set, init() will initialize it to logrus.StandardLogger().
var Logger *logrus.Logger

var tlsClientConfig *tls.Config

func init() {
	logger := logrus.New()
	logger.SetFormatter(&prefixed.TextFormatter{
		DisableColors:   true,
		FullTimestamp:   true,
		TimestampFormat: "15:04:05.000000",
	})
	SetLogger(logger)
}

func SetLogger(logger *logrus.Logger) {
	// A server calls this each time it starts, mostly with the logger that is already set, while
	// other goroutines are logging. Then we write nothing, as that would be a data race.
	// Setting another logger is only safe before anything else runs.
	if Logger == logger && gabi.Logger == logger && common.Logger == logger && revocation.Logger == logger {
		return
	}
	Logger = logger
	gabi.Logger = Logger
	common.Logger = Logger
	revocation.Logger = Logger
	sseclient.Logger = log.New(Logger.WithField("type", "sseclient").WriterLevel(logrus.TraceLevel), "", 0)
}

// SetTLSClientConfig sets the TLS configuration being used for future outbound connections.
// A TLS configuration instance should not be modified after being set.
func SetTLSClientConfig(config *tls.Config) {
	tlsClientConfig = config
}

// NewHTTPTransport returns a new HTTPTransport.
func NewHTTPTransport(serverURL string, forceHTTPS bool) *HTTPTransport {
	// Not a package variable: transports are made by several goroutines at once
	var transportlogger *log.Logger
	if Logger.IsLevelEnabled(logrus.TraceLevel) {
		transportlogger = log.New(Logger.WriterLevel(logrus.TraceLevel), "transport: ", 0)
	} else {
		transportlogger = log.New(io.Discard, "", 0)
	}

	if serverURL != "" && !strings.HasSuffix(serverURL, "/") {
		serverURL += "/"
	}

	// Create a transport that dials with a SIGPIPE handler (which is only active on iOS).
	// The settings are inspired on the defaults of http.DefaultTransport, including its
	// Proxy: outbound requests honour the HTTP_PROXY, HTTPS_PROXY and NO_PROXY environment
	// variables, as the rest of irmago already does through http.DefaultTransport.
	innerTransport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		TLSClientConfig:       tlsClientConfig,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialer := &net.Dialer{
				Timeout:   30 * time.Second,
				KeepAlive: 30 * time.Second,
			}
			conn, err := dialer.DialContext(ctx, network, addr)
			if err != nil {
				return conn, err
			}
			return conn, disable_sigpipe.DisableSigPipe(conn)
		},
	}

	// Create cookie jar to store cookies in
	cookieJar, err := cookiejar.New(&cookiejar.Options{PublicSuffixList: httpPublicSuffixList{}})
	if err != nil {
		Logger.Warnf("failed to create cookie jar: %s", err.Error())
		cookieJar = nil
	}

	client := &retryablehttp.Client{
		Logger:       transportlogger,
		RetryWaitMin: 100 * time.Millisecond,
		RetryWaitMax: 200 * time.Millisecond,
		RetryMax:     2,
		Backoff:      retryablehttp.DefaultBackoff,
		CheckRetry: func(ctx context.Context, resp *http.Response, err error) (bool, error) {
			if cerr := ctx.Err(); cerr != nil {
				return false, cerr
			}
			// Don't retry on 5xx (which retryablehttp does by default)
			return err != nil || resp.StatusCode == 0, err
		},
		HTTPClient: &http.Client{
			// No Timeout is set here on purpose: http.Client.Timeout covers the
			// entire request including reading the response body, and its timer
			// keeps running after Do returns, interrupting io.ReadAll(res.Body).
			// The per-request context deadline (responseDeadline, set in
			// jsonRequest and GetBytes) is the single source of truth for the
			// overall timeout. See issue #606.
			Transport: innerTransport,
			Jar:       cookieJar,
		},
	}

	var host string
	u, err := url.Parse(serverURL)
	if err != nil {
		Logger.Warnf("failed to parse URL %s: %s", serverURL, err.Error())
	} else {
		host = u.Host
	}
	headers := HTTPHeaders[host].Clone()
	if headers == nil {
		headers = http.Header{}
	}
	return &HTTPTransport{
		Server:     serverURL,
		ForceHTTPS: forceHTTPS,
		headers:    headers,
		client:     client,
	}
}

func (transport *HTTPTransport) marshal(o any) ([]byte, error) {
	if transport.Binary {
		return MarshalBinary(o)
	}
	return json.Marshal(o)
}

func (transport *HTTPTransport) unmarshal(data []byte, dst any) error {
	if transport.Binary {
		return UnmarshalBinary(data, dst)
	}
	return json.Unmarshal(data, dst)
}

func (transport *HTTPTransport) unmarshalValidate(data []byte, dst any) error {
	if transport.Binary {
		return UnmarshalValidateBinary(data, dst)
	}
	return UnmarshalValidate(data, dst)
}

func (transport *HTTPTransport) log(prefix string, message any, binary bool) {
	if !Logger.IsLevelEnabled(logrus.TraceLevel) {
		return // do nothing if nothing would be printed anyway
	}
	var str string
	switch s := message.(type) {
	case []byte:
		str = string(s)
	case string:
		str = s
	default:
		tmp, _ := json.Marshal(message)
		str = string(tmp)
		binary = false
	}
	if !binary {
		Logger.Tracef("transport: %s: %s", prefix, str)
	} else {
		Logger.Tracef("transport: %s (hex): %s", prefix, hex.EncodeToString([]byte(str)))
	}
}

// SetHeader sets a header to be sent in requests.
func (transport *HTTPTransport) SetHeader(name, val string) {
	transport.headers.Set(name, val)
}

func (transport *HTTPTransport) request(
	ctx context.Context,
	url string,
	method string,
	reader io.Reader,
	contenttype string,
) (response *http.Response, err error) {
	u := transport.Server + url
	if common.ForceHTTPS.Load() && transport.ForceHTTPS && !strings.HasPrefix(u, "https") {
		return nil, &SessionError{ErrorType: ErrorHTTPS, Err: errors.New("remote server does not use https")}
	}

	req, err := retryablehttp.NewRequestWithContext(ctx, method, u, reader)
	if err != nil {
		return nil, &SessionError{ErrorType: ErrorTransport, Err: err}
	}
	req.Header = transport.headers.Clone()
	if req.Header.Get("User-agent") == "" {
		req.Header.Set("User-Agent", "irmago")
	}
	if reader != nil && contenttype != "" {
		req.Header.Set("Content-Type", contenttype)
	}
	res, err := transport.client.Do(req)
	if err != nil {
		return nil, &SessionError{ErrorType: ErrorTransport, Err: err}
	}
	return res, nil
}

func (transport *HTTPTransport) jsonRequest(url string, method string, result any, object any) error {
	if method != http.MethodPost && method != http.MethodGet && method != http.MethodDelete {
		panic("Unsupported HTTP method " + method)
	}
	if method == http.MethodGet && object != nil {
		panic("Cannot GET and also post an object")
	}

	var reader io.Reader
	var contenttype string
	if object != nil {
		switch o := object.(type) {
		case []byte:
			transport.log("body", o, true)
			contenttype = "application/octet-stream"
			reader = bytes.NewBuffer(o)
		case string:
			transport.log("body", o, false)
			contenttype = "text/plain; charset=UTF-8"
			reader = bytes.NewBuffer([]byte(o))
		default:
			marshaled, err := transport.marshal(object)
			if err != nil {
				return &SessionError{ErrorType: ErrorSerialization, Err: err}
			}
			transport.log("body", string(marshaled), transport.Binary)
			if transport.Binary {
				contenttype = "application/octet-stream"
			} else {
				contenttype = "application/json; charset=UTF-8"
			}
			reader = bytes.NewBuffer(marshaled)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), responseDeadline)
	defer cancel()

	res, err := transport.request(ctx, url, method, reader, contenttype)
	if err != nil {
		return err
	}
	defer common.Close(res.Body)

	// For DELETE requests it's common to receive a '204 No Content' on success.
	if method == http.MethodDelete && (res.StatusCode == http.StatusOK || res.StatusCode == http.StatusNoContent) {
		return nil
	}

	body, err := io.ReadAll(res.Body)
	if err != nil {
		return &SessionError{ErrorType: ErrorServerResponse, Err: err, RemoteStatus: res.StatusCode}
	}

	if res.StatusCode == http.StatusNoContent {
		if result != nil {
			return &SessionError{
				ErrorType:    ErrorServerResponse,
				Err:          errors.New("'204 No Content' received, but result was expected"),
				RemoteStatus: res.StatusCode,
			}
		}
	} else if res.StatusCode != http.StatusOK {
		apierr := &RemoteError{}
		err = transport.unmarshal(body, apierr)
		if err != nil || apierr.ErrorName == "" { // Not an ApiErrorMessage
			// Don't report the unmarshal error: it only describes how the body failed
			// to decode (e.g. "cbor: cannot unmarshal negative integer into Go value of
			// type irma.RemoteError" for a plain 404 body on a binary transport), which
			// hides the status that actually explains the failure. See issue #695.
			return &SessionError{
				ErrorType:    ErrorServerResponse,
				Err:          unexpectedResponseError(res.StatusCode, body),
				RemoteStatus: res.StatusCode,
			}
		}
		transport.log("error", apierr, false)
		return &SessionError{ErrorType: ErrorApi, RemoteStatus: res.StatusCode, RemoteError: apierr}
	}

	// As server.LogMiddleware: such a response may contain personal data or a token
	if !strings.Contains(res.Header.Get("Cache-Control"), "no-store") {
		transport.log("response", body, transport.Binary)
	}
	if result == nil { // caller doesn't care about server response
		return nil
	}
	if _, resultstr := result.(*string); resultstr {
		*result.(*string) = string(body)
	} else {
		err = transport.unmarshalValidate(body, result)
		if err != nil {
			return &SessionError{ErrorType: ErrorServerResponse, Err: err, RemoteStatus: res.StatusCode}
		}
	}

	return nil
}

// unexpectedResponseError describes a response other than 200 or 204 whose body
// is not a RemoteError, in terms of the HTTP status and a short excerpt of the
// body.
func unexpectedResponseError(status int, body []byte) error {
	if snippet := bodySnippet(body); snippet != "" {
		return errors.Errorf("unexpected response, status %d: %s", status, snippet)
	}
	return errors.Errorf("unexpected response, status %d", status)
}

// bodySnippet returns the first bodySnippetLength characters of body, with
// whitespace collapsed and unprintable characters (which a CBOR or otherwise
// binary body consists of) dropped, so that it is safe to put in an error
// message. It returns the empty string if nothing printable is left.
func bodySnippet(body []byte) string {
	const bodySnippetLength = 100

	// Cap the input first: strings.Map, strings.Fields and []rune over a large
	// body allocate several multiples of its size to produce at most
	// bodySnippetLength runes. A UTF-8 rune is at most 4 bytes, so this is enough
	// input for the snippet in practice; a body whose printable characters are
	// sparsely spread beyond the cap yields a shorter one, which is fine.
	if len(body) > 4*bodySnippetLength {
		body = body[:4*bodySnippetLength]
	}

	printable := strings.Map(func(r rune) rune {
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			return ' '
		}
		return r
	}, string(body))

	snippet := strings.Join(strings.Fields(printable), " ")
	if runes := []rune(snippet); len(runes) > bodySnippetLength {
		snippet = strings.TrimSpace(string(runes[:bodySnippetLength])) + "..."
	}
	return snippet
}

func (transport *HTTPTransport) GetBytes(url string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), responseDeadline)
	defer cancel()

	res, err := transport.request(ctx, url, http.MethodGet, nil, "")
	if err != nil {
		return nil, &SessionError{ErrorType: ErrorTransport, Err: err}
	}
	defer common.Close(res.Body)

	if res.StatusCode != 200 {
		return nil, &SessionError{ErrorType: ErrorServerResponse, RemoteStatus: res.StatusCode}
	}
	b, err := io.ReadAll(res.Body)
	if err != nil {
		return nil, &SessionError{ErrorType: ErrorServerResponse, Err: err, RemoteStatus: res.StatusCode}
	}
	return b, nil
}

// Post sends the object to the server and parses its response into result.
func (transport *HTTPTransport) Post(url string, result any, object any) error {
	return transport.jsonRequest(url, http.MethodPost, result, object)
}

// Get performs a GET request and parses the server's response into result.
func (transport *HTTPTransport) Get(url string, result any) error {
	return transport.jsonRequest(url, http.MethodGet, result, nil)
}

// Delete performs a DELETE.
func (transport *HTTPTransport) Delete() error {
	return transport.jsonRequest("", http.MethodDelete, nil, nil)
}

// httpPublicSuffixList implements the PublicSuffixList interface for use in cookiejar.
// It is used to prevent cookies from being sent to other domains and subdomains as the host.
type httpPublicSuffixList struct{}

func (p httpPublicSuffixList) PublicSuffix(domain string) string {
	return domain
}

func (p httpPublicSuffixList) String() string {
	return "github.com/privacybydesign/irmago/httpPublicSuffixList-v1"
}
