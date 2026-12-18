package mdoc

import (
	"errors"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/veraison/go-cose"
)

// requestSignedAll builds a version 1.1 DeviceRequest with no per-DocRequest
// readerAuth and one readerAuthAll by pki, the way Multipaz sends a 1.1 request.
func requestSignedAll(t *testing.T, pki readerPKI, transcript SessionTranscript, items ...ItemsRequest) DeviceRequest {
	t.Helper()
	request := DeviceRequest{Version: "1.1", DeviceRequestInfo: testTag24("deviceRequestInfo")}
	for _, item := range items {
		docRequest, err := NewDocRequest(item, nil)
		if err != nil {
			t.Fatalf("NewDocRequest: %v", err)
		}
		request.DocRequests = append(request.DocRequests, docRequest)
	}
	signature, err := SignReaderAuthAll(pki.key, cose.AlgorithmES256, pki.chain(), transcript, request)
	if err != nil {
		t.Fatalf("SignReaderAuthAll: %v", err)
	}
	request.ReaderAuthAll = []cbor.RawMessage{signature}
	return request
}

func TestReaderAuthAllRoundTrip(t *testing.T) {
	pki := newReaderPKI(t, readerPKIOptions{commonName: "Acme Age Check"})
	transcript := testReaderTranscript("a")
	request := requestSignedAll(t, pki, transcript,
		testItemsRequest(AgeVerificationDocType), testItemsRequest("eu.europa.ec.eudi.pid.1", "family_name"))

	result, err := pki.verifier().VerifyReaderAuthAll(request, transcript)
	if err != nil {
		t.Fatalf("VerifyReaderAuthAll: %v", err)
	}
	if got := result.CommonName(); got != "Acme Age Check" {
		t.Errorf("reader = %q, want Acme Age Check", got)
	}
}

func TestReaderAuthAllSurvivesTheWire(t *testing.T) {
	pki := newReaderPKI(t, readerPKIOptions{})
	transcript := testReaderTranscript("a")
	encoded, err := cbor.Marshal(requestSignedAll(t, pki, transcript, testItemsRequest(AgeVerificationDocType)))
	if err != nil {
		t.Fatal(err)
	}
	request, err := DecodeDeviceRequest(encoded)
	if err != nil {
		t.Fatalf("DecodeDeviceRequest: %v", err)
	}
	if _, err := pki.verifier().VerifyReaderAuthAll(request, transcript); err != nil {
		t.Fatalf("VerifyReaderAuthAll after a round trip: %v", err)
	}
}

func TestReaderAuthAllAbsent(t *testing.T) {
	pki := newReaderPKI(t, readerPKIOptions{})
	transcript := testReaderTranscript("a")
	request := requestSignedAll(t, pki, transcript, testItemsRequest(AgeVerificationDocType))
	request.ReaderAuthAll = nil

	if _, err := pki.verifier().VerifyReaderAuthAll(request, transcript); !errors.Is(err, ErrNoReaderAuth) {
		t.Fatalf("err = %v, want ErrNoReaderAuth", err)
	}
}

func TestReaderAuthAllRefusesAnotherSession(t *testing.T) {
	pki := newReaderPKI(t, readerPKIOptions{})
	request := requestSignedAll(t, pki, testReaderTranscript("a"), testItemsRequest(AgeVerificationDocType))

	if _, err := pki.verifier().VerifyReaderAuthAll(request, testReaderTranscript("b")); err == nil {
		t.Fatal("a signature over another session's transcript verified")
	}
}

func TestReaderAuthAllCoversEveryDocRequest(t *testing.T) {
	pki := newReaderPKI(t, readerPKIOptions{})
	transcript := testReaderTranscript("a")
	request := requestSignedAll(t, pki, transcript,
		testItemsRequest(AgeVerificationDocType), testItemsRequest("eu.europa.ec.eudi.pid.1", "family_name"))

	extra, err := NewDocRequest(testItemsRequest("org.iso.18013.5.1.mDL", "portrait"), nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, tamper := range map[string]func(DeviceRequest) DeviceRequest{
		"one dropped": func(r DeviceRequest) DeviceRequest { r.DocRequests = r.DocRequests[:1]; return r },
		"one added": func(r DeviceRequest) DeviceRequest {
			r.DocRequests = append(append([]DocRequest{}, r.DocRequests...), extra)
			return r
		},
		"order swapped": func(r DeviceRequest) DeviceRequest {
			r.DocRequests = []DocRequest{r.DocRequests[1], r.DocRequests[0]}
			return r
		},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := pki.verifier().VerifyReaderAuthAll(tamper(request), transcript); err == nil {
				t.Fatal("a changed set of docRequests still verified")
			}
		})
	}
}

func TestReaderAuthAllCoversDeviceRequestInfo(t *testing.T) {
	pki := newReaderPKI(t, readerPKIOptions{})
	transcript := testReaderTranscript("a")
	request := requestSignedAll(t, pki, transcript, testItemsRequest(AgeVerificationDocType))

	for name, info := range map[string]cbor.RawMessage{
		"changed": testTag24("another deviceRequestInfo"),
		"removed": nil,
	} {
		t.Run(name, func(t *testing.T) {
			tampered := request
			tampered.DeviceRequestInfo = info
			if _, err := pki.verifier().VerifyReaderAuthAll(tampered, transcript); err == nil {
				t.Fatal("a changed deviceRequestInfo still verified")
			}
		})
	}
}

func TestReaderAuthAllRefusesAnUntrustedReader(t *testing.T) {
	transcript := testReaderTranscript("a")
	request := requestSignedAll(t, newReaderPKI(t, readerPKIOptions{}), transcript, testItemsRequest(AgeVerificationDocType))

	stranger := newReaderPKI(t, readerPKIOptions{})
	if _, err := stranger.verifier().VerifyReaderAuthAll(request, transcript); err == nil {
		t.Fatal("a reader outside the trust anchors verified")
	}
}

func TestReaderAuthAllEverySignatureMustHold(t *testing.T) {
	pki := newReaderPKI(t, readerPKIOptions{})
	transcript := testReaderTranscript("a")
	request := requestSignedAll(t, pki, transcript, testItemsRequest(AgeVerificationDocType))
	stale := requestSignedAll(t, pki, testReaderTranscript("b"), testItemsRequest(AgeVerificationDocType))
	request.ReaderAuthAll = append(request.ReaderAuthAll, stale.ReaderAuthAll[0])

	if _, err := pki.verifier().VerifyReaderAuthAll(request, transcript); err == nil {
		t.Fatal("a request with one bad readerAuthAll signature verified")
	}
}

func TestReaderAuthAllRefusesAnAttachedPayload(t *testing.T) {
	pki := newReaderPKI(t, readerPKIOptions{})
	transcript := testReaderTranscript("a")
	request := requestSignedAll(t, pki, transcript, testItemsRequest(AgeVerificationDocType))

	var msg cose.UntaggedSign1Message
	if err := msg.UnmarshalCBOR(request.ReaderAuthAll[0]); err != nil {
		t.Fatal(err)
	}
	msg.Payload = []byte("chosen by the reader")
	attached, err := msg.MarshalCBOR()
	if err != nil {
		t.Fatal(err)
	}
	request.ReaderAuthAll = []cbor.RawMessage{attached}

	if _, err := pki.verifier().VerifyReaderAuthAll(request, transcript); err == nil {
		t.Fatal("a readerAuthAll with an attached payload verified")
	}
}
