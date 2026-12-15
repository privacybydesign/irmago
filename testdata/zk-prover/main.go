// Command zk-prover serves longfellow-go's zero-knowledge system over HTTP, so
// the end-to-end tests in internal/sessiontest can prove for real while the
// irmago module itself links no C++. Test infrastructure only.
package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"

	"github.com/privacybydesign/irmago/eudi/credentials/mdoc/zk"
	"github.com/privacybydesign/longfellow-go/longfellow"
)

func main() {
	system, err := longfellow.OpenDir(os.Getenv("LONGFELLOW_CIRCUITS"))
	if err != nil {
		log.Fatalf("open circuits: %v", err)
	}
	log.Printf("serving %d circuits on :8007", len(system.Circuits()))
	log.Fatal(http.ListenAndServe(":8007", newHandler(system)))
}

func newHandler(system zk.System) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /name", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, http.StatusOK, map[string]string{"name": system.Name()})
	})
	mux.HandleFunc("GET /circuits", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, http.StatusOK, system.Circuits())
	})
	mux.HandleFunc("POST /prove", func(w http.ResponseWriter, r *http.Request) {
		var request zk.ProofRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			reply(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		proof, err := system.Prove(request)
		if err != nil {
			reply(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
			return
		}
		reply(w, http.StatusOK, map[string][]byte{"proof": proof})
	})
	mux.HandleFunc("POST /verify", func(w http.ResponseWriter, r *http.Request) {
		var request zk.VerificationRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			reply(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if err := system.Verify(request); err != nil {
			reply(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}

func reply(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
