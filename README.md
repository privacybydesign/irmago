# irmago &nbsp; [![GoDoc](https://godoc.org/github.com/privacybydesign/irmago?status.svg)](https://godoc.org/github.com/privacybydesign/irmago) [![Go Report Card](https://goreportcard.com/badge/github.com/privacybydesign/irmago)](https://goreportcard.com/report/github.com/privacybydesign/irmago)

`irmago` is an IRMA implementation in Go. It contains multiple libraries and applications:

* The commandline tool [`yivi`](https://docs.yivi.app/irma-cli/), which contains an [IRMA server](https://docs.yivi.app/irma-server/); subcommands for manipulating [IRMA schemes](https://docs.yivi.app/schemes/), generating IRMA issuer public/private keypairs, performing test IRMA sessions on the command line; and more.
* The Go library [`irmaserver`](https://docs.yivi.app/irma-server-lib/) providing a HTTP server that handles IRMA session with the [IRMA mobile app](https://github.com/privacybydesign/irma_mobile), and functions for starting and managing IRMA sessions.
* The root package `irma` contains generic IRMA functionality used by all other components below, such as parsing [IRMA schemes](https://docs.yivi.app/schemes/), parsing [IRMA metadata attributes](https://docs.yivi.app/technical-overview#the-metadata-attribute), and structs representing messages of the IRMA protocol.
* The Go package `irmaclient` is a library that serves as the client in the IRMA protocol; it can receive and disclose IRMA attributes and store and read them from storage. It also implements the [keyshare protocol](https://github.com/privacybydesign/irma_keyshare_server) and handles registering to keyshare servers. The [IRMA mobile app](https://github.com/privacybydesign/irma_mobile) uses `irmaclient`.
* The Go package `client` is a unified wallet client that combines the classic `irmaclient` with support for the European Digital Identity (EUDI) standards. It is built around the `eudi` packages described below and is used by the Yivi app to issue, store and present credentials over both the IRMA and the OpenID4VC protocol families.

## Standards and credential formats

`irmago` has evolved from an IRMA-only implementation into a crypto-agile wallet stack that speaks both the original IRMA protocol and the OpenID for Verifiable Credentials (OpenID4VC) family of standards used by the European Digital Identity (EUDI) ecosystem.

### Supported protocols

* **IRMA** — the original issuance and disclosure protocol based on Idemix attribute-based credentials.
* **OpenID4VCI** ([OpenID for Verifiable Credential Issuance](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html)) — credential issuance supporting both the Pre-Authorized Code flow (with optional transaction code) and the Authorization Code flow with Pushed Authorization Requests (PAR), in-app browser authorization and PKCE. Implemented in `eudi/openid4vci`.
* **OpenID4VP** ([OpenID for Verifiable Presentations](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html)) — credential presentation over both transports the specification defines: a URL-invoked session (`direct_post` and `direct_post.jwt` response modes) and a request delivered by the platform through the [W3C Digital Credentials API](https://www.w3.org/TR/digital-credentials/) (`dc_api` and `dc_api.jwt`, signed or unsigned, with the caller origin authenticated by the platform). Credential selection uses [DCQL](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#name-digital-credentials-query-l) (Digital Credentials Query Language), including credential sets and optional cryptographic holder binding. Implemented in `eudi/openid4vp`.

### Supported credential formats

* **IRMA / Idemix** (`idemix`) — the classic IRMA credential format.
* **SD-JWT VC** (`dc+sd-jwt`) — [Selective Disclosure JWT Verifiable Credentials](https://datatracker.ietf.org/doc/draft-ietf-oauth-sd-jwt-vc/), with selectively disclosable nested and array claims, batch issuance over OpenID4VCI and presentation over OpenID4VP. Implemented in `eudi/credentials/sdjwtvc`.
* **mdoc / mDL** (`mso_mdoc`): [ISO/IEC 18013-5](https://www.iso.org/standard/69084.html) mobile documents, as profiled by the EU Age Verification Blueprint (docType `eu.europa.ec.av.1`), with selective disclosure of individual namespace elements, single-use attestations issued in batches, and `deviceAuth` signed over the OpenID4VP session transcript for holder binding. Issued over OpenID4VCI and presented over OpenID4VP on either transport. Implemented in `eudi/credentials/mdoc`, with the presentation handler in `eudi/openid4vp/mdoc_dcql`. The same credentials are also presented over the W3C Digital Credentials API's `org-iso-mdoc` protocol, which carries ISO 18013-5 structures directly rather than inside OpenID4VP: `eudi/isomdoc` runs that exchange end to end, covering the session transcript, mdoc reader authentication (9.1.4), `deviceAuth` and the HPKE-sealed response, with `eudi/isomdoc/reader` providing the relying-party half so the wallet can be exercised against a real request. ISO 18013-5 *device retrieval* (proximity over BLE) is developed on its own branch and lands separately.
* **Zero-knowledge age proofs**: over `org-iso-mdoc`, an Age Verification credential can be presented as a `longfellow-libzk-v1` proof instead of a signed disclosure, which is what the EU Age Verification Blueprint Annex A §A.8 requires. The response carries the proof and the asserted booleans and no MSO, digest map or issuer signature, so two presentations of the same credential cannot be linked to each other. The reader offers circuits in its request's `zkRequest`; the wallet matches one, or falls back to an ordinary signed presentation unless the reader set `zkRequired`. Implemented in `eudi/credentials/mdoc/zk` (a deliberately byte-oriented prover boundary that knows nothing of mdoc or CBOR) and `eudi/credentials/mdoc/zkp*.go`. The prover itself is deliberately NOT in this repository: `longfellow-libzk-v1` is C++ behind a C ABI, and it lives in [privacybydesign/longfellow-go](https://github.com/privacybydesign/longfellow-go), which imports the `zk` package above and implements its interfaces. The dependency runs one way only — irmago never imports that module — so building and testing this repository needs no C++ toolchain and `./yivi` stays free of cgo; an application that wants a prover imports both and wires them together by passing a `zk.System` to `client.New`. A build with no prover is a complete wallet rather than a broken one, since §A.8 requires falling back to the plain signed presentation. `internal/buildpolicy` holds the tests that enforce both invariants.

### Cryptographic agility

The EUDI client's architecture is designed to accommodate multiple signature schemes, holder binding methods and DID methods side by side, so that algorithms and key representations can evolve without changing the surrounding protocol code:

* **Signature algorithms**: holder signing currently uses ES256 (ECDSA over P-256). Issuer-signature verification is algorithm-agile via [`lestrrat-go/jwx`](https://github.com/lestrrat-go/jwx), bounded by a single allow-list defined in `eudi/jwt/signature_algorithms.go`: `ES256`, `ES384`, `ES512`, `EdDSA`, `Ed25519`, `PS256`, `PS384`, `PS512`, `RS256`, `RS384` and `RS512`, plus `ES256K` in builds carrying the `jwx_es256k` [build tag](#build-tags). That one list is read both when verifying a signature and when validating the algorithms an issuer advertises, so a credential configuration accepted up front is one whose signatures can actually be verified afterwards. Both the deprecated `EdDSA` name and the curve-specific `Ed25519` one are accepted: RFC 9864 supersedes the former, but issuers still publish and sign with it and jwx verifies either, so the curve comes from the key rather than the name. `Ed448` is not accepted, since jwx does not register it and the Go standard library does not implement it. The post-quantum `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` are not accepted either, but for a different reason: no OpenID4VC or EUDI profile specifies post-quantum issuer signatures yet. jwx registers them from v4.4.0 on and verifies them against `crypto/mldsa`, so this build could check such a signature; it declines to. A test asserts that every algorithm jwx knows is either accepted or rejected on purpose, so an algorithm a future jwx release adds cannot enter the accepted set without someone deciding it should.
* **Holder binding**: `jwk`, `did:key`, `did:jwk` and COSE key binding.
* **DID methods**: `did:web`, `did:jwk` and `did:key` resolution for verifying issuers and verifiers.

Sensitive material such as holder binding keys, key metadata and issued credentials is stored encrypted at rest using [SQLCipher](https://www.zetetic.net/sqlcipher/) (see [Prerequisites](#prerequisites)).

### Build tags

| Tag | Effect |
| --- | --- |
| `jwx_es256k` | Imports [`jwx-go/es256k`](https://github.com/jwx-go/es256k), the companion module holding `lestrrat-go/jwx`'s secp256k1 support, which adds `ES256K` to the accepted JWS signature algorithms (see [Cryptographic agility](#cryptographic-agility)). |

`irmago`'s own builds and CI do **not** set `jwx_es256k`, so in this repository `ES256K` is rejected
on both paths: an issuer advertising it in `credential_signing_alg_values_supported` is turned away
while the credential offer is validated, and a JWS protected header naming it is refused before any
key reaches signature verification.

Projects that embed `irmago` and need `ES256K` pass the tag through their own build, which enables it
on both paths:

    go build -tags jwx_es256k ./...
    go test -tags jwx_es256k ./...

The allow-list follows the tag rather than the algorithm name. Under jwx v3 that was load-bearing:
`jwa.LookupSignatureAlgorithm("ES256K")` resolved the name whether or not the tag was set, so
accepting `ES256K` in a build that cannot verify it would let a credential through validation only
to fail later as an opaque signature error instead of a clear algorithm error. Under jwx v4 the name
resolves only once the companion module is imported, so an untagged build does not know `ES256K` at
all and turns it away on both paths without the allow-list having to.

## Documentation

Technical documentation of all components of `irmago` and more can be found at https://docs.yivi.app.

## Running (development)

The easiest way to run the `yivi` command line tool for development purposes is using Docker.

    docker-compose run yivi

For example, to start a simple IRMA session:

    IP=192.168.1.2 # Replace with your local IP address.
    docker-compose run -p 48680:48680 yivi irma session --disclose pbdf.sidn-pbdf.email.email --url "http://$IP:48680"

You can run the `yivi irma keyshare` services locally using the test configuration in `testdata/configurations`.

    # To run the IRMA keyshare server
    docker-compose run -p 8080:8080 yivi irma keyshare server -c ./testdata/configurations/keyshareserver.yml
    # To run the MyIRMA backend server
    docker-compose run -p 8081:8081 yivi irma keyshare myirmaserver -c ./testdata/configurations/myirmaserver.yml

## Prerequisites

### SQLCipher

The EUDI (European Digital Identity) client code uses [SQLCipher](https://www.zetetic.net/sqlcipher/) to provide encrypted-at-rest SQLite storage for sensitive data such as holder binding keys and key metadata. SQLCipher encrypts the entire database file, ensuring credentials and cryptographic material are protected when not in use.

This prerequisite is only relevant if you are building or developing the EUDI client library (`client`). If you are only running the `yivi` server or command line tool, you can skip this section.

Because SQLCipher relies on CGO bindings, you need to have the SQLCipher library and its development headers installed on your system before building.

**macOS** (using Homebrew):

    brew install sqlcipher

**Debian/Ubuntu**:

    sudo apt-get install libsqlcipher-dev

**Fedora/RHEL**:

    sudo dnf install sqlcipher-devel

You can verify the installation by running:

    pkg-config --libs sqlcipher

## SQLCipher on Windows

    Installing SQLCipher for Windows can be done in 2 steps:
    - Install MSYS2 via https://github.com/msys2/msys2-installer/, make sure the install path is `C:\msys64\`
    - Add the path `C:\msys64\usr\bin` to your PATH environment variable
    - Install SQLCipher using `pacman`:  `pacman -S mingw-w64-x86_64-sqlcipher`
    - Verify installation by running `sqlcipher` in a new CMD/PowerShell windows


> **Note:** Pre-compiled release binaries are built with `CGO_ENABLED=0` and do not include SQLCipher. This prerequisite only applies when building from source.

## Installing
### Using Go
To install the latest released version of the `yivi` command line tool using Go, you do the following.

    go install github.com/privacybydesign/irmago/yivi@latest

You can also specify an exact version, from version v1.0.0 or newer. You should replace `v0.0.0` with the desired version number.
  
    go install github.com/privacybydesign/irmago/yivi@v0.0.0

The `yivi` command is only available from v1.0.0 and newer. If you want to use an older version of IRMA, use the command below.

    go install github.com/privacybydesign/irmago/irma@v0.0.0

### Using a container
If you want a container image of the `yivi` command line tool, then you can use our `ghcr.io/privacybydesign/yivi` image.

    docker run ghcr.io/privacybydesign/yivi:latest

The images are tagged in the following way:
- `latest`: latest released version of `yivi`
- `edge`: HEAD of the main development branch (`master`)
- `v0.0.0`: `yivi` version (replace `v0.0.0` with the desired version number)

When you build for production, we recommend you to use the [latest release](https://github.com/privacybydesign/irmago/releases/latest).

In case you want to use `v0.12.6` or lower, then you should build it yourself.

    VERSION=v0.8.0
    git checkout $VERSION
    git checkout master -- Dockerfile
    docker build -t privacybydesign/irma:$VERSION .

### Using pre-compiled binaries
You can find pre-compiled binaries of the `yivi` command line tool on the [GitHub release page](https://github.com/privacybydesign/irmago/releases).
We recommend you to use the [latest release](https://github.com/privacybydesign/irmago/releases/latest).

To check that a downloaded binary is the one our release workflow built, compare it with the `SHA256SUMS` file on the release and verify its build provenance attestation with the [GitHub CLI](https://cli.github.com/):

    sha256sum --check --ignore-missing SHA256SUMS
    gh attestation verify yivi-linux-amd64 --repo privacybydesign/irmago

Releases before the one that introduced these have neither.

## Running the unit tests

Some of the unit tests connect to locally running external services: PostgreSQL, MySQL, Microsoft SQL Server, an SMTP server on port 1025, and the EUDI containers the `test` service declares as dependencies (the OpenID4VP verifiers, the status-list agent and the TLS proxy). These need to be up and running before these tests can be executed. This can be done using `docker-compose`, which starts them for you — see the `test` service's `depends_on` in `docker-compose.yml` for the authoritative list.

One service is deliberately left out of that set: `multipaz-verifier` sits behind the `interop` profile, so `docker compose up` does not start it and the live interop test skips. It is a third-party `org-iso-mdoc` verifier built from Multipaz's source, and the first build is slow; start it explicitly with `docker compose --profile interop up --build -d multipaz-verifier` when you want that test to run.

### Running the tests

In case you chose to start PostgreSQL and MailHog using `docker-compose`, you first need to start these services:

    docker-compose up

When the databases and MailHog are running, the tests can be run using:

    go test -p 1 ./...

* The option `./...` makes sure all tests are run. You can also limit the number of tests by only running the tests from a single directory or even from a single file, for example only running all tests in the directory `./internal/sessiontest`. When you only want to execute one single test, for example the `TestManualDisclosureSession` test, you can do this by adding the option `-run TestManualDisclosureSession`.
* The option `-p 1` is necessary to prevent parallel execution of tests. Most tests use file manipulation and therefore tests can interfere.

### Trusting the test TLS certificate

Some EUDI tests reach the veramo issuer and the EUDI Python PID issuer through the
`tls_proxy` service over HTTPS on ports 8443–8444. Their certificate is the self-signed
`testdata/configurations/certs/localhost.crt`, so a `go test` run on the host must trust
it: that directory's README gives the Linux command, and on macOS or Windows it has to go
into the platform's own trust store. Without it these tests fail on
`tls: failed to verify certificate: x509: certificate signed by unknown authority`
rather than being skipped; the whole `TestSessionHandler/openid4vp/sdjwtvc` group goes red
this way. Running the tests in Docker (`docker-compose run test`, below) needs no setup:
that service installs the certificate into its own trust store before running.

### Testing on a device against the local stack

Running the Yivi app on a physical phone against this repository's `docker-compose` stack
needs **three independent trust additions** in the app build, because the stack's
certificates are self-signed test CAs that nothing ships trusting. They fail one at a
time, in this order, and every stage reports the same generic
`x509: certificate signed by unknown authority` — so read **which stage** the error
names, not the error text:

| # | Store | Authenticates | Certificate | Error appears while |
|---|---|---|---|---|
| 1 | Go's x509 system pool | the TLS certificate of `tls_proxy` (ports 8443–8445) | `testdata/configurations/certs/localhost.crt` | fetching credential issuer metadata |
| 2 | `eudi.Configuration.Issuers` | the issuer's document signer inside the MSO | `testdata/eudi-pid-issuer-py/certs/ca.pem` | storing a fetched credential (`mdoc verification failed: chain verification failed`) |
| 3 | `eudi.Configuration.Verifiers` | the relying party's request-signing certificate | `testdata/eudi/verifier/ca.crt` | presenting, naming the relying party |

None of these certificates may ever be committed as trusted — the wallet would ship
trusting self-signed test CAs. Add them locally, marked clearly, and strip before
committing:

* **Store 1** cannot be fixed on the phone: Go's `crypto/x509` reads the system
  certificate directories, not the user store Android Settings writes to, so installing
  the CA through Settings is invisible to a gomobile build. It has to be compiled in — a
  local-only file in `client/` with an `init()` that appends `localhost.crt` to the pool —
  so it is unconditional and cannot be missed by a session that starts early.
* **Stores 2 and 3** belong next to the staging anchors in `eudi/eudiconfig.go`
  (`addStagingTrustAnchors`), each as its **own** `addTrustAnchors` call: that function
  treats the last certificate of a chain as the root, so appending a test CA to an
  existing chain silently replaces that chain's root.
* **Stores 2 and 3 load only when developer mode is ON** in the app
  (`useStagingTrustAnchors`). With it off, the credential downloads fine over TLS and is
  then refused at `failed to verify credential` — which proves store 1 is in the build
  and means "developer mode is off", **not** "the trust addition is missing".
* The issuer anchor must not authenticate a relying party, or vice versa — the stores are
  separate on purpose, and a request signed with the issuer's certificate must stay
  refused. Don't collapse them into one addition.

Two more preconditions that look like trust failures and aren't:

* The phone must reach the stack **as `localhost`** (`adb reverse`), because the TLS
  certificate's SAN is `DNS:localhost` — a LAN IP fails hostname verification no matter
  what is trusted.
* With the anchors applied, `testEudiPidPythonIssuerUntrustedIssuerIsRejected` and other
  untrusted-party tests fail for reasons unrelated to the code under test — strip the
  additions before a full test run, and before every commit.

### Running without Docker

If installing Docker or Docker alternatives is not an option for you, then you can exclude all tests that use those by additionally passing `--tags=local_tests`:

    go test -p 1 --tags=local_tests ./...

### Running without Go

You can also run the tests fully in Docker using the command below. This is useful when you don't want to install the Go compiler locally. By default, all tests are run one-by-one without parallel execution.

    docker-compose run test

You can override the default command by specifying command line options for `go test` manually, for example:

    docker-compose run test ./internal/sessiontest -run TestManualDisclosureSession

We always enforce the `-p 1` option to be used (as explained [above](#running-the-tests)).

## Using a local Redis datastore
`irmago` can either store session states in memory (default) or in a Redis datastore. For local testing purposes you can use the standard [Redis docker container](https://hub.docker.com/_/redis):

```
docker pull redis
docker run --name redis-test-instance -p 6379:6379 -d redis
```

You can then start `yivi irma` with the store-type flag set to Redis and the [default configuration file](testdata/configurations/redis.yml).

```
yivi irma server -vv --store-type redis --redis-addr "localhost:6379" --redis-allow-empty-password --redis-no-tls
```

If you use Redis in Sentinel mode for high availability, you need to consider whether you accept the risk of losing session state in case of a failover. Redis does not guarantee [strong consistency](https://redis.io/docs/management/scaling/#redis-cluster-consistency-guarantees) in these setups. This might be problematic if you want to guarantee that a credential is not issued twice or if you need a session QR to have a long lifetime but you do want the session to be finished soon after the QR is scanned. If you require IRMA sessions to be highly consistent, you should use the default in-memory store or Redis in standalone mode. If you accept this risk, then you can enable Sentinel mode support by setting the `--redis-accept-inconsistency-risk` flag.

If you use a managed Redis service from a cloud provider, please be aware that if you enable high availability or cluster mode, they use Redis Cluster or Redis Sentinel under water. The `irma server` does not automatically detect this, so it does not require you to set the `--redis-accept-inconsistency-risk` flag. However, the same inconsistency risks hold here too.

Besides the `yivi irma server`, Redis can also be configured for the `yivi irma keyshare server` and the `yivi irma keyshare myirmaserver` in the same way as described above. Note that the `yivi irma keyshare server` does not become stateless when using Redis, because it stores the keyshare commitments and authentication challenges in memory. These cannot be stored in Redis, because we require this data to be strongly consistent. Instead, you can use sticky sessions to make sure that the same user is always routed to the same keyshare server instance. The stored commitments and challenges are only relevant for a few seconds, so the risk of losing this data is low. The `yivi irma keyshare myirmaserver` does become stateless when using Redis.

## Performance tests
This project only includes performance tests for the `yivi irma keyshare server`. These tests can be run using the [k6 load testing tool](https://k6.io/docs/) and need a running keyshare server instance to test against. Instructions on how to run a keyshare server locally can be found [above](#running).

The performance tests can be started in the following way:

```
go install go.k6.io/k6@latest
k6 run ./testdata/performance/keyshare-server.js --env URL=http://localhost:8080 --env ISSUER_ID=test.test
```

By default, k6 runs a single test iteration using 1 virtual user. These defaults can be adjusted by specifying test stages using the [`-s` CLI parameter](https://k6.io/docs/using-k6/options/#stages).

## Contact
Request access to our IRMA slack channel by mailing to [our support](mailto:support@yivi.app) if you want to become part of the community. In our slack channels, the latest news on IRMA are shared and technical details get discussed.

For responsible disclosure mail to [our responsible disclosure mailbox](mailto:support@yivi.app)

<!-- vim: set ts=4 sw=4: -->
