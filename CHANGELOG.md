# Changelog
All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]
### Added
- `eudi/credman` builds the credential database Android's Credential Manager hands to a wallet's matcher, and `Client.CredentialManagerDatabase` renders the wallet's mdoc credentials into it. Registering as a Digital Credentials API provider is a push: the app gives the platform a matcher and a snapshot of what it holds, and the platform runs that matcher in its own process, with the wallet not running, to decide whether this wallet is offered at all. So the snapshot has to be produced here even though nothing in this module talks to the platform, and producing it here is what makes its shape testable off a phone rather than by installing an app. The format is not a specification's: it is the private contract of the matcher binary that ships alongside it, reproduced in the package comment because nothing else documents it. Two things in it are load-bearing and neither is obvious. The encoding is canonical, because the Android layer skips re-registration when the digest is unchanged and a map whose order drifted would re-push the whole wallet on every session. And no element VALUE is registered: the picker draws those strings before the wallet has asked for a PIN, so a value there is readable by anyone holding the phone, and for an age credential that is the entire ladder including the thresholds answered false that this wallet refuses to disclose over the wire: refusing on one channel while volunteering on the other is not a privacy position. Element names and labels are still registered, which is what the picker needs to say what is being asked for, and matching on this transport never consults a value anyway: an ISO `itemsRequest` carries element identifiers and `intentToRetain` and nothing else, so the DCQL built from it has no constraint to compare against. `CredentialManagerProtocols` offers `org-iso-mdoc` alone, because the OpenID4VP protocols are answered over this transport too, but no browser has driven them against this wallet, and registering for both would make the first browser request a test of two things at once
- The `org-iso-mdoc` protocol of the W3C Digital Credentials API is modelled in `eudi/isomdoc` (dcapi_encryption.go): `DCAPIEncryptionInfo` (the reader's nonce and the COSE recipient key it wants the response sealed to) and `DCAPIEncryptedResponse` (the HPKE encapsulated key and the sealed `DeviceResponse`), both behind the shared `["dcapi", …]` envelope decoder that refuses another protocol's message by name rather than by a missing map key. ISO/IEC 18013-7 is paywalled, so both shapes are pinned byte-for-byte against a captured Age Verification exchange, including rebuilding `EncryptionInfo` from an `*ecdsa.PublicKey` and landing on the reader's exact 125 bytes, which checks our COSE_Key encoding against a real implementation rather than against our own decoder. The recipient key is kept as `cbor.RawMessage` and the encoder never used to rebuild a received structure: the session transcript hashes the base64url of the bytes **as they arrived**, so re-encoding a non-canonical reader's map would move the digest and fail `deviceAuth` with an error pointing at the signature instead of the encoder. `mdoc.NewDCAPISessionTranscript` builds the handover that binds it: `[null, null, ["dcapi", SHA-256(cbor([base64url(EncryptionInfo), origin]))]]`, taking the encoded string rather than the structure for the same reason. It sits beside the QR and NFC handovers rather than beside the OpenID4VP DC API one, because it is ISO 18013-7 and not OpenID4VP; the two share a transport and are not interchangeable. `isomdoc.SealDCAPIResponse`/`OpenDCAPIResponse` complete the cryptography, over `DHKEM_P256_HKDF_SHA256 / HKDF_SHA256 / AES_128_GCM` with `info` the encoded session transcript and an empty `aad`, on Go 1.27's stdlib `crypto/hpke`, with no new dependency and no cgo. `openid4vp.DcApiProtocolIsoMdoc` names the protocol and refuses it deliberately rather than as an unknown one: it cannot be another branch of `parseDcApiRequest`, since that returns an OpenID4VP `AuthorizationRequest` and an org-iso-mdoc request carries a `DeviceRequest` with no `client_id`, `nonce`, DCQL or `response_mode`. Still to come at the time of writing: the session that drives these, and an `origin`, which reaches a wallet from the browser or OS. Both landed later in this same release; see the `eudi/isomdoc` entry below, and irmamobile's Credential Manager registration, which is what makes a browser-authenticated origin reach the wallet at all.
- The ISO/IEC 18013-5 request structures both transports need: `DeviceRequest`/`DocRequest`/`ItemsRequest` (8.3.2.1.2.1) with `ItemsRequestBytes` preserved exactly as received because 9.1.4 signs them, the `SessionTranscript` type with its `QRHandover`/`NFCHandover` constructors (9.1.5.1), Table 8's response status codes and `documentErrors` (8.3.2.1.2.2/8.3.2.1.2.3). `eudi/isomdoc.DcqlQueryFromDeviceRequest` translates such a request onto the DCQL pipeline OpenID4VP already uses. Device retrieval (engagement, the session channel and BLE framing) also consumes these structures, but that work is parked and nothing here depends on it.
- `eudi/isomdoc` runs an ISO/IEC 18013-5 presentation end to end: `Session.Respond` takes an `org-iso-mdoc` request delivered by the W3C Digital Credentials API, builds the session transcript, authenticates the reader **per document** (the reader may be entitled to one requested document and not another), asks the wallet, signs `deviceAuth` over the transcript and returns the HPKE-sealed `DeviceResponse`. The wallet is behind a `Discloser` interface, so candidate selection, consent and single-use instance accounting stay where OpenID4VP already has them rather than being reimplemented. Ordering is the load-bearing part: the transcript exists before anything is verified against it, and the wallet commits only once the response is sealed: spending a single-use instance on a response that was never produced is the correlation that batch issuance exists to prevent. The package was `eudi/proximity`; it is named for the presentation now that the transport is not BLE.
- Mdoc reader authentication (ISO 18013-5 9.1.4) is verified against the wallet's existing verifier trust store, the same anchors that authenticate an OpenID4VP relying party, so no new trust store was needed. An unauthenticated reader receives nothing, and a `documentError` naming every element it asked for. 18013-5 7.2.1 forbids making reader authentication a precondition for an mDL's mandatory data elements, but ISO/IEC TS 18013-7:2025 Clause 7 lifts that prohibition for the transports it defines -- "an mDL may require mdoc reader authentication as a precondition for the release of any of the mandatory data elements. NOTE This differs from the corresponding requirement in ISO/IEC 18013-5" -- and the W3C Digital Credentials API is the only transport this tree implements, device retrieval being parked. So the wallet applies its own policy. `ReleasableWithoutReaderAuth` still returns a split rather than a bool, because the withheld half is reported per element as `ErrorCodeDataNotReturned`, which is what tells a reader its request was understood and refused rather than malformed; it is also where the 7.2.1 carve-out would go back if device retrieval is unparked. Table B.6's reader EKU is reported rather than enforced, since it is a `should` and every relying-party certificate this wallet can talk to today carries `clientAuth` alone.
- `eudi/isomdoc/reader` is the relying-party half of an `org-iso-mdoc` exchange, so the wallet's side can be exercised against something other than a hand-built request: `Builder.Build` signs a `DeviceRequest` and returns the session state a backend must keep (the ephemeral recipient key, the `encryptionInfo` text and the transcript), and `Restore`/`Open` reopen the response that arrives after a human taps. The ephemeral key is returned rather than hidden because the response arrives in a later request, and `Restore` re-derives the transcript from `encryptionInfo` plus origin rather than storing it, which is exactly what the wallet does on its side. `AcceptedCircuits()` derives the zk gate from the same `Specs` list the request offers: offering a circuit that would then be rejected makes the wallet spend seconds proving under it only to have the result refused, which looks like a broken wallet from every angle. The strongest test runs the minted bytes back through `isomdoc.DcqlQueryFromDeviceRequest`, the wallet's own entry point, so a reader that assembled something only its own tests could read would fail. No HTTP surface is included: over the Digital Credentials API the browser is the transport, so the two endpoints a deployment needs are the deployment's, and keeping them out preserves the property that this module is the wallet.
- An `org-iso-mdoc` disclosure is recorded in the activity log. It used to complete leaving no trace: the OpenID4VP adapter logged in `Success()`, while the ISO session set the response, set the status and finished. That matters more on this transport than any other: a zero-knowledge presentation is unlinkable and reveals nothing to an observer, so the wallet's own log is the only record the user will ever have that they proved their age to somebody. `services.BuildMdocLogCredential` is now shared with the OpenID4VP mdoc path rather than duplicated, `AddDisclosureLog` takes the protocol instead of hardcoding OpenID4VP, and `models.DisclosureLog` gains `RequestorOrigin`, and a requestor that identified itself only by origin carries that origin as its unverified name. `WalletDiscloser.Disclosed()` reports the batch, claim paths and claims rather than a finished entry, since rendering one needs display metadata, a logo store and a locale that package should not acquire; the claims are resolved by `QueryId` because the discloser composes below `PrepareDisclosure`, which is where the OpenID4VP path picks them up, so without it the log silently dropped `intentToRetain`.
- A relying party is held to the authorized attribute sets in its certificate over `org-iso-mdoc` as well, through `client.schemeReaderAuthorizer` and the same `QueryValidatorFactory` the OpenID4VP path is built with, so the two cannot drift. Entitlement is a property of the relying party rather than of the transport it arrives on: without this, a reader refused online with "credential X is not in the authorized set" got exactly what it asked for by sending the same certificate over `org-iso-mdoc` instead, a transport-shaped hole in an authorization rule that has nothing to do with transport. A certificate carrying no scheme extension is refused rather than treated as unlimited, matching what `GetRequestorInfoFromCertificate` already does on the OpenID4VP path.
- Zero-knowledge age proofs over `org-iso-mdoc`, as the EUDI Age Verification Blueprint Annex A §A.8 requires ("Proof of Age attestations SHALL support the following ZKP scheme: longfellow-libzk-v1"). A reader advertises the circuits it accepts in the `zkRequest` member of its `DeviceRequest` (DIS 18013-5 2nd ed §10.2.7); the wallet matches one against the credential it holds and answers with `zkDocuments` instead of `documents`, carrying the proof, the `zkSystemSpecId` it was produced under and the document signer chain the proof is checked against, and no MSO, no digest map and no `issuerAuth` signature, which is the point: a verifier learns the asserted elements and nothing that would let it recognise the holder again. `eudi/credentials/mdoc/zk` is the prover boundary, deliberately byte-oriented and ignorant of mdoc, CBOR and any profile: an attribute's value is the raw CBOR as the issuer signed it, because the circuit proves a statement about those exact bytes and re-encoding one would move the digest. Proof timestamps are second-resolution (`2006-01-02T15:04:05Z`, 20 bytes) because the circuit's timestamp field is fixed-width, so a millisecond cannot be carried. `zkRequired` is honoured as specified: when a reader sets it and no offered circuit matches, the presentation is refused rather than silently downgraded; when it is absent or false the wallet falls back to an ordinary A.6 presentation. The circuits cover one to four attributes, so a request naming five elements matches no specification at all, which looks exactly like success until the response is 3 KB instead of 360 KB.
- `SessionState.ZeroKnowledge` reports that an `org-iso-mdoc` disclosure was made as a zero-knowledge proof rather than as a signed disclosure, so the app can tell the user which of the two happened. It cannot work that out for itself: the response it hands back is sealed to the reader, and the protocol name does not imply a proof, since a reader that leaves `zkRequired` unset takes the plain A.6 fallback whenever no circuit it offered matches what the wallet can prove. Set from `isomdoc.Session.ZeroKnowledge`, which `Respond` writes from the response it assembled. It is an output field rather than a second return value, because a `Session` answers one exchange and the caller has nothing else to inspect. True when ANY document was proved, since `zkRequest` is per docRequest and a reader may ask for a proof of one document and a plain disclosure of another; it says "a proof was made", never "everything was". Claiming zero knowledge for a plain fallback would be a false statement about the user's privacy rather than a cosmetic slip, so both directions are pinned by tests.
- An `eu.europa.ec.av.1` attestation that does not contain `age_over_18` is refused at issuance. AV Annex A §A.4.2 gives `age_over_18` "Presence in issuance: Mandatory" and states it "is present in all Proof of Age attestations", so an attestation without it is non-conformant at the moment it is signed. This is deliberately a docType rule and the exception to `requireMandatoryMdocElements` (1.4.0), which is keyed on the issuer's advertised metadata precisely so as not to hardcode one profile. That mechanism still runs first and is still the general one; it cannot cover this case, because it can only enforce what the issuer itself promised, and an Attestation Provider that neither mints `age_over_18` nor advertises it as mandatory violates §A.4.2 with nothing in its metadata to catch it with. Presence only: §A.4.2's encoding is `bool` and it defines the attribute as indicating *whether* the holder is over 18 rather than that they are, so a minor holds a conformant attestation carrying `false`, and what the wallet does with a false value at presentation is a separate decision (see below).
- `eudi/isomdoc/reader.Builder.Verify` checks a whole `DeviceResponse` and returns only what it established, which is the entry point a relying party should use. The two obvious alternatives are each wrong in a way that does not announce itself. `mdoc.Verifier.VerifyDeviceResponse` walks `documents` only, so a response whose content is all proofs came back as an empty slice and a nil error, which a caller checking only the error reads as a verified presentation over proofs nothing looked at; it now refuses such a response outright and names what does verify them. And `mdoc.VerifyZkDocument` resolves the circuit, applies the accepted set, checks the timestamp against the verifier's clock and verifies the proof, while deliberately not deciding whether the issuer is trusted, so a caller that stops there has established that some key signed the attestation, which includes a key the wallet minted for itself an hour ago. `mdoc.Verifier.VerifyZkIssuer` is that missing half, and it runs the chain, document signer EKU and revocation checks through `verifyDocumentSignerChain`, extracted from the ordinary presentation path so the two cannot drift: the parts that get dropped in a second copy are exactly the EKU and the revocation check. Both halves are applied to every document, and a response is rejected whole rather than in part, because a caller handed a partial list has to notice that it is partial. The docType is passed in rather than read out of the response, which is what makes this check that the answer matches the question instead of trusting the answer's account of itself: a proof binds its elements to the docType it was made for, not to the one that was asked for.
- `SessionState.DisclosureDurationMs` reports how long the wallet worked after the user agreed, so the app can say how long a proof took on the screen that follows. It covers candidate selection, `deviceAuth`, any zero-knowledge proof and the seal, and it deliberately excludes the time the consent screen was on display, which is the user reading rather than the wallet working and is the dominant term: including it would drown the number the app wants to show. Set on `org-iso-mdoc` only, alongside `SessionState.ZeroKnowledge`, and omitted rather than reported as zero when nothing measured it, since a proof takes seconds and "0 ms" would be a measurement nobody made. This is the one disclosure whose cost is worth naming, because the wallet makes the user wait through it.

### Changed
- **Breaking:** `deviceMac` is gone — the file, `Verifier.VerifyWithDeviceMac` and `Verifier.VerifyDeviceResponseAsReader` with it. 1.4.0 added MAC verification because 18013-5 9.1.3.4 obliges a reader to support both branches of `DeviceAuth`, which is true of a reader on a transport that can carry one. Neither transport this tree implements can: the EMacKey of 9.1.3.5 is ECDH against the EReaderKey of 9.1.1's session establishment, and ISO/IEC 18013-7 replaces `EReaderKeyBytes` with null in the SessionTranscript for both OpenID4VP (B.4.4) and the DC API (C.5), so no conformant `deviceMac` can exist over either. The removed reader path had papered over that by deriving EMacKey from the HPKE response-encryption key, a derivation no specification or peer shares, so it could never have verified a real MAC. `VerifyDeviceResponse` now rejects a MAC-bearing document naming that reason rather than failing it as a bad signature, and `DeviceAuth.DeviceMac` remains as the wire field a reader must still decode in order to refuse it. The wallet side never arose: 9.1.3.4 forbids one key producing both MACs and signatures over its lifetime, and this wallet signs on every transport. If proximity is unparked, MAC verification belongs to its session layer, where an EReaderKey exists; the implementation is in git history.
- **Breaking:** `client.New` takes a `zkProver zk.System` parameter, the zero-knowledge proof system this build carries. Nil is the ordinary wallet rather than a degraded one: AV Annex A §A.8 has a device without ZK support fall back to the plain ISO mDoc presentation, so a session with no system registered takes the fallback instead of failing. It is a parameter rather than a functional option because it is the only such knob and every caller has to decide it: the gomobile app passes the longfellow-backed system when its build tags carry the native library, and nil otherwise.

### Fixed
- A zero-knowledge presentation no longer consumes a batch instance; a plain one still does. The AV technical specification draws the line in the bullet that makes single use a SHALL: "Where a Proof of Age attestation is presented as a plain ISO mDoc, the Age Verification App SHALL use a Proof of Age attestation only once and SHALL then remove it from the batch of the issued attestations. An attestation presented as a Zero-Knowledge Proof is not consumed and MAY be reused within its validity period." A batch exists so that repeated plain presentations cannot be correlated, and a proof is already unlinkable, so spending one bought no privacy and cost the user a scarce credential: thirty age checks emptied a batch meant to last three months, after which the wallet fell back to the plain disclosure the proof existed to avoid. `Committer.Commit` now takes the queries whose documents left as proofs and keeps those instances, which are released unspent rather than marked used. Per query rather than per response, because `zkRequest` is per document: one reader can ask for a proof of one document and a disclosure of another in the same request, and only the plain one is consumed. The decision follows what was SENT, not what was asked for, so a request for a proof that fell back to A.6 still spends. This was irmago#724's open question O4, left open because the specification was read as silent on it; it is not.
- A failed reader authentication over `org-iso-mdoc` names the origin the wallet built its session transcript from. `readerAuth` signs `["ReaderAuthentication", SessionTranscript, ItemsRequestBytes]`, and the wallet rebuilds that transcript from the origin the platform reported, so a reader that signed for `https://example.com` against a browser reporting `http://example.com:8080` fails with a signature that does not verify and nothing anywhere suggesting the two ever differed. It reads as a broken reader, and it is the most common way this fails, since the origin is the one input to the signature that does not travel inside the request. Everything else the signature covers is in the bytes and is therefore the same on both sides by construction. Found by hitting it: a request whose elements had been changed at the same time as the host looked exactly like an element-dependent failure, which is not a thing reader authentication can have.
- A zero-knowledge presentation's claimed timestamp is checked against the verifier's own clock. The circuit proves AV Annex A §A.8's fourth statement, "the Proof of Age attestation is within its validity period", against the timestamp the WALLET supplies, so a proof is perfectly sound and still worthless if nothing ties that instant to the present: a holder whose attestation expired last month can generate a fresh proof today asserting a date from when it was still valid, and every cryptographic check passes. The timestamp is an input the prover controls, not a record of when the proof was made, so it is now judged like any other such claim. `VerifyZkDocument` takes the verifier's `now` and refuses anything outside `ZkTimestampTolerance` (five minutes, symmetric: ahead for clock skew between devices that never synchronised, behind for the seconds of on-device proving plus transport). Checked before the proof is verified, because it is cheap and because passing the cryptography says nothing about it. An absent timestamp is refused outright rather than read as the zero time.
- A selection is matched to the docRequest it actually answers, not to the first one sharing its docType. Two docRequests may name the same docType (a reader wanting two documents asks twice) and they can carry different element sets and different `zkRequest`s, so matching on docType alone applied the first one's policy to both: a reader asking `age_over_18` in one request and `age_over_65` in the other had the first request's elements applied twice, and a request that set `zkRequired` could be answered with a plain disclosure because the policy consulted belonged to the other docRequest. `Selection` now carries the `QueryId` it answers, which is the only thing that distinguishes them, and `askedFor` resolves through it by decoding the position the generated query id encodes, which is into the servable subset, in order, exactly as `DcqlQueryFromPermitted` numbered it. An empty id falls back to docType matching, so a `Discloser` that builds selections some other way is unaffected and the ordinary one-docRequest-per-docType request is unchanged either way. The same defect sat in the documentError accounting: `served` was a per-docType flag, so answering one of two requests for a docType left the other with no `documentError` at all; it counts now, and `documentErrors` being a list of single-entry maps rather than one map means a repeated docType is expressible.
- A session dismissal that arrives while the consent window is opening is no longer lost. `Dismiss` latches its flag and then answers, and that answer is dropped when it arrives before the window is open, so a dismissal landing between the early check and the window opening was missed by both, leaving the session blocked on a channel nobody would ever write to, and its goroutine and reserved instances leaked for the life of the process while the app showed a consent screen whose answer went nowhere. The latch is now read on both sides of the window, which leaves no gap.
- An `org-iso-mdoc` session in which nothing was disclosed is reported as `Status_Dismissed` rather than `Status_Success`, and writes no disclosure log. A refusal is a well-formed response (8.3.2.1.2.2 expresses "you cannot have this" as status 0 with a `documentError` per document), so it is built, sealed and delivered exactly like a disclosure and `Respond` returns no error for either; "the exchange completed" is simply not the same question as "did the user share anything". Answering the first where the second was meant told a user who had just declined that their data had been shared. The outcome now follows `WalletDiscloser.Disclosed()`, the record of what actually left the wallet, which is empty both when the user refuses and when nothing asked for could be served, and neither is a success. `Status_Dismissed` is what the OpenID4VP path already reports when a user declines, so every app handling it applies unchanged. The disclosure log follows the same predicate, matching OpenID4VP, which writes no log for a request the wallet refuses, a permission the user denies or a session the app dismisses; note this is not the same rule as "no credentials in the entry", since OpenID4VP does log a session that succeeded while the user skipped every optional credential set. The question is whether the disclosure happened, and org-iso-mdoc has no optional sets, so for it the two coincide. An entry claiming a disclosure took place and listing nothing is worse than no entry, because for an unlinkable presentation this log is the only record the user will ever have.
- An age threshold the credential answers with `false` is no longer presented. An AV attestation carries a whole ladder (`age_over_25` true, `age_over_28` true, `age_over_40` false), and a proof over a false entry is a cryptographically certain statement that the holder is *under* that age: soundness guarantees it, since the circuit binds the value to the digest the issuer signed, so a wallet cannot claim true over a signed false but it can honestly prove false, and the relying party then learns what the attestation exists to withhold. The plain A.6 fallback is worse still, the false travelling under the full MSO and device signature. `age_over_18` is included on the same terms: §A.4.2 makes it mandatory in issuance and defines it as indicating *whether* the holder is over 18, so a minor holds a conformant attestation carrying false and is exactly the holder a proof of it would expose. Expressed as a DCQL value constraint applied before the candidate search rather than as a filter over the results, and that distinction is the whole of it: an earlier version dropped a claim only when *every* candidate answered it false, reasoning that a claim one credential can answer honestly is still answerable, which is true of the claim and false of the credential: a wallet holding two AV attestations, one saying `age_over_21` true and one saying false, kept the claim and left the false-answering credential in the selection set, so choosing it proved false after all. Constraining the value instead means such a credential never becomes a candidate. It composes with 8.3.2.1.2.1 narrowing rather than fighting it: a request for `[age_over_18, age_over_21]` against a credential answering the second false matches nothing, each claim is then probed individually, and the reader receives `age_over_18` with `age_over_21` reported as an error, so a false threshold now looks exactly like an element the wallet does not hold. A request naming only false thresholds is refused with a `documentError`, indistinguishable to the reader from "no credential" and from "the user declined", which is the privacy property and also means a deployment cannot act on the negative answer.
- Removing a credential signals `ClientHandler.CredentialsChanged`. Every other mutation of the credential list did (issuance, revocation, the status sweep, the logo backfill), and removal was the one that did not, so an embedder had to know that one case was its own to handle. Signalled once after the deletions succeed and before the removal log is written, since the credentials are already gone by then and a failed log entry must not cost the app its redraw.
- A disclosure that spends several single-use instances spends them in one transaction. `WalletDiscloser.Commit` and the OpenID4VP mdoc handler looped over `MarkInstanceUsed`, so a disclosure answering two credential queries could commit the first instance and fail on the second, leaving that first single-use attestation spent while the response the verifier would have received was discarded. A use lost with nothing to show for it is precisely what single-use accounting exists to prevent. `MdocStore.MarkInstancesUsed` applies them together with the same per-row `used = false` guard the single-row version has, and `MdocInstanceSelector.SpendAll` is the one call site for both paths.
- An `org-iso-mdoc` request signed only with `readerAuthAll`, the request-wide reader signature of ISO/IEC DIS 18013-5 (second edition), authenticates its reader. Multipaz signs every version 1.1 request that way, so the wallet treated it as an unauthenticated reader and released nothing. A `readerAuthAll` that does not verify fails the session, like a bad `readerAuth`.
- A zero-knowledge presentation leaves out an empty `deviceSigned` in its `ZkDocumentData`. Multipaz refuses an empty one ("must be omitted when empty") and could not read the proof at all.

### Internal
- A third-party `org-iso-mdoc` verifier is now a `docker compose` service, so the live interop test can actually run. That test is the only thing able to tell "conformant" apart from "agrees with itself": ISO/IEC 18013-7 is paywalled and the ZK structures are a draft, so everything in `eudi/isomdoc` is implemented from the AV profile's A.11 examples, Multipaz and Google's reference verifier — conformance here means "matches those", not "verified against ISO". The verifier does not decrypt with the `encryptionInfo` it sent; it rebuilds that text from its own session state and derives the HPKE context from it, so the exchange only opens if our session transcript is byte-identical to one we never saw. Multipaz publishes no image, so `testdata/multipaz-verifier/Dockerfile` builds their server from source at a pinned commit — it installs an Android SDK to build a JVM server, because the verifier depends on Kotlin Multiplatform modules that Gradle cannot configure without one. Opt-in, since the first build is slow: `docker compose --profile interop up --build -d multipaz-verifier`, after which `TestLiveRoundTripAgainstMultipazVerifier` stops skipping.
- `eudi/isomdoc/testdata/multipaz_verifier_dcbegin.json` is reproducible rather than folklore. The four tests in `interop_multipaz_test.go` parse a request a real Multipaz server produced, which is what makes them worth more than a hand-written fixture — but that file had been captured by hand, with nothing recording which version made it and no way to make it again. `TestRegenerateMultipazFixture` now rewrites it from the pinned container, sending the same `dcBeginBody()` the live test sends, so the stored response is provably the answer to the request we actually make. It is gated behind `REGENERATE_MULTIPAZ_FIXTURE=1` on purpose: a test that rewrites its own fixture cannot fail, and one that did so automatically would turn a genuine disagreement with upstream into a silent update. Run it when the pinned ref moves and read the diff — that diff is upstream changing a request we parse. The fixture tests themselves still need no server, so they keep running in every CI job in milliseconds.
- End-to-end tests for the age check over the DC API (`org-iso-mdoc`) in `internal/sessiontest`: an age mdoc from the EUDI Python issuer is shown to Multipaz plainly and as a zero-knowledge proof, refused when Multipaz requires a proof the wallet cannot make, and answered plainly to irmago's own reader when it only offers one. The proofs come from `testdata/zk-prover`, an HTTP server around longfellow-go in its own module, so irmago still links no C++. The tests skip when Multipaz or the prover is not running.

## [1.7.2] - 2026-12-14
### Added
- The wallet treats an idemix credential as revoked when verifiers refuse it because of the key that signed it: the credential was signed after that key's expiry date. An issuer can stop all credentials under its old keys at once by giving those keys the expiry date -1 in a scheme update. The wallet shows such a credential as revoked and no longer uses it in sessions. It works this out from the scheme each time, so a later scheme update that restores the keys makes the credential usable again.
- The wallet signals `CredentialsChanged` after every IRMA scheme update, so the app reads its credentials again and shows them as the updated scheme says.

## [1.7.1] - 2026-12-14
### Added
- A credential type in an issuer scheme can have a card template: the file `card.svg` in its folder, next to `logo.png`. It is an SVG picture of the credential as a card, in which a wallet replaces `{{placeholder}}` texts by the credential's values, the same way as in the SVG templates of SD-JWT VC type metadata. `irma scheme sign` now puts that file in the index, so clients download it with a scheme update. Nothing reads it yet. No other SVG file is signed
- `irma scheme verify` and `irma scheme sign` check the format of every card template, and fail on any problem; `sign` also does so with `--noverification`. A card template must be a well-formed SVG file of at most 256 KiB with `viewBox="0 0 358 226"`. It may use no typeface but Open Sans, in weights 300 to 800, and have no `<style>` element, which could set another one. Its placeholders may only be an attribute id of the credential type, `label.<attribute id>`, `credential.name` and `issuer.name`. `verify` also fails on a `card.svg` that is not in the index, which is what signing with an earlier version gives. Parsing a scheme does not run these checks, so clients and servers never refuse a scheme over a card template. Which other SVG elements a card template uses is not checked: the file reaches a wallet as it is signed, and what a wallet draws of it is up to the wallet. The checks are in the new `irma/cardtemplate` package

### Changed
- The client accepts a JWT with a `kid` next to its `x5c`, as the SD-JWT VCs of the EUDI reference Python issuer v0.11.0 have: the signature is verified against the `x5c` chain and the `kid` is ignored. This holds for SD-JWT VCs and for status lists, also the status list of an mdoc. It used to refuse such a JWT. One signed by the key the `kid` names is still refused
- The tests issue the age verification mdoc, PID and mDL from the EUDI reference Python issuer v0.11.0 (was v0.9.4). Since that version its `/credentialOfferReq2` only takes orders signed by a certificate it trusts and by default returns the transaction code next to the offer, and the age verification mdoc, PID and mDL it publishes require key attestations, which the client does not support; the tests use those configurations without them

### Security
- Proof verification rejects malformed zero-knowledge proofs ([GHSA-g6vh-wf6p-47xj](https://github.com/privacybydesign/irmago/security/advisories/GHSA-g6vh-wf6p-47xj)). A wallet could disclose attribute values, a credential type or an expiry date that its credential does not hold, and in an issuance session it could obtain a credential signed by the issuer with values of its own choosing. gabi is updated to a version that checks the attribute indices of disclosure proofs and issuance commitments ([GHSA-9j2f-qcm7-fw2g](https://github.com/privacybydesign/gabi/security/advisories/GHSA-9j2f-qcm7-fw2g)), the server checks that each issuance commitment contributes only to the random blind attributes of its credential type, and disclosure proofs must disclose the metadata attribute
- Go is updated to 1.27.5 (`go.mod` and the Docker images), which fixes [GO-2026-7037](https://pkg.go.dev/vuln/GO-2026-7037), [GO-2026-7038](https://pkg.go.dev/vuln/GO-2026-7038), [GO-2026-7039](https://pkg.go.dev/vuln/GO-2026-7039), [GO-2026-7049](https://pkg.go.dev/vuln/GO-2026-7049), [GO-2026-7051](https://pkg.go.dev/vuln/GO-2026-7051) and [GO-2026-7052](https://pkg.go.dev/vuln/GO-2026-7052) in `net/http`, `net/http/httputil`, `mime/multipart` and `encoding/json`

## [1.7.0] - 2026-12-02
### Added
- `Credential` and `SelectableCredentialInstance` in `clientmodels` tell the app whether the scheme still issues the credential type: `deprecated` is true when the type or its issuer has a `DeprecatedSince` that has passed. The Yivi app can then say that such a credential cannot be renewed, without reading the scheme itself. `Configuration.CredentialTypeDeprecated` holds the rule, which IRMA disclosures already applied.

### Changed
- The client no longer offers credential types that the scheme no longer issues. Their `issue_url` is empty in the client models, the credential store leaves them out, and OpenID4VP requests no longer offer them to obtain, as IRMA requests already did not. Such a type can keep an issue URL whose issuer is gone: iDIN's led to a certificate warning or a 404. A credential the user holds can still be disclosed. Activity log entries (`LogCredential`) are unchanged and still carry the issue URL.
- Usage reporting sends one report per day by default instead of one per 5 minutes, so the Yivi Portal learns on which day sessions took place but not at what time. Reports are now sealed only at the end of an interval, and intervals end on multiples of their length in UTC: midnight for the default of a day, the whole hour for an hour. Before, a server that had been quiet for a while sealed its report within 10 seconds of the next session, which showed the Portal almost to the second when that session ended. `--usage-reporting-interval` now accepts up to `24h` (was `6h`). Counts stay in memory until their interval is sealed: a clean stop still sends them in the final report, but a server that is killed loses up to a day of counts at the default. The Portal shows a day's usage after midnight UTC.
- Update Go dependencies to their latest releases: `github.com/bwesterb/go-atum` 1.1.6 → 1.1.7, `github.com/go-co-op/gocron/v2` 2.23.0 → 2.23.2, `golang.org/x/crypto` 0.57.0 → 0.59.0, `golang.org/x/sync` 0.23.0 → 0.25.0, `golang.org/x/term` 0.46.0 → 0.48.0 and `golang.org/x/text` 0.42.0 → 0.44.0

## [1.6.1] - 2026-11-24
### Added
- Requestors in a requestor scheme can state where end users reach their support: the optional fields `support_email` and `support_url` in `requestors.json`, on `RequestorInfo` as `SupportEmail` and `SupportURL`. They are part of the `Configuration` the Yivi app receives, so it can put a user through to the organisation instead of to Yivi support. The values are not validated when parsing, so a mistake in one of them cannot disable the scheme. Earlier versions ignore the fields

### Changed
- Update Go dependencies to their latest releases, among them `github.com/lestrrat-go/jwx/v4` 4.4.0 → 4.6.0, `github.com/go-chi/chi/v5` 5.3.0 → 5.5.0, `github.com/sirupsen/logrus` 1.9.4 → 1.10.2, `go.etcd.io/bbolt` 1.4.3 → 1.5.0 and `golang.org/x/crypto` 0.55.0 → 0.57.0

### Fixed
- An OpenID4VP request whose DCQL `credential_sets` option names several credential queries, such as `"options": [["pid", "enrolment"]]`, no longer fails with "not supported at the moment". Such an option asks for those credentials together (OpenID4VP 1.0 § 6.2): the wallet offers a bundle per combination of the credentials it holds, and when the option is incomplete, asks to obtain only the credentials it is missing. An incomplete option in an optional set never forces issuance. Two queries of one option that ask the same claims of the same credential type are refused with a clear error rather than answered under one query id.

### Internal
- Storage regression snapshot for v1.5.0 (`testdata/storage_regression/v1.5.0/`), verified by `TestClientStorageRegressionV1_5_0`. It is the first snapshot that holds SD-JWT-secured VCDM credentials: the fixture generator now issues a VCDM credential, a VCDM credential revoked through a Bitstring Status List, and an Open Badges credential with claim images, discloses two of them to the veramo verifier and removes a fourth. It also issues a PID mdoc with a Token Status List entry per instance, served as a CWT, and revokes it, so the snapshot holds mdoc status references and a cached CWT Status List Token; the test checks both in the stored database. The test discloses the stored VCDM credential again, so its stored holder key is checked, and finds the Open Badge by a `type_values` query whose context can no longer be fetched. The shared check that a reloaded client still works now also issues and discloses a fresh VCDM credential, for every snapshot version.

## [1.6.0] - 2026-11-11
### Added
- Usage reports carry, per row, the `host` the Yivi app connected to: the host a session request asked for, or else the host of the server's URL. The Yivi Portal can thus tell per hostname whether a Trusted Verifier's usage is reported, also when one server runs sessions under the hostnames of several Trusted Verifiers. The field is optional and the report schema stays 1, so a Portal that does not know it ignores it.
- A release carries a `SHA256SUMS` file for its `yivi` binaries, and a signed build provenance attestation per binary. Check a download with `sha256sum --check --ignore-missing SHA256SUMS` and `gh attestation verify <binary> --repo privacybydesign/irmago`.
### Changed
- Usage reporting no longer skips an interval without sessions. The interval stays open, so the reports of a run cover its time without holes, and is sent as an empty report after at most an hour (or the configured interval, if longer). Reports carry this heartbeat as the new optional `heartbeat_seconds` field, so the Yivi Portal can tell a quiet server from one that stopped reporting and show the gap. The report schema stays 1: a Portal that does not know the field ignores it.
- The container image of a release is now tagged without the `v` prefix (`ghcr.io/privacybydesign/yivi:X.Y.Z` instead of `:vX.Y.Z`), and images are no longer tagged with the commit SHA. `:edge`, `:latest` and the tags of earlier releases stay as they are. Images are only pushed after passing a vulnerability scan.
### Fixed
- The IRMA server no longer parses and validates an issuer private key from disk for every credential in an issuance session. For non-demo schemes this validation includes safe prime checks, which made starting and completing issuance sessions with many credentials exceed the server's 4 second request timeout on CPU-limited deployments, resulting in a `503 Service Unavailable`. Parsed keys are now cached per file and reused as long as the file's modification time and size are unchanged, so keys added, replaced or removed on disk are still picked up without a restart.
- The error for a private key whose filename has a different counter than the key itself now shows that counter instead of a memory address
- Usage reporting now sends its reports to `https://api.yivi.app/usage/v1/directory` by default. The default in 1.5.0, `https://portal.yivi.app/usage/v1/directory`, serves the Portal's web app instead of its API, so a server on 1.5.0 that does not set `--usage-reporting-portal-url` never delivers a report.
### Security
- Go is updated to 1.27.4 (`go.mod` and the Docker images), which fixes "HTTP/1 server crash due to MaxBytesReader header race in net/http" ([GO-2026-6859](https://pkg.go.dev/vuln/GO-2026-6859))
- The wallet only encrypts with JWE algorithms on an explicit allow-list, in OpenID4VP authorization responses (`direct_post.jwt`, `dc_api.jwt`) and OpenID4VCI credential requests. Key management: `ECDH-ES`, `ECDH-ES+A128KW`/`A192KW`/`A256KW` and `RSA-OAEP-256`/`384`/`512`; a verifier or issuer key with any other `alg`, such as `RSA1_5`, `RSA-OAEP` (SHA-1), a symmetric or password-based algorithm or HPKE, is skipped. Content encryption: the AES-GCM and AES-CBC-HMAC algorithms of RFC 7518. Previously any algorithm jwx implements was used.
- An encrypted OpenID4VCI credential request is now encrypted with the content encryption algorithm chosen from the issuer's `enc_values_supported`. It was chosen but not passed on, so jwx's default was used.
- The EUDI SQLCipher database pins its encryption parameters (`cipher_compatibility = 4`: 4096-byte pages, HMAC-SHA512, PBKDF2-HMAC-SHA512) instead of relying on the defaults of the linked SQLCipher. These are SQLCipher 4's defaults, so existing databases open unchanged. An encrypted database is no longer opened when the linked library is plain SQLite, which ignores the key and would store the database unencrypted, or SQLCipher 3, which ignores the pinned parameters.
- The wallet always uses PKCE with `S256` in the OpenID4VCI authorization code flow. It used PKCE only when the authorization server listed `code_challenge_methods_supported`, and fell back to `plain` when that was all the server listed. Now an authorization server that lists no methods still gets `S256`, and one that lists methods without `S256` is refused

### Internal
- Status checks run CodeQL (security-extended queries) on the Go code and the workflow files, through the organisation's shared workflow, and the weekly run re-analyses with the latest queries

## [1.5.0] - 2026-11-03
### Added
- SD-JWT-secured W3C VCDM 2.0 credentials (VC-JOSE-COSE §3.2), under the `vc+sd-jwt` format id and JWS `typ`. `dc+sd-jwt` stays IETF SD-JWT VC only: a VCDM credential or configuration under it is refused.
  - **Issuance (OpenID4VCI)**
    - The signer must be the issuer. A credential signed with an `x5c` chain must name its `issuer` in the leaf certificate, as `iss` must for SD-JWT VC. A credential signed with a DID key gets its key from the `iss` DID or, without `iss`, from the DID of an absolute `kid` (VC-JOSE-COSE §4.2), and that DID must be the credential's `issuer`.
    - The credential's `type` and `@context` must include every value the configuration's `credential_definition` declares, as for mso_mdoc's docType, so an issuer cannot deliver another credential than the one offered. It may carry more.
    - A credential is refused when a property a verifier needs to validate it is selectively disclosable, or holds anything that is: `@context`, `type`, `issuer`, `validFrom`, `validUntil`, `credentialStatus`, `credentialSchema` and `relatedResource`. VC-JOSE-COSE §3.2.1 says they should not be, and OpenID4VP §6.4 does not let the wallet disclose them unasked.
    - The credential's types are expanded with its `@context` at issuance, for DCQL `type_values` and to recognise an Open Badges credential: from the bundled VCDM 2.0 base context and Open Badges 3.0 contexts (3.0.2 and 3.0.3), and any other context fetched over HTTPS, so a disclosure contacts no context host. A credential whose contexts cannot be fetched is refused before the user is asked to accept it.
    - Like SD-JWT VC, the wallet checks and records the credential's own validity, the JWT `iat`, `nbf` and `exp`. The document's `validFrom` and `validUntil`, the validity of the data, are left for the verifier to judge; they stand in for the wallet's dates only when the JWT has no such claim.
  - **Storage and display**
    - A verified credential is stored in its own tables (`vcdm_batches`, `vcdm_batch_instances`), next to the SD-JWT VC and mso_mdoc ones, keyed by its `@context`+`type` identity, with claim paths rooted at `credentialSubject`.
    - The credential's own `name` and its issuer's `name` are shown over the issuer metadata's display names, as an SD-JWT VC's type metadata is, on the issuance screen, in the credential list, on the disclosure screen and in the log. The metadata's name is shown when the credential has none, and the type identity when neither names it.
    - The credential's own `image` (in an Open Badges credential without one, its achievement's image) and its issuer's `image` are its credential and issuer logos, shown over the metadata's on the same screens. An image is a URL, a data URI or an Open Badges `Image` object. It is downloaded into the logo caches like the metadata's logos, before the permission screen within the ten seconds the claim images have, and the logo backfill tries it again when it is missing; the metadata's logo shows while it is not downloaded.
  - **Status**
    - Both mechanisms a VCDM credential can name are checked: the W3C Bitstring Status List (`credentialStatus`) and the IETF Token Status List (`status.status_list`, which is what veramo issues).
    - As for SD-JWT VC, issuance refuses a credential whose status is not valid or cannot be verified, the status refresh sweep keeps the status up to date and tells the app when it changes, and a revoked credential is shown as revoked in the credential list, on the disclosure screen and in the log.
    - A Bitstring status list may be secured as `vc+jwt` or, as W3C recommends for an issuer of `vc+sd-jwt` credentials, as `vc+sd-jwt`. It is only believed when it verifies, its `id`, when it has one, is the URL it was fetched from, and it comes from the credential's own issuer: its `issuer` is the credential's `issuer`, a JWT `iss` matches it, and an `x5c` signing certificate names it.
    - Refresh and message entries are ignored, since they carry no revocation state.
    - As for SD-JWT VC and mso_mdoc, a batch is refused when its instances share a status entry or only some of them carry one. This is checked before a re-issuance replaces the credential the wallet already holds.
  - **Presentation (OpenID4VP)**
    - A `vc+sd-jwt` DCQL query is answered with a VCDM 2.0 Verifiable Presentation (`typ` `vp+jwt`) that envelopes the SD-JWT as an `EnvelopedVerifiableCredential`. When holder binding is required, the presentation is signed with the holder key from the credential's `cnf` and carries `aud` (the verifier's `client_id`) and `nonce`; that signature is the holder proof, so the enveloped SD-JWT has no KB-JWT. Without holder binding the SD-JWT is sent as is, as OpenID4VP 1.0 Appendix B.1 requires for W3C credentials.
    - A query can select a credential by its fully expanded types with `type_values` (OpenID4VP Appendix B.1.1): its `type` with its `@context` applied, so `VerifiableCredential` is matched as `https://www.w3.org/2018/credentials#VerifiableCredential`. When a query sets both `type_values` and `vct_values`, both must match, because verifier authorization only reads `vct_values`.
    - A VCDM credential is never offered for a `dc+sd-jwt` query.
    - A query may also ask for a selectively disclosable claim outside `credentialSubject`, such as the credential's own `name`; the disclosure screen then shows it and the wallet sends it.
    - When a Yivi certificate authorizes the verifier, claim paths are authorized without their `credentialSubject` root, which is not an attribute. A claim outside `credentialSubject` is authorized by its own name, so an attribute of the same name in `credentialSubject` covers it too. A path that asks for the whole subject needs `credentialSubject` itself (or `*`) in the authorized set.
- Revocation of mso_mdoc credentials through the IETF Token Status List, which so far only worked for SD-JWT VCs ([#725](https://github.com/privacybydesign/irmago/issues/725)).
  - An mdoc's MSO can now carry a `status.status_list` reference.
  - As for SD-JWT VC, issuance refuses an mdoc whose status is not valid or cannot be verified, the status refresh sweep keeps each mdoc's status up to date, and a revoked mdoc is shown as revoked in the credential list, on the disclosure screen and in the log.
- Status List Tokens can now be CWT-encoded as well as JWT-encoded; the wallet accepts either, for both formats. A CWT token is only believed when its x5chain verifies against the trusted issuers.
- `CredentialDescriptor` has a new optional `format` field: the format a credential is offered in over OpenID4VCI, or requested in over OpenID4VP when the wallet does not hold it yet (`mso_mdoc`, `dc+sd-jwt` or `vc+sd-jwt`). Clients can use it to read the attributes' claim paths, which start with a namespace for `mso_mdoc`. Descriptors from the IRMA credential store and from IRMA sessions, which are not tied to one format, leave it out ([privacybydesign/irmamobile#790](https://github.com/privacybydesign/irmamobile/issues/790))
- Claims that are images are shown as pictures, on the issuance screen, in the credential list, on the disclosure screen and in the log ([#779](https://github.com/privacybydesign/irmago/issues/779)).
  - A `data:image/…` claim of an SD-JWT VC or SD-JWT-secured VCDM credential is shown as the image it holds.
  - In an Open Badges 3.0 credential, the `id` of an `Image` object (`type` "Image" with an `id`) is shown as the image it points to; the object's other fields stay text. A credential is an Open Badges credential when its types, with its `@context` applied, include the Open Badges `OpenBadgeCredential` (or its other name, `AchievementCredential`); the term alone does not count.
  - An image behind a URL in the credential's `credentialSubject` is downloaded before the permission screen into the credential logo cache, which it shares with the credential logos: cached by URL, downloaded when missing, not removed with the credential. At most ten images are shown per credential, within ten seconds of downloading per issuance; an image that does not fit or does not download stays its URL. The logo backfill, which runs at client start and on a locale change, tries a missing image again. An image elsewhere in the credential is not downloaded as a claim image: only the `credentialSubject` is shown as the credential's attributes. The credential's own image and its issuer's are its logos.
  - Only how the claim is shown changes: what is disclosed and sent is the claim itself, the data URI or the URL. The log keeps the picture after the credential is deleted.
- `AttributeValue` has a new optional `mime_type` field with the type of a `base64_image` value, recognised from the image itself: `image/png`, `image/jpeg`, `image/gif`, `image/webp` or `image/svg+xml`. It is set for claim images, mdoc portraits and IRMA photos alike, so clients can pick the renderer an SVG needs ([#779](https://github.com/privacybydesign/irmago/issues/779)).
- Usage reporting to the Yivi Portal. The `irma server` counts IRMA disclosure and signing sessions that reach a final status, per day, requestor, credential type and outcome (`done`, `cancelled`, `failed`, `timeout`), and sends those counts every 5 minutes as reports signed with an ES256 account key. No attribute values, session tokens or other personal data are sent. Create the key with `yivi irma server usage keygen`, register its public key with your organisation in the Yivi Portal, and set `--usage-reporting-state-dir` or `--usage-reporting-account-key-file`. Counts are kept in memory; the state dir also keeps unsent reports across restarts, so no database or Redis is needed. A Portal that is down, or a key that is not (yet) registered, never stops the server: reports wait and are retried. The keyshare and MyYivi servers do not report. Issuance sessions are only counted with `--usage-reporting-count-issuance`.

### Changed
- OpenID4VCI issuance now refuses a batch whose instances are not instances of one credential. The wallet shows and logs a batch as one credential but sends a different instance each time, so an instance with other values would show the user one thing and send the verifier another.
  - Instances may differ in their holder binding key, their digests and salts, their signature, their status list entry, and in what an issuer stamps on each one separately: `jti`, `iat`, the VCDM credential `id` and the mdoc signing time.
  - Everything the wallet shows must be equal: the claims, the VCDM `credentialSubject.id` included, and the validity window (`exp`, `nbf`, VCDM `validFrom`/`validUntil`, mdoc `validFrom`/`validUntil`).
- The `vc+sd-jwt` format id now identifies SD-JWT-secured W3C VCDM and no longer maps to legacy IETF SD-JWT VC, so the `vc+sd-jwt` JWS `typ` also stops verifying as an SD-JWT VC.
  - An issuer that still offers an SD-JWT VC under `vc+sd-jwt`, as OpenID4VCI drafts up to 13 did, or signs one with that `typ`, is refused, and a verifier's `vc+sd-jwt` query no longer finds SD-JWT VCs.
  - SD-JWT VC draft 13 recommends accepting the old `typ` for a transitional period; the wallet does not, since `vc+sd-jwt` cannot mean both.
- Revocation works the same way for every credential format.
  - The status refresh sweep checks every instance of a batch, still fetching each status list once, and stores the batch's worst status on all of its instances, so one revoked instance revokes the batch.
  - An instance whose list cannot be read counts with its stored status, so a failure never clears a revocation.
  - The credential list, the disclosure screen and the log all read that stored status. SD-JWT VC and mso_mdoc disclosure no longer read the status list cache, so they show the status as of the last sweep, like the credential list.
- Credential, issuer and verifier logos are downloaded with the limits claim images have ([#779](https://github.com/privacybydesign/irmago/issues/779)).
  - Only over HTTPS. Plain HTTP is accepted only in developer mode, for issuer and credential logos, and now by the logo backfill too, which did not follow developer mode; a verifier logo over plain HTTP is not downloaded.
  - A logo larger than 2 MB, or that is no PNG, JPEG, GIF, WebP or SVG image, is left out, as a logo that fails to download already was. The type is recognised from the image, not taken from the `Content-Type` header.

### Fixed
- **Verifying credentials**
  - An SD-JWT VC that makes `iss`, `nbf`, `exp`, `cnf`, `vct`, `vct#integrity` or `status` selectively disclosable is now refused, as SD-JWT VC requires. These claims were only checked when the issuer signed them in plain, so a disclosed `exp` or `status` went unchecked. An SD-JWT-secured VCDM credential may disclose its JWT `iss`, `iat`, `nbf` and `exp`; they are then checked as if signed in plain.
  - An SD-JWT credential whose `_sd_alg` is a truncated or short digest (`sha-256-128` down to `sha-256-32`, and `sha3-224`) is now refused. Such digests are unfit for security use or weaker than the credential's ES256 signature (RFC 9901 §9.4); the wallet accepts `sha-256`, `sha-384`, `sha-512`, `sha3-256`, `sha3-384` and `sha3-512`.
  - An SD-JWT credential that lists the same digest twice is now refused, also when no disclosure matches it, as RFC 9901 requires. A repeated digest used to be noticed only when a disclosure matched it.
  - An SD-JWT credential with a selectively disclosable claim inside a selectively disclosable array element, or inside an array nested in an array, is now accepted. The wallet used to refuse it with "one or more disclosures were not referenced", because it did not look for disclosures in those places.
  - An SD-JWT credential with an empty `_sd` array is now accepted, as RFC 9901 allows. The wallet used to refuse it with "when the _sd field is present it may not be empty".
  - A JWT whose `typ` header is written as a full media type (`application/dc+sd-jwt`) or in other capitals (`DC+SD-JWT`) is now accepted, as RFC 7515 requires. The wallet compared the value literally and refused such credentials, status lists, key binding JWTs and authorization requests.
  - An SD-JWT VC whose `status.status_list` has a fractional `idx` or an empty `uri` is now refused, as it already was for SD-JWT-secured VCDM. The index used to be truncated and the empty URI accepted.
- **Disclosing credentials**
  - Disclosing a claim that is an object, such as an Open Badges `Image`, now sends the values inside it that the issuer made selectively disclosable on their own, as OpenID4VP §7.1 requires: a path to an object selects it with everything under it. The wallet used to send only the object's own disclosure.
  - Disclosing an element of an SD-JWT array that also holds decoy digests now sends the element the verifier asked for. The wallet counted the decoys when it looked up an array index, so a decoy before the element shifted it: the disclosure screen showed nothing for the claim and the wallet sent no disclosure, or the next element's.
  - The disclosure screen and the log now read a batch credential's values from the copy that is sent, not from the copy the batch was stored from.
- **Storing credentials**
  - A re-issued credential, of any format, now replaces the stored one in a single transaction. The old batch used to be deleted before the new one was stored, so a re-issuance that failed to store lost the credential the user already had.
  - Removing all storage now also deletes holder binding keys minted for an issuance that never completed. They are bound to no credential, so deleting the credentials did not reach them.
  - The holder binding keys minted for a credential that is then refused, by the issuer or by its verification, are now deleted right away. They used to stay until all storage was removed.
  - The SD-JWT VC claims `vct#integrity`, `jti` and `aud` are no longer shown as attributes in the credential list, on the issuance screen, or on the disclosure screen and log. They are protocol claims, not user data. They also no longer count towards a credential's duplicate check: `jti` changes on every issuance and `vct#integrity` whenever the issuer republishes its type metadata, so a renewal could be stored as a second copy instead of replacing the first. On startup, the wallet recomputes stored hashes. Copies that now turn out to be the same credential are merged: the one with the latest `iat` is kept and the others are deleted, as a renewal would do ([#772](https://github.com/privacybydesign/irmago/issues/772))

## [1.4.3] - 2026-10-21
### Fixed
- Update Go toolchain to fix eMudhra CA compromise.
- Pin Docker images to Go 1.27.3 to fix the eMudhra CA compromise and make builds reproducible.

## [1.4.2] - 2026-10-16
### Added
- `AttributeValue` has a new optional `display_hint` field with the attribute type's display hint from the scheme, unchanged (e.g. `yesno`, `portraitPhoto`, `currency:EUR`). Clients can use it to render values for hints irmago doesn't interpret itself, starting with `currency:<ISO 4217 code>` for amounts stored as a plain decimal such as `12.50`. Values of attribute types without a display hint leave it out ([#752](https://github.com/privacybydesign/irmago/issues/752))

### Fixed
- A credential issued over IRMA in both idemix and SD-JWT format now shows up as one credential when an optional attribute is left out. Idemix listed the missing attribute with a `nil` value while the SD-JWT had no claim for it, so the two formats got different hashes and showed up as two separate credentials. Deleting such a credential now also removes both formats. An optional attribute set to `""` was not affected, and still counts as a different credential from one where it is left out
- The holder database no longer writes the wallet's contents to the platform log. GORM's logger was built over `os.Stdout` without `ParameterizedQueries`, so a statement slower than 200ms or one that failed was rendered with its arguments substituted in -- raw SD-JWT VC tokens, the attribute JSON of a log entry, holder binding keys -- and on mobile the gomobile runtime redirects stdout to logcat and the device console, where it landed whatever log level the app had set. GORM's output now goes through irmago's logger, so it falls under that level, and it logs the statement with its placeholders rather than its values. Three smaller paths are covered too: the panic handler in `irma/irmaclient/session.go` and the random-source error in `revocation.go` printed to stdout with `fmt.Print*` instead of the logger, the keyshare session token was logged at debug level, and the two `%#v` dumps of an `AuthorizationRequest` in `eudi/openid4vp/client.go` are now an explicit field summary, so a field added to that struct later is not logged by default ([#730](https://github.com/privacybydesign/irmago/issues/730))

## [1.4.1] - 2026-10-05
### Fixed
- Redis session operations are retried when the connection they run on breaks or Redis refuses writes during a failover, so a Redis Sentinel failover no longer fails the session requests that run during it. A session handler is never executed twice and a concurrent update is never overwritten
- New `redis_settings.retry_budget` setting (`--redis-retry-budget`) controls how long such retries continue; defaults to 3 seconds
- go-redis's own diagnostics now go through the server's logger (`component=go-redis`) instead of straight to stderr
- OpenID4VP authorization requests, SD-JWT VCs and Status List Tokens whose `x5c` header includes intermediate CA certificates are now accepted, instead of only accepting the end-entity certificate, as long as the chain leads to a trusted root.

### Added
- In `keyshareserver`, `KeyshareAttributeValidity` (`--keyshare-attribute-validity`) configures how many days the keyshare attribute issued during registration is valid. It defaults to 365, the validity that was previously hardcoded.

### Internal
- Storage regression snapshot for v1.4.0 (`testdata/storage_regression/v1.4.0/`), verified by `TestClientStorageRegressionV1_4_0`. It is the first snapshot that holds an `mso_mdoc` credential: the fixture generator now issues an age-verification mdoc (`eu.europa.ec.av.1`) from the Python PID issuer and discloses it once to the EUDI reference verifier, so the snapshot carries the mdoc tables, a batch with one spent instance, and mdoc issuance and disclosure logs. The shared check that a reloaded client still works now also issues and discloses a fresh mdoc, for every snapshot version.
- The v1.4.0 snapshot also carries the EUDI logo files (`eudi_logos/`), and `TestClientStorageRegressionV1_4_0` checks that log entries still find their logos after a reload. A change to how logo files are encrypted or named would otherwise go unnoticed: nothing fails, the images are just missing, and a log entry's logo cannot be downloaded again.
- The storage regression snapshots no longer include a `metadata.json` dump. No test read it, it was taken from the live wallet rather than from the stored files (so it held image bytes the databases never had), and each snapshot's README already describes its contents. Together the files were about 3MB, mostly base64 logos.
- The storage regression tests now check that stored data can still be used, not only read. They disclose the stored IRMA credentials and the stored OpenID4VCI SD-JWT before issuing anything fresh, and require them to be the only candidate. Before, a freshly issued copy could be disclosed instead, so broken stored keys went unnoticed. Each wallet is also closed and opened a second time before the checks, so a migration that only works in memory fails. A missing snapshot now fails its test instead of skipping it, and `TestEveryStorageSnapshotHasATest` fails when a snapshot folder has no test.
- Storage snapshots no longer expire. IRMA credentials default to 6 months' validity, and an IRMA-issued SD-JWT carries the same expiry as `exp`, which an OpenID4VP verifier enforces. The v0.19.2 snapshot would have started failing on 2026-09-30, and the others by March 2027. The generator now issues IRMA credentials valid for 20 years. Stored IRMA disclosures skip the server's expiry check. For the snapshots up to v1.4.0, whose email SD-JWTs will still expire, the test discloses a freshly issued one once the stored one has expired.
- The v1.4.0 storage regression test now checks the stored mdoc's device keys. Each of its 30 instances signs with its stored key, and the signature is verified against the device key in its MSO, with the verifier's clock inside the MSO's validity. The stored mdoc could not be disclosed for this, because its MSO expires 90 days after the snapshot was made, so the device key table went unchecked before.

## [1.4.0] - 2026-09-21
### Added
- An OpenID4VP session started from a URL now accepts all three forms of Authorization Request the spec defines: a `request_uri`, a signed request object passed by value in `request`, or an unsigned request whose parameters sit in the query string. Only `request_uri` worked before. An unsigned request must identify its verifier with the `redirect_uri:` client identifier prefix, and that verifier is shown as unverified, without a logo, named by the address the response goes to.
- mDoc (ISO 18013-5, `mso_mdoc`) credentials are wired into the real issuance and presentation paths, replacing the standalone prototype wire format added in 1.1.1. Issuance runs through the generic OpenID4VCI client via a new format-parser seam (`services.CredentialFormatParser`, registered per format in `client.New`), so credential offer, token request, nonce endpoint and proof of possession are shared with SD-JWT VC rather than duplicated; presentation runs through a `mdoc_dcql` DCQL handler alongside the existing SD-JWT handlers. `mso_mdoc` is accepted by the credential-configuration validators, and the transport binding the verifier chose (`response_uri` and the response encryption key) is threaded through `PrepareDisclosure` because mdoc's `deviceAuth` signs over the OpenID4VP session transcript built from it; SD-JWT's key-binding JWT ignores all of it. Both OpenID4VP transports are supported, including the W3C Digital Credentials API, which signs its own session transcript: Annex B.2.6.2 hashes `[origin, nonce, jwkThumbprint]` under `OpenID4VPDCAPIHandover`, where the URL flow hashes `[clientId, nonce, jwkThumbprint, responseUri]` under `OpenID4VPHandover`. Which variant applies is decided by the transport the request arrived on rather than by inspecting the values, since the DC API's origin-prefixed audience and absent `response_uri` are indistinguishable from an ordinary unencrypted URL session -- and picking the wrong one yields a response that transmits and decrypts fine and fails only at the verifier's `deviceAuth` check.
- Status List Tokens signed with a key published in the issuer's OAuth 2.0 / OpenID Connect discovery metadata (`iss` → `jwks_uri` → `kid`) can now be verified, alongside the existing `x5c` and `did:web`/`did:jwk` key resolution. The `statuslist+jwt` `typ` allow-list and a fixed signature-algorithm allow-list apply to discovered keys as well.
- `did:jwk` is accepted as an OpenID4VCI cryptographic binding method ([#688](https://github.com/privacybydesign/irmago/issues/688)).
- `mdoc.VerificationResult.RequireElements` — checks that the elements a verifier asked for were actually disclosed. Nothing else in the package can: the digest check proves every element present is authentic and `deviceAuth` proves the holder signed this session, but the device signature covers the session transcript and the docType, never the disclosed set. A holder that simply omits an element still produces a document passing every check, so `Valid == true` answers "is this genuine", not "is this what I asked for" — and a verifier reading a missing boolean out of `Attributes` sees the zero value, which for the AV profile's `age_over_NN` reads as false rather than absent.
- An `IssuerSignedItem` whose `random` value is shorter than the 16 bytes ISO/IEC 18013-5 requires is refused when a credential is received, not only when one is issued. `Issue` already enforced the floor on credentials this package mints, but that says nothing about credentials minted elsewhere, and a trust anchor attests to who an issuer is rather than to whether it implements 18013-5 correctly. The party the salt protects is the holder: the MSO carries a digest for every element whether or not the item travels, so for a one-bit value like `age_over_NN` a short salt turns that digest into a lookup rather than a commitment. Checked before the digest comparison, so a defective credential is reported as defective instead of as a digest mismatch, and reached from both entry points — `VerifyAllDisclosedNamespaces` at issuance and `Verify` at presentation.
- `dcql.DcqlQuery.Validate` — the structural rules a DCQL query must satisfy before any of it is matched, applied by both transports since they are properties of the query rather than of how it arrived: at least one credential query, no empty query ids, no id present twice, and no credential set referencing an id the query does not define. Uniqueness is the load-bearing one, because the `vp_token` is an object keyed by credential query id, so two queries sharing an id have no distinct place to put their answers and which one a verifier believes it received is left to chance.
- `openid4vp.Client.RequireUnencryptedDirectPost` — deployment policy restricting URL-invoked OpenID4VP sessions to `response_mode=direct_post` and refusing `direct_post.jwt`. OpenID4VP and ISO 18013-7 both allow the encrypted variant and the wallet implements it, but the EU Age Verification profile permits only plain `direct_post` on the redirect path, so a deployment serving that profile can hold the wallet to it here instead of discovering the mismatch at a verifier. Off by default, since enabling it unconditionally would refuse ordinary 18013-7 verifiers that do nothing wrong, and it deliberately does not touch the Digital Credentials API response modes, which the AV profile makes the primary path and where encrypted responses are expected.

### Changed
- **Breaking (internal API):** each credential format now owns its storage end to end. mso_mdoc credentials live in their own tables — `mdoc_batches`, `mdoc_batch_instances`, `mdoc_device_keys` — with their own models (`models.MdocBatch`, `models.MdocBatchInstance`, `models.MdocDeviceKey`), stores (`db.MdocStore`, `db.MdocDeviceKeyStore`), key minter (`services.MdocKeyService`) and persistence path (`services.NewMdocCredentialService`), named after ISO 18013-5: mandatory MSO validity timestamps, a typed `namespaces` cache, one `credential_issuer` column, and the OpenID4VCI display metadata as two JSON snapshots rather than the normalized five-table tree. An mdoc device key is stored and looked up by its JWK thumbprint whatever binding method the proof used, which retires the DID-derivation workaround the shared key table forced on mdoc. The SD-JWT VC Go types are renamed to say what they are — `models.CredentialBatch` → `models.SdJwtVcBatch`, `models.IssuedCredentialInstance` → `models.SdJwtVcBatchInstance`, `db.CredentialStore` → `db.SdJwtVcStore` — while their deployed table and column names stay (`credential_batches`, `issued_credential_instances`, pinned by `TableName()` and explicit `foreignKey` tags; a schema test pins the deployed column set). `db.SdJwtVcStore.GetBatchesByVCT` is gone. Format dispatch happens once, in a per-format registry: `services.NewCredentialFormats` bundles parser, key binder and store per format, `openid4vci.NewClient` takes that registry instead of a `services.CredentialService` and a `HolderKeyBinder` (the interface moved to `services.HolderKeyBinder`; `openid4vci.HolderKeyBinder` is an alias for one release), and `services.CredentialService` no longer exists — the wallet client lists credentials across formats and dispatches deletion by the format the app already sends. `services.ParsedCredential` carries a typed `Mdoc *ParsedMdoc` next to `SdJwtVc`, replacing the byte-level `ResolvedClaims`, `HolderBindingKeyThumbprint` and `HolderBindingKeyPublicKey` fields. `mdoc_dcql.NewMdocDcqlHandler`'s device key binder is now built over `db.NewMdocDeviceKeyStore`. `services.MigrateCredentialHashes` is SD-JWT VC only. **Developer note:** no mdoc data is migrated, because none has shipped; a developer or staging wallet built from the mdoc branch holds its mdoc batches in the SD-JWT table and must be wiped before use, or those rows show up as broken SD-JWT credentials.
- The single-use mdoc instance logic that OpenID4VP disclosure carried inline is now shared rather than duplicated, so the transports cannot drift apart on it: `services.MdocInstanceSelector` owns choosing an unused instance, holding it while a disclosure is built, and spending it (including the batch-of-one exemption); `services.SelectiveDiscloseNamespaces` and `services.RevealFromClaimPaths` own stripping a document to the selected elements; and `dcql.SelectionsFromChoices` owns mapping a user's disclosure choice onto the DCQL query it answers. The last of those moved out of package `client`, which keeps a delegating wrapper so its call sites are unchanged. An unlinkability property that held on one transport and not the other would look like nothing being broken, which is why the selection is one implementation rather than two. `Reserve`/`Release`/`Spend` are separate for the same reason: see the reservation and spend-ordering fixes below.
- An mso_mdoc disclosure's permission screen and activity log entry now show a requested element as the credential list shows it: a structured element (a PID's place of birth, an mDL's driving privileges) unfolds into one row per leaf under a section header, and a tagged date is the date's text, where before the whole value went through the scalar converter and reached the app as a Go-formatted map or a tag object. `mdoc_dcql` builds both views through `services.BuildMdocAttributesForElements`, the same flattening, names and order the credential list uses, so one element cannot look different on the card and on the consent screen. Rows follow the credential's own order, as on the card, not the order the verifier wrote the claims in. Since the app echoes the leaf rows' full paths back, `selectiveDiscloseByPaths` now reads the `[namespace, elementIdentifier]` prefix off a deeper path and reveals the element once — an mdoc has no finer unit — where it used to refuse any path that was not exactly two components; a path with no such prefix is still refused rather than skipped.
- `dcql.DisclosureSelection` carries the credential query's `Claims`, set by `DcqlHandler.PrepareDisclosure`, so a format can record per-claim facts of the request in its log. `mdoc_dcql` uses it to stamp `intent_to_retain` on every row of the activity log entry as the permission screen showed it; a log that forgot it left the user unable to see later what they agreed to.
- The number of credential instances a single issuance asks for is now bounded by the wallet (`maxBatchInstances`, **30**) instead of by the issuer. `batch_size` in `batch_credential_issuance` is the issuer's *maximum* — the largest `proofs` array it will accept in a Credential Request — and the wallet was reading it as an instruction, so it always asked for the most any issuer would allow. That is unbounded work on the device: every instance is a keypair generated and stored, and once issuance mints in hardware, a Secure Enclave or StrongBox operation each, so an issuer advertising an implausible ceiling could have the phone perform it as many times as it asked. A denial of service at issuance, from a party the wallet trusts for credential content and not for arithmetic. The advertised value is now clamped rather than refused, which is both safe and the correct reading of a maximum: an issuer with a generous ceiling that would happily sign fewer keeps working, where a hard rejection would have blocked it. Thirty follows the EU Age Verification Blueprint — "It is recommended that each batch consist of thirty (30) attestations" — which pairs it with a three-month maximum validity, so roughly one presentation every three days; the EUDI reference issuer advertises 100, and taking that literally meant a hundred enclave keygens per issuance. Raising it would not buy privacy: the batch defeats collusion between relying parties per *presentation*, not per batch, so a bigger one only means refilling less often. Metadata validation still refuses `batch_size <= 1` separately; a zero or one advertised value degrades to a single instance rather than to none.
- The issuer is now part of a credential's deduplication hash, so a wallet can hold the same credential type with the same claims from two different issuers. Previously `CredentialBatch.Hash` covered only the type and the claims, and because it is a unique index the storage layer could not represent both: the second issuance was refused as a duplicate of the first, or replaced it. That conflated credentials that are not interchangeable — "over 18, according to the state" and "over 18, according to a shop's own scheme" are different claims about different authorities. The identity used is the one the credential asserts and was verified against (`IssuerIdentifier`), not the endpoint it was fetched from, so re-issuance by the same issuer still hashes the same and renewal keeps working. Hashing is now in one place for every format (`services.credentialHash`) and its fields are length-prefixed rather than concatenated, which also removes a latent ambiguity: `("a.b", "cd")` and `("a.bc", "d")` used to produce identical bytes. Stored hashes are rewritten in place on startup by `services.MigrateCredentialHashes`, which recomputes from the columns the batch already holds — without it an existing credential would stop being recognised on re-issuance and the wallet would quietly store a second copy. The migration is idempotent, skips any row it cannot re-hash (an older batch with no `Format`) rather than failing, and cannot collide, since the new hash covers strictly more input than the old. **Breaking (internal API):** `db.CredentialStore` gains `UpdateBatchHash`, and `hashForSdJwtVc`/`hashGeneric` take the issuer.
- Re-issuing a *batched* credential the wallet already holds is refused while its instances are unspent, instead of silently replacing it. The credential hash covers the credential type and its sorted claims, so an issuer re-issuing identical attributes produced a matching hash and the stored batch was deleted to make way -- and `DeleteBatch` cascades to the instances and through them to the holder binding keys, so a wallet holding a batch of unused single-use attestations traded all of them for a fresh copy differing only in timestamps. The user had no way to see that happen and no way to decline it. Refusing outright would be worse, because attributes are exactly what does not change on renewal: an age-verification credential asserts `age_over_18=true` for as long as it exists, so a spent batch, an approaching expiry and a request for new device keys all arrive carrying the same claims, and a wallet that rejected them all could never top up and would go permanently unpresentable. So the stored batch decides: it is refused while still presentable, and replaced once it is not. "Presentable" is `dcql.IsBatchValid` plus the exhaustion rule from `mdoc_dcql.FindCandidates`, called rather than re-derived -- a predicate of its own would eventually judge usable a batch no query accepts, refusing the renewal that would have fixed it. Deliberately scoped to batches: a batch of one is always replaceable. It is a reusable credential, so re-issuance is how it gets refreshed and replacing it discards nothing, whereas refusing would block refresh for the whole validity period -- "still usable" is true of a reusable credential from issuance until expiry, so the holder would have to delete it to obtain a new one. That also leaves ordinary SD-JWT re-issuance behaving as before, since an issuer advertising no `batch_credential_issuance` produces exactly that shape. The refusal names the credential, the stored copy's issuer, and how many instances remain, since from the app "this credential is already installed" and a verification failure are otherwise indistinguishable. Note the hash covers the credential type and claims but *not* the issuer, so two different issuers minting the same type with the same claims collide and the second is refused as a duplicate of the first -- a pre-existing property of the hash, not of this check, and one the storage layer already enforced through `Hash` being a unique index. Making a wallet able to hold both would mean putting the issuer in the hash, which rewrites every stored hash and breaks compatibility with `irmaclient.CreateHashForSdJwtVc`.
- **Breaking (internal API):** `mdoc_dcql.NewMdocDcqlHandler` takes a `DeviceKeyBinder`, and the mdoc presentation path no longer loads a private key. `PrepareDisclosure` used to parse the stored PKCS#8 holder binding key itself, so an mdoc device key had to be extractable software; it now reads the device *public* key out of the credential's own MSO (`mdoc.DeviceKeyFromIssuerAuth`, new) and asks the binder for a `mdoc.DeviceSigner` that can sign with the matching private half. The default `services.NewMdocDeviceKeyBinder` resolves it by the JWK thumbprint the format parser recorded at issuance and returns a software device signer, so wallet behaviour is unchanged; a binder returning `mdoc.DeviceSignerFromSigner(platformKeyHandle)` signs presentations in StrongBox / TrustZone / the Secure Enclave with no other change, which is the whole point of the seam. This mirrors `sdjwt.KeyBinder` on the SD-JWT path, and as there, no part of the handler now sees key material. Two properties come with it: the signer is resolved from what the verifier will check the signature against, rather than from whichever key record is joined to the stored credential, and a binder that refuses to sign -- a hardware key whose user did not authenticate -- spends no batch instance, because signing precedes marking one used. Generating the device key in hardware is a separate, unfinished half: `HolderBindingKeyService` still mints extractable keys and `models.HolderBindingKey.PrivateKey` is `not null`, so that needs `openid4vci.HolderKeyBinder` plus a migration.
- An `mso_mdoc` DCQL query whose claim path is not exactly `[namespace, elementIdentifier]` is refused by name, instead of matching nothing. Both are a refusal, but "no candidates" is the same answer the wallet gives when it does not hold the credential at all, so a query defect on the verifier's side arrived looking like an empty wallet on the user's -- and the wallet knew which it was. `mdocPathParts` reports what is wrong with the path (wrong number of components, or a component that is not a string) rather than a bare boolean, `FindCandidates` checks every claim path before matching anything, and `selectiveDiscloseByPaths` now returns that error instead of skipping the offending path: skipping built a `DeviceResponse` disclosing one element fewer than the plan the user had consented to, which nothing downstream could tell apart from a verifier asking for less. Claim paths in the *issuer's* metadata are unaffected -- a bare single-component path there is a known issuer quirk the display lookup still tolerates.
- **Breaking (internal API):** `mdoc.DeviceSigner` is an interface (`PublicKey`, `SignDeviceAuth`) rather than a struct, so an mdoc device key no longer has to be an in-process private key. `mdoc.SoftwareDeviceSigner` is the software implementation and holds its key as a `crypto.Signer`, which is all a key living in StrongBox / TrustZone / the Secure Enclave has to look like: `mdoc.DeviceSignerFromSigner` wraps a platform key handle and the rest of issuance and presentation is unchanged. A wrapper must assume SHA-256 and return ASN.1 DER, because go-cose drives an opaque signer with an already-computed digest and nil `SignerOpts`; the curve is checked at construction, since a non-P-256 device key otherwise produces a signature of the wrong width that fails at the verifier with nothing naming the cause. `GenerateDeviceSigner` and `DeviceSignerFromPrivateKey` now return `*SoftwareDeviceSigner`, and `DeviceSignerFromPrivateKey` returns an error alongside it (it validates the key it is handed instead of trusting it). What the wallet does today is unchanged and still software: the device key is generated and stored as PKCS#8 by `HolderBindingKeyService`, and `mdoc_dcql.PrepareDisclosure` still loads it. Keeping the key out of process needs that call site to be handed a signer instead, the shape `eudi_sdjwt_dcql` already has for KB-JWTs via `sdjwt.KeyBinder`.
- Issuance now says so when a credential will render without display text, instead of degrading silently. The wallet falls back to showing the raw `vct`/`docType` in place of a name, which is deliberate — it keeps a verified credential storable — but nothing recorded *why*, and the three issuer-side causes are indistinguishable from the app: the issuer advertises no credential configuration under the offered `credential_configuration_id`; the configuration carries no `credential_metadata` (what an issuer emitting an older OpenID4VCI draft looks like from here, since those put `display` and `claims` on the configuration itself, which is not read); or the metadata is present but carries no display entries, or no claims and therefore no attribute labels. Each is now named in a warning naming the issuer and the credential type.
- **Breaking:** `clientmodels.CredentialFormat` has a third member, `Format_MsoMdoc` (`"mso_mdoc"`), alongside `"dc+sd-jwt"` and `"idemix"`. **irmamobile must ship this in lockstep**, because its mirrored Dart enum is closed and has no fallback member: an unrecognised value throws while the enum is being decoded, which fails the *entire* payload rather than the one mdoc entry. The value reaches the app in four places — `Credential.credential_instance_ids` and `Credential.batch_instance_counts_remaining` (where it is a map *key*, so the entry cannot be skipped), `LogCredential.formats`, and `DisclosureCandidate.format` — so an app without the new member breaks the credential list, the activity log, and the disclosure permission screen the moment the wallet holds one mdoc. Adding an unknown-value fallback to the Dart enum is worth doing in the same change, so the next format added here degrades to one unrenderable row instead of a dead screen.
- The JWS signature algorithms this module accepts are now defined once, in `eudi_jwt.SupportedSignatureAlgorithms`, and read by both JWT verification and OpenID4VCI metadata validation, so a credential configuration accepted up front is one whose signatures can actually be verified afterwards. The accepted set is `ES256`, `ES384`, `ES512`, `EdDSA`, `Ed25519`, `PS256`, `PS384`, `PS512`, `RS256`, `RS384` and `RS512`, plus `ES256K` in builds carrying the `jwx_es256k` build tag that compiles jwx's secp256k1 support — the tag now decides `ES256K` on both paths at once, where previously it was accepted regardless and a build without the tag deferred the failure to an opaque signature error. Symmetric algorithms (`HS256`, `HS384`, `HS512`), `none`, and `Ed448` — which jwx v3 does not register and the Go standard library does not implement — are refused everywhere. `X509KeyProvider` and `DidKeyProvider` enforce the list too — both previously verified with whatever algorithm the JWS protected header named — so an issuer advertising an algorithm the metadata validator rejects is one whose credentials verification rejects as well, rather than one turned away up front whose signatures would have been honoured. See the README's [Build tags](README.md#build-tags) section for `jwx_es256k`.

### Fixed
- Two concurrent disclosures could be handed the same single-use mdoc instance. `GetUnusedInstance` selected on `used = false` with no row lock and no transaction, and `Spend` deliberately runs last, so the column stays false for the whole of a disclosure, so two sessions racing (a proximity transaction alongside an open OpenID4VP link, or a retried request) both reserved the same document and both built and signed against it. That is precisely the correlation that issuing credentials in batches exists to prevent. `MdocInstanceSelector` now tracks the instances a disclosure is holding and asks the store for one excluding those (`GetUnusedInstanceExcluding`), and `Release` returns them when a disclosure ends without spending them. `MarkInstanceUsed` remains a conditional update, so the database is still the final arbiter if two callers ever do converge.
- A multi-credential OpenID4VP disclosure could permanently burn an instance for a presentation the verifier never received. `Spend` ran inside the per-selection loop, right after each document was built, so if a later selection then failed the whole response was discarded while the earlier instances had already been committed as used. Spending now happens once, after every selection has succeeded, which is what the ISO 18013-5 proximity path already did through `Committer`.
- `VerifyDeviceResponse` read only `DeviceAuth.DeviceSignature` and never fell back to `DeviceMac`, so a conformant response using the MAC branch of 9.1.3.4 failed verification with nothing naming the cause. A reader must support both approaches (the clause says so explicitly), and this package is the reader as well as the mdoc. `Verifier.VerifyWithDeviceMac` and `Verifier.VerifyDeviceResponseAsReader` verify the MAC branch, given the reader's ephemeral private key that the ECDH half needs. The wallet still never *produces* a MAC: 9.1.3.4 forbids one key producing both over its lifetime, and `TestWalletNeverProducesDeviceMac` continues to enforce that.
- A refused mdoc re-issuance leaked the device keys it had just minted. When the existing batch was still usable, `Store` returned without cleaning up the freshly created key rows, unlike the neighbouring `matchDeviceKeys` failure path, which already called `deleteOrphanedKeys`, so every refused attempt using cryptographic key binding left an orphaned row in `mdoc_device_keys` that was never linked to an instance and never removed.
- A certificate revocation list whose refresh download failed was deleted from the cache, silently disabling revocation checking until the next successful sync, failing open exactly when the wallet is least able to reach the CA. The cached list is now kept and only removed when it is unusable as revocation information at all (unreadable, or not signed by a known authority); a stale list still carries every revocation published as of its last update, so keeping it can only refuse more certificates, never fewer. `TrustModel.RevocationInformationFor` reports how stale the information is for a given certificate, so a caller can apply a grace window and then hard-fail. No such threshold is applied yet.
- A URL-invoked OpenID4VP session that asks for a response mode the wallet cannot answer in is now refused with an error saying so, instead of sending the verifier an empty response. `direct_post` and `direct_post.jwt` are supported; nothing was disclosed in the other modes before either.
- A credential that answers two DCQL credential queries is now presented under both query ids, instead of both presentations going back under one. The wallet mapped a credential hash to a single query id for the whole request, so the second query overwrote the first and a verifier asking for, say, `age_over_18` and `age_over_21` as two queries received two presentations keyed under `age21` and nothing for `age18` — which it rejected as not satisfying its request, after the user had approved it. The query a candidate answers is now recorded per pick-one of the disclosure plan and per candidate (`dcql.ChoiceQueryIds`), which is where the answer actually lives: a choice's position says which query it belongs to, and within a `credential_sets` choice, whose options a single credential can satisfy twice over, the approved claim paths say which option was chosen. **Breaking (internal API):** `dcql.DcqlResult.HashToQueryId` is gone, `DcqlHandler.BuildDisclosurePlan` also returns the per-choice query ids, and `openid4vp.Handler.RequestVerificationPermission` takes them in place of the map.
- An SD-JWT VC disclosure log entry now records whether the credential that left the wallet was revoked, and whether it supports revocation at all. Both flags read false on every entry before, while the permission screen the user had just approved showed them correctly, so the log said a revoked credential had been shared as if it were valid — exactly the entry someone goes back to the log to check. They are read off the instance that was actually presented, as `FindCandidates` reads them for the plan, because revocation is per instance: every copy in a batch carries its own status list entry. Threading that instance into `buildLogCredential` fixes a second bug in the same place: the builder used to re-fetch an unused instance from the store to compute what the verifier received, but `PrepareDisclosure` has by then marked the disclosed copy used, so it described a sibling copy — and on the last copy of a batch the fetch failed outright and the entry was logged with no attributes.
- An mso_mdoc byte-string element — an mDL's `portrait` or `signature_usual_mark`, a PID's `portrait` — is now shown as an image. The element values are cached as JSON, which turned CBOR bytes into a base64 text indistinguishable from any other string, so the app rendered a wall of base64 where the idemix and SD-JWT paths show a picture. `services.NormalizeMdocClaimValues` runs once at parse time and caches a byte string as a typed data URI (`data:image/jpeg;base64,…`, with the MIME type sniffed from the bytes, JPEG 2000 included), and every place the cached claims are rendered — credential list, issuance and disclosure permission screens, activity log — promotes an image data URI to a `base64_image` attribute value (`services.PromoteMdocDataURIs`). Bytes that are not an image still show as the bare base64 text they showed before. The same pass unwraps a tagged date (tag 0 date-time, tag 1004 full-date) into its text, so a birth date displays and matches a DCQL `values` constraint as the string the issuer minted rather than as a nested `Content` row.
- The descriptor `mdoc_dcql` emits when the wallet holds nothing matching an mso_mdoc query now carries a display name for each requested element (the derived `Age Over NN` where the identifier has one, else the identifier) and, when the query constrains the element's value, the value the verifier requires. The IRMA and SD-JWT descriptors carry both and the app renders them on the missing-credential card, so the user can see why nothing in the wallet qualifies; the mdoc one carried only the claim path, leaving that card with a bare element identifier and no required value.
- A DCQL `credential_sets` entry whose `options` array is empty is now refused. OID4VP § 6.2 requires it to be non-empty, and a required set with no options can never be satisfied — the same problem as a set naming a credential query id the request does not define, which was already refused, reached by a different route. It was missed because the check iterated `options`, so an empty array meant the loop body never ran and every condition inside it silently passed: an unsatisfiable required set reached the permission screen and the user was asked to approve a request that could not be answered. Found by porting the `mdoc-violations` scenario for it, which had never actually exercised the wallet.
- Display metadata from an issuer on an OpenID4VCI draft before v1.0 is now read instead of ignored. v1.0 nests a configuration's `display` and `claims` in `credential_metadata`; earlier drafts put them on the configuration itself, and `metadata.CredentialConfiguration` read only the nested object — so such a credential rendered as its raw `vct`/`docType` with no name, no claim labels and no logo, indistinguishable in the app from an issuer that publishes nothing. `CredentialConfiguration.UnmarshalJSON` now normalises the older placement into `credential_metadata`, so every consumer keeps reading one shape and a legacy-shape issuer's text also takes part in the VCT type-metadata merge. The nested object wins whenever it is present, even when empty: an issuer publishing `credential_metadata` is speaking the current version, so its emptiness is a statement rather than an omission. This supersedes part of the v1.3.0 warning below, whose "which is not read" no longer holds; the warning itself now reports display metadata absent from *both* placements. Format-agnostic, so SD-JWT VC benefits equally
- The credential list no longer shows a blank name for a credential whose issuer publishes no display metadata. `GetCredentialMetadataList` passed `ResolveBatchDisplay`'s empty `CredentialName` straight through, while both DCQL handlers fall back to the credential type identifier — the `vct` for SD-JWT VC, the `docType` for mdoc — so the same credential was an unnamed row in the wallet list and a named one on the consent screen where the user decides. The list now applies the same fallback. It is applied at the list rather than inside `ResolveBatchDisplay` because the activity log reads that resolver too and treats an empty name as "the live credential has nothing to re-resolve", keeping the text it snapshotted at disclosure; a fallback inside the resolver would let a bare type identifier overwrite a snapshotted display name
- An mdoc whose document signer sits below an intermediate CA is now accepted, and the wallet's mdoc trust anchors follow developer mode being switched off. Both came out of the same wiring: the issuance path built its `mdoc.Verifier` from `Issuers.GetVerificationOptionsTemplate().Roots` once, at construction. Passing on only `Roots` dropped the other half of a pinned chain -- a trust model puts the self-signed root in `Roots` and every certificate above the leaf in `Intermediates`, which is where the CA that actually signs document signers lives (Yivi's staging PKI is `Yivi Staging Requestors Root CA` -> `Yivi Staging Attestation Providers CA` -> DS) -- so a staging-issued mdoc whose `x5chain` carries only its document signer was rejected as signed by an unknown authority while the whole staging chain was compiled in. Taking the pool once also outlived every rebuild of it: `Configuration.Reload` replaces the pools rather than mutating them, so toggling developer mode neither added the staging anchors to a running wallet nor -- the direction that matters -- dropped them again, leaving a trust relaxation in force after the setting that authorized it was switched off. `mdoc.NewVerifierFromOptions` now takes the trust model's lookup and consults it per verification, honouring `Roots` and `Intermediates` alike, which is what the SD-JWT `x5c` path (`jwt.VerifyCertificate`) has always done. Nothing caught either half, because until now every mdoc test signed under a self-signed IACA that signs document signers directly and travels inside `x5chain` — one level shallower than any real deployment, so the intermediate half of a pinned chain was never load-bearing in a test. A chain verification failure now also names the document signer's subject and issuer and the `x5chain` length, since the bare x509 error cannot tell an issuer whose CA is not pinned at all from one a level deeper. A document signer rejected for its extended key usage likewise now reports the usages it does carry, not only the two mdoc OIDs that are missing, and both rejections identify the certificate by subject and hex serial so it can be looked up at the CA that issued it: a signer issued from a TLS profile beneath the right root needs that profile amended (Yivi's own test issuer carries `clientAuth` alongside `1.0.18013.5.1.2` for exactly that reason), where one carrying an unregistered OID is a reference implementation inventing a usage, and it is the issuing CA that has to act on either
- An mdoc issuer can no longer answer a request for one docType with another. OpenID4VCI's `mso_mdoc` credential format profile makes `doctype` REQUIRED in a credential configuration, and `metadata.CredentialConfiguration` parsed it nowhere — the field did not exist, so the value arrived on the wire and was discarded. Nothing else in the issuance path compared docTypes either: `session.obtainCredential` selects a format parser by `format` alone, so a credential returned under a `credential_configuration_id` advertising `eu.europa.ec.av.1` was stored under whatever docType its MSO carried, and DCQL `doctype_value` matching and the scheme's relying-party authorization then keyed off that — an mDL filed, and presentable, where an age attestation was asked for. `CredentialConfiguration.Doctype` is now parsed beside `vct`, `MdocFormatVerifier.Verify` requires it exactly as `SdJwtVcFormatVerifier` already requires `vct`, and the issued credential's docType is compared against it. This is a different binding from the envelope-versus-MSO one below: that one compares two values the issuer sent in the same credential, this one compares what the issuer *advertised* against what it *signed*. The document signer's extended key usage cannot express it either — one document signer serves every docType an issuer mints, so it says "may sign mdocs" and never "may sign this one". Guarded on the format, since `Doctype` is empty for `dc+sd-jwt`, whose own cross-instance `vct` consistency check lives in `storeCredentials`. An issuer publishing no `doctype` at all is now refused outright rather than accepted with nothing to compare against
- An mdoc missing an element its issuer's own metadata marks `mandatory` is now refused. OpenID4VCI lets a credential configuration mark a claim mandatory and the EUDI age-verification profile uses it — `eu.europa.ec.av.1` marks `age_over_18` mandatory and every other `age_over_NN` optional — and the wallet parsed that field, merged it across VCT and VCI metadata and stored it on the batch without ever checking it. An issuer could therefore advertise `age_over_18` as mandatory and mint a credential without it, and the wallet would store an age-verification attestation that attests no age; a verifier reading the absent boolean out of the disclosed set sees the zero value, which reads as "not old enough" rather than "not there". Keyed on the metadata rather than on the docType on purpose: reading "docType is `eu.europa.ec.av.1`, therefore require `age_over_18`" would be the first docType-specific rule in a package that is deliberately general `mso_mdoc`, and would cover exactly one profile, where taking the issuer at its word also covers PID, mDL and every docType nobody has minted yet. Presence rather than truthiness, since `age_over_18=false` is a meaningful assertion about the holder and not a missing claim; silent for issuers that publish no mandatory claims, since the field defaults to false, so this refuses nothing an issuer did not first promise; and a namespace-less one-component claim path is skipped rather than guessed at, because guessing its namespace wrong would reject a valid credential
- An mdoc element the issuer signed but never declared in its metadata is no longer invisible in the wallet. Nothing rejects such an element — the docType binding above compares docTypes and not element sets, and the document signer's extended key usage is docType-agnostic — so it is stored and disclosable through DCQL, while `addDerivedMdocClaimNames` skipped it (`DerivedMdocClaimName` has a rule for `age_over_NN` and for nothing else) and `claimDisplayName` returned nil. `FlattenClaimValue` appends the attribute either way, so it reached the app as an `Attribute` with a nil `DisplayName`, and whether that renders as a blank row or as nothing at all is the app's decision rather than irmago's — which left present-but-unseen indistinguishable from absent for the person holding the credential. Both resolvers now fall back to the element identifier itself, in the credential list and on the consent screen and activity log alike. Poor text, but honest, and deliberately narrow: only elements nothing else names, so a claim the issuer declared and left untranslated for the current locale keeps its published (possibly empty) name and the app's own label table still governs those. The realistic source is not a hostile issuer but metadata drift — an element added to issuance code and not to `credential_configurations_supported` — and the EUDI reference issuer cannot produce one at all, since it mints only what it declares
- A URL-invoked OpenID4VP session validates the authorization request as thoroughly as one arriving over the Digital Credentials API. The two paths had drifted: `validateDcApiRequest` checked `response_type`, the nonce, `scope`-versus-`dcql_query` and a non-empty query, while the redirect path checked only the nonce and left the rest to fail — or not fail — further down. A verifier could send `response_type=code` over a URL and still be answered with a `vp_token`, or send both `scope` and `dcql_query`, which OpenID4VP § 5.1 forbids outright ("but not both"). Everything common to both transports now lives in one place, and a malformed `dcql_query` is refused by name rather than surfacing later as an empty disclosure plan.
- The `exp`, `nbf` and `iat` claims of a signed authorization request are enforced. `AuthorizationRequest` implements the JWT parser's claims interface, and every time accessor returned nil, so all three were carried on the wire and then ignored: a request object never went stale, and one dated in the future was accepted as readily as a current one. Each accessor now reports the claim it has and leaves nil only where the request genuinely carries no value; two minutes of leeway absorbs ordinary clock drift between a wallet and a verifier, which is not the same thing as a request being stale by a margin anyone would notice. The `aud` claim is parsed but deliberately **not** validated. A check against § 5.8's static-discovery value (`https://self-issued.me/v2`) was written and then removed: it refused the veramo reference verifier, which puts its own `client_id` in `aud` (`decentralized_identifier:did:jwk:...`) rather than any wallet identifier, so in practice the field says who *sent* a request as often as who it is for. § 5.8 tells a verifier what to put there and places no validation duty on the wallet, and this wallet publishes no issuer identifier of its own to recognise the conformant form by. Worth not confusing this claim with the two audiences that are security properties: what binds a presentation to one verifier is the client identifier, carried as the `aud` of SD-JWT VC's key binding JWT and as the first element of an mdoc's session transcript. The request object's `aud` participates in neither, which is why an mdoc presented to the wrong verifier fails as an invalid device signature and never mentions an audience. Should this wallet ever publish wallet metadata, § 5.8's dynamic-discovery branch applies instead and the expected value becomes that issuer identifier.
- A request carrying both `response_uri` and `redirect_uri` is refused. The two name different places to send the answer, so a request with both leaves the destination to whichever the wallet happens to read first — and the rule was already written on the `AuthorizationRequest` field ("when `response_uri` is present, the `redirect_uri` must not be present") without anything enforcing it. Relatedly, `direct_post` and `direct_post.jwt` now require a `response_uri` up front; previously such a request still failed, but only later and as an unreadable transport error, a POST to the empty string reported as an unsupported protocol scheme.
- The `client_id` carried in a URL-invoked session's link is compared against the one in the signed request object it points at, as RFC 9101 § 5.2.3 requires. The wallet read only `request_uri` from the link and took every value from the signed request, which is the safe direction — nothing ever acted on the unauthenticated copy — but it also meant a link whose `client_id` disagreed with the request it referenced passed unnoticed. A link that omits `client_id` is still accepted, since the value is useful only for this comparison.
- An `IssuerSignedItem` whose `random` salt is shorter than the 16 bytes ISO/IEC 18013-5 requires is refused when a credential is received, not only when this package mints one. `Issue` already enforced the floor on what it produces, which says nothing about a credential produced elsewhere: a trust anchor attests to who an issuer is, not to whether it implements 18013-5 correctly. The check protects the holder rather than the verifier, which is why it sits on the receive path. The MSO commits to a digest for every element whether or not that element's item travels, so for a one-bit value such as `age_over_NN` the salt is the only thing between an undisclosed element and a verifier that brute-forces it -- with a short salt that digest becomes a lookup instead of a commitment. Refused before the digest comparison, so a defective credential is reported as defective rather than as a digest mismatch.
- A document signer certificate carrying ISO/IEC 23220-4's `1.0.23220.4.1.2` extended key usage is accepted alongside ISO/IEC 18013-5's `1.0.18013.5.1.2`. Only the latter was recognised, which is the mDL-specific usage: 23220-4 profiles mdocs that are not mobile driving licences, exactly what `eu.europa.ec.av.1` is, so a conformant age-verification issuer following it would have had every credential refused. The AV Blueprint specifies no extended key usage of its own and defers to both standards, so both are honoured; a certificate that enumerates its usages and includes neither is still refused, since chaining to a trusted anchor is not on its own evidence of being authorized to sign an MSO.
- For the `x509_san_dns` client identifier scheme, the host a response is sent to must match the client identifier. OpenID4VP § 5.10 allows a freely chosen response location only when the wallet can establish trust in the client identifier by some other means, such as a list of trusted client identifiers; otherwise the FQDN must match. This wallet authenticates the client identifier against the certificate alone, which binds *who* is asking but says nothing about *where* the answer goes, so a certificate valid for one host could previously direct a credential to any other. `x509_hash` is not constrained — it names a certificate rather than a host — and neither is the Digital Credentials API, which returns the response through the platform instead of transmitting it.
- The credential list and the activity log no longer report every credential's issuer as unverified. `TrustedParty.Verified` was a hardcoded `false` at each of the three places a stored credential's issuer is built, which said the opposite of what is true of all of them: `CredentialFormatParser.ParseAndVerify` returns an error rather than a credential when the issuer's signature or its chain to a trust anchor does not hold, so a stored batch is by construction one whose issuer was authenticated. The outcome is now persisted as `CredentialBatch.IssuerVerified` rather than re-derived, for the same reason the log's `RequestorVerified` is: re-deriving it would walk the chain and fetch CRLs on every list call, and would answer "is this issuer trusted now" rather than "was it trusted at issuance" — two claims that part company as soon as a document signer expires or is revoked. Batches written by earlier versions read back unverified. The issuer built from OpenID4VCI metadata stays unverified deliberately: that document is fetched over TLS and unsigned, so nothing binds its name and logo to the document signer the credentials are checked against.
- `did:key` DIDs that carry the verification method fragment (`did:key:z…#z…`) now resolve. That is how the did:key spec references the key inside the DID document, so any DID URL an issuer or verifier hands us in that form previously failed to resolve: the fragment was fed to the base58 decoder. A fragment naming a different key than the DID is rejected. `did:key` resolution also now requires the `did:key:` prefix and a base58-btc (`z`) multibase value, the only encoding the spec's creation algorithm defines for the method-specific identifier; a bare multibase value or a base64url (`u`) one is no longer accepted ([#687](https://github.com/privacybydesign/irmago/issues/687)).
- A credential whose `cnf.kid` comes back from the issuer with the verification method fragment added to, or dropped from, the DID URL the proof sent is now matched to its holder binding key instead of failing issuance with "no matching holder binding key found". An exact DID URL still wins over a fragmentless match.
- Creating a `did:key` (or a `Multikey` verification method) from an ECDSA public key with no curve set panicked with a nil pointer dereference, and from a malformed Ed25519 key silently produced a DID no resolver can decode. Both are now rejected.
- A JWT signed by a party whose `did:jwk` orders its encoded JWK members differently than irmago does can now be verified. Resolving the DID re-encoded the parsed key, and that re-encoding sorts the JWK members, so for any DID minted by an implementation that does not sort them the derived DID document carried a different `id` and verification method `id` than the DID being resolved, and JWT verification failed with "failed to find matching verification method". The did:jwk spec puts no ordering requirement on the encoded JWK, so the document is now built from the DID exactly as given ([#688](https://github.com/privacybydesign/irmago/issues/688)).
- The DID document derived from a `did:jwk` now lists the verification relationships the did:jwk spec prescribes. A JWK without a `use` member produced a document with no verification relationships at all, where the spec's template lists all five and only a `use` member narrows that set down, and `use: "sig"` produced only `authentication` and `assertionMethod` instead of also `capabilityInvocation` and `capabilityDelegation` ([#688](https://github.com/privacybydesign/irmago/issues/688)).
- `did:jwk` resolution rejects a DID that encodes private or symmetric key material. The spec is explicit that a JWK for a private key must never be used and must be rejected by all implementations; the key was previously handed to callers as if it were a resolved public key ([#688](https://github.com/privacybydesign/irmago/issues/688)).
- `did:jwk` resolution rejects a DID URL carrying a fragment other than `#0`. A did:jwk document only ever holds the one verification method, so any other fragment identifies nothing, but it used to be stripped and the DID resolved anyway ([#688](https://github.com/privacybydesign/irmago/issues/688)).
- **Security:** a verifier can no longer escape the authorization carried in its certificate by naming itself in the request. The certificate's authorized attribute sets were checked in an `else if` after the branch that reads `client_metadata.client_name`, so the two shared one chain: any request supplying a `client_name` took the first branch and the certificate's authorization was never read, accepting every query. Since the verifier signs the request it supplies that field itself, this let any verifier holding a trusted Yivi certificate widen its own authorization at will. What a verifier may ask for and how it chooses to display itself are now decided independently, and the check runs before the display logic. A certificate carrying no scheme data still skips the check, since it registers no attribute sets to check against — third-party certificates remain authorized for all attributes, as before.
- **Interop:** an mdoc presented over an encrypted response no longer signs a session transcript that says the response is unencrypted. OpenID4VP Annex B.2.6.1 puts the SHA-256 JWK thumbprint of the verifier's response encryption key in the third slot of the handover the transcript hashes; the wallet hardcoded CBOR null there while `direct_post.jwt`/`dc_api.jwt` responses were already being JWE-encrypted, so against any verifier that encrypts, `deviceAuth` was computed over a handover the verifier never reconstructs. The response is transmitted and decrypted fine and the device signature simply fails, with nothing on either side naming the cause. The key is now chosen before disclosure rather than while building the response — the signature is made first, so the choice cannot come later — and the response is encrypted to exactly the key the transcript commits to, rather than to whichever published key happens to work first.
- **Interop:** an mdoc credential is accepted whatever container the issuer returns it in. OpenID4VCI's `mso_mdoc` profile specifies the base64url-encoded CBOR of an `IssuerSigned` structure, a Document (`docType` + `issuerSigned`) is the natural shape when the docType must travel with it, and the EUDI reference issuer sends a whole `DeviceResponse` envelope. Only the Document was decoded, so the other two produced a zero-valued struct and failed as `empty COSE_Sign1` — a decode mismatch reported as though the issuer's signature were malformed, which made issuance from the reference issuer impossible. All three are now read, matching `decodeCoseSign1`'s existing permissiveness: the container is not what anything is trusted on, since the MSO's signature and its docType are checked afterwards either way. For the bare `IssuerSigned` case, where no envelope docType exists to bind, it is taken from the signed MSO via the new `mdoc.DocTypeFromIssuerAuth`.
- The test/demo `mdoc.Issuer` no longer stamps attestations with a per-second wallclock. Proof-of-age attestations are single-use and issued in batches precisely so a holder cannot be followed between relying parties, and a `validityInfo` timestamped to the second undoes that on its own: every attestation in a batch carries a distinct `validUntil`, which correlates exactly what the batch exists to hide. The AV profile (Annex A) has the provider "set timestamps in the ValidityInfo structure with a precision that limits the linkability information, following the ISO/IEC 18013-5 recommendation by setting the hh, mm and ss information to the same value on each Proof of Age Attestation"; the EU reference issuer does the same for batch credentials. `signed`, `validFrom` and `validUntil` are now coarsened to midnight UTC, which also keeps `validFrom` in the past for a verifier whose clock trails the issuer's.
- mDoc attribute display names now resolve when the issuer publishes a claim path without its namespace. An mdoc claim path is `[namespace, elementIdentifier]`, and `claimDisplayName` compared stored metadata paths against the requested namespace and element, so a one-component `["age_over_18"]` matched nothing and the attribute rendered with no label at all — while the credential's own name still resolved, no error was raised and nothing was logged, which reads in the app as a wallet display bug rather than as issuer metadata missing a namespace. `convertCredentialMetadata` stores whatever the issuer published verbatim, and the EU Age Verification profile specifies no display metadata at all, so nothing obliges an issuer to use the two-component form. A bare `[elementIdentifier]` path is now accepted, but only after an exact match has been ruled out across every claim, so a fully qualified path always wins; the fallback logs a warning naming the path the issuer should have published, since the fix belongs in the issuer's metadata. Being a read-time fallback, this also repairs credentials already stored in a wallet.
- **Security:** an mDoc's `docType` is now bound to the signed one. `MDoc.docType` sits in the document map beside `issuerSigned` and is covered by no digest and no signature; `MobileSecurityObject.docType` is inside the MSO the Document Signer certificate signs. The two were never compared, and the value the verifier reported was taken from the unsigned envelope, so re-labelling that one field left all three verification entry points returning valid while reporting the attacker's `docType`. That value is not inert: the mdoc format parser stores it as the credential's `VerifiableCredentialType`, which is what DCQL `doctype_value` matching and the scheme's relying-party authorization then key off — so an age-verification credential could be filed and presented as a PID. A mismatch is now rejected, `VerificationResult.DocType` carries the signed value, and it is left empty on every failure path rather than echoing an unauthenticated string. `VerifyWithDeviceAuth` also rejects a caller-supplied `docType` that differs from the signed one, which previously surfaced only as an opaque `deviceAuth signature invalid`.
- **Security:** a verifier can no longer crash the wallet with a crafted DCQL query. `mdoc_dcql`'s claim-value comparison used Go's `==` on two `any` values decoded from untrusted input — the claim value from the credential's cached claims, the expected value from the authorization request. `==` panics when both hold the same uncomparable dynamic type, so an array-valued claim tested against an array in a `values` constraint died with `comparing uncomparable type []interface {}`. It was reached while rendering the permission screen, before the user was asked anything. The comparison is now structural and never panics. It also matches numbers across decoders (JSON yields `float64` for every number, CBOR yields `uint64`/`int64`), which a bare `==` never did, so a `values` constraint on an integer claim silently never matched.
- **Interop:** mDoc CBOR now matches the ISO 18013-5 wire format at four positions where a Go type was substituting its own encoding. `issuerAuth` and `deviceSignature` are the bare `COSE_Sign1` array the standard specifies, rather than a byte string wrapping it (a `[]byte` field) or the tag-18 `COSE_Sign1_Tagged` form (go-cose's `Sign1Message`); each `IssuerSignedItemBytes` is the `#6.24(bstr)` value itself, rather than the map `{"EncodedItem": <bstr>}` that fxamacker/cbor produced for the one-field `Tag24Item` struct — a Go field name on the wire, with the tag-24 value buried a byte string deeper; and `deviceSigned.nameSpaces` is likewise a bare tag-24 value. Each of these round-tripped against this codebase and nothing else, which is why the existing tests passed: both sides simply agreed on the wrong shape. Digests and signatures are computed over the same bytes as before, so no credential or signature changes — only the envelope. Reading stays deliberately more permissive than writing: `decodeCoseSign1` accepts both COSE serializations, since the tag is outside `Sig_structure` and implementations disagree about it. New tests decode a real `DeviceResponse` generically, into `any` rather than this package's own structs, and assert the shape at each position.
- mDoc issuance no longer fails when holder binding resolves to a DID. A stored holder binding key carries a thumbprint *or* a DID URL and never both, and it gets the DID whenever the credential configuration's binding method is `did:key` or `did:jwk`. The mdoc parser can only compute a thumbprint from the COSE key in the MSO, so against any DID-binding issuer the match found nothing and issuance aborted with `no matching holder binding key found` — after the credential had already been issued. `ParsedCredential` now carries the holder binding public key, and the matcher derives every identifier form the wallet could have stored from it, the same way `JwtProofBuilder` does; a test pins that the derived DID URLs are byte-identical to the ones the proof builder writes, so the two cannot drift apart silently. This replaces `ParsedCredential.HolderBindingKeyDidUrl`, which no code ever populated.
- An mDoc whose MSO embeds an over-wide device key coordinate no longer takes the wallet process down. The COSE `-2`/`-3` parameters were copied into a fixed 32-byte buffer with `big.Int.FillBytes`, which panics rather than erroring when the value does not fit, and only `crv` and on-curve were checked beforehand — so a 33-byte coordinate crashed instead of failing the one credential. Both call sites sit after the COSE_Sign1 and IACA chain checks, so this needed an MSO actually signed by a trusted Document Signer rather than an unauthenticated attacker, but the contract stated for this call is to leave the device key nil on failure, and a panic is not that. Coordinate width is now rejected up front.
- A stored mDoc batch's `Format` is taken from the credential that was parsed and verified, not from the issuer metadata's credential configuration. The configuration was read with an unchecked map index, so an absent `credential_configuration_id` yielded a zero-valued configuration and the batch was stored with an empty format — which every later format-keyed read misses, including `GetBatchesByDocType` and the DCQL handlers' dispatch on format.
- Presenting an mDoc no longer burns a single-use instance on a disclosure that then fails. `mdoc_dcql` marked the instance used before decoding the batch's cached claims for the log entry, which is fallible, so a failure there consumed a use on a presentation that returned an error and never reached the verifier. Everything fallible for a selection now happens before the instance is marked, as in `eudi_sdjwt_dcql`.
- **Security:** an mDoc's Document Signer certificate is now checked for the extended key usage that authorizes it to sign mdocs (`1.0.18013.5.1.2`, ISO 18013-5 Annex B.1.2). Previously the chain walk passed `x509.ExtKeyUsageAny` and nothing else looked, so *any* certificate chaining to a trusted IACA root was accepted as a document signer — including one legitimately issued for an unrelated role beneath the same root. That is not hypothetical for Yivi's own trust model, which has a relying-party branch alongside the attestation-provider branch. A certificate that enumerates its permitted usages and omits this one is rejected; a certificate with no extended key usage extension is still accepted, since RFC 5280 § 4.2.1.12 defines that as "not restricted as to purpose". `x509.VerifyOptions.KeyUsages` cannot express the OID — `crypto/x509`'s `ExtKeyUsage` enum has no member for it — so the chain walk keeps `ExtKeyUsageAny` purely to stop Go defaulting to `ExtKeyUsageServerAuth`, and the usage is checked separately. `mdoc.Issuer` now stamps the usage on the DS certificates it generates, which it should have been doing anyway.
- An `mso_mdoc` credential configuration is no longer rejected for advertising its signing algorithm the way OpenID4VCI requires. `credential_signing_alg_values_supported` is REQUIRED and non-empty, but its element type is format-specific: COSE algorithm identifiers as integers (`-7` for ES256) for `mso_mdoc`, JWS algorithm names as strings (`"ES256"`) for `dc+sd-jwt`. Every value was read as a string, so an mdoc configuration looked as though it advertised no algorithm at all and `ValidateSupportedFeatures` refused the issuance before the first network call — including for the EUDI reference issuer, whose every mdoc configuration advertises exactly `[-7]`. COSE identifiers are now validated for `mso_mdoc` against the one algorithm `eudi/credentials/mdoc` signs and verifies with, so an issuer offering only e.g. `-8` (EdDSA) is still rejected, but now with a message naming what was advertised — and rejected up front rather than after a full token and credential request, at an opaque `MSO signature invalid`. The message distinguishes the two ways an offer can miss: advertising an algorithm ISO 18013-5 permits for the MSO (`-7` ES256, `-8` EdDSA, `-35` ES384, `-36` ES512) that this wallet has yet to implement, or advertising nothing 18013-5 permits at all, such as `-257` (RS256) or a JWS name in place of an identifier. An absent or empty array remains accepted for both formats. The EU Age Verification Blueprint does not specify this metadata — its Annex A marks AP metadata "TBD" — while its crypto suite mandates P-256 with ES256 and SHA-256, so ES256 is the only identifier the AV profile needs.
- Presenting an mDoc over OpenID4VP no longer fails relying-party authorization. The scheme-level query check read the requested credential type only from `vct_values` and treated every string component of a claim path as an attribute name; `mso_mdoc` names its type with `doctype_value` and its claim paths are `[namespace, elementIdentifier]`, so every mdoc query was rejected — first as "missing vct_values", and had that been supplied, for requesting the namespace as an unregistered attribute. `scheme.CredentialQueryInfo` now carries `DocTypeValue` alongside `VctValues` and exposes both through `CredentialTypes()`, and the attribute names come from a new format-aware `dcql.CredentialQuery.AuthorizationAttributeNames()` that contributes only the `elementIdentifier` for mdoc while leaving every other format's behaviour unchanged. A query naming no credential type at all is still refused. This only ever affected verifiers presenting a Yivi-issued certificate without `client_metadata.client_name` — the DID client-id path deliberately skips this check and a non-Yivi certificate never reaches it — which is the production trust model, so the failure would not have shown up against a development verifier. That `client_name` exemption was itself an authorization bypass, closed separately in this release (see the entry under Fixed on a verifier naming itself in the request), so authorization now runs for every Yivi-issued certificate regardless of how the verifier names itself.
- A relying party whose authorized credential identifier has fewer dot-separated parts than the identifier a verifier requests no longer panics the wallet while matching them (the authorized identifier was indexed by the requested one's position, and read past its end). Such a pairing was already a non-match, so this is a rejection rather than a policy change; a dotted mdoc docType like `eu.europa.ec.av.1`, five parts against a scheme's usual three, makes it ordinary rather than exotic.
- The activity log no longer records a certificate-authenticated verifier as unverified. `TrustedParty.Verified` was set on the permission screen but never stored, so a disclosure entry could name the verifier by its certificate serial — an id the wallet assigns only once a trusted end-entity certificate has authenticated the request — while reporting `verified: false` in the same object, contradicting the screen the user approved. The flag is now persisted per entry, mirroring the per-credential `IssuerVerified` that already was. Entries written by earlier versions read back unverified, which is what they did before.
- The credential list now labels an mDoc's attributes. `GetCredentialMetadataList` resolved display names by exact claim-path match, while an mdoc value is reached at `[namespace, elementIdentifier]` and OpenID4VCI's `mso_mdoc` profile specifies no display metadata at all — so an issuer publishing the bare element identifier, which real ones do, matched nothing and every row rendered unlabelled. The same credential's disclosure screen labelled it correctly, since `mdoc_dcql` already applied that fallback, so the two views disagreed about the same claim. `ResolveBatchDisplay` now indexes a one-component path under the two-component path the value lives at, for the namespaces the credential actually carries; a correctly published two-component path still wins, and SD-JWT paths are left alone. Issuer-declared claim order carries over with the label, so the list stops falling back to alphabetical.
- mDoc permission screens and disclosure logs now show the issuer name, credential logo and attribute display names. `mdoc_dcql` reads batches through `GetBatchesByDocType` and `GetBatchByHash`, neither of which eager-loaded the issuer display entries or the credential metadata's claims, so the display metadata came back empty while the SD-JWT handler — which reads through the fully-preloaded `GetCredentialBatchList` — looked correct. All four batch lookups now share one preload set, since a missing preload does not fail but silently renders blank.
- `common.SaveFile` wrote its temporary file into the process working directory instead of the destination's directory on Windows, then renamed it into place. It located the directory with `path.Dir`, which only understands `/`, while the path it is given has already been converted to OS separators — so on Windows it found no separator and returned `"."`. The rename then crossed volumes whenever the destination was on another drive, which Windows refuses, failing the write and orphaning the temp file in the working directory. Affects scheme signing (`pk.pem`, `index`) and the scheme file copies made during download.
- An SD-JWT VC that omits the OPTIONAL `iss` or `sub` claim is accepted instead of failing with "missing iss field". Both are optional per draft-ietf-oauth-sd-jwt-vc — the issuer may be conveyed by the `x5c` end-entity certificate instead — and an absent claim is now preserved as absent rather than stored as an empty string.
- An issuer-signed JWT payload no longer writes absent optional claims (`iss`, `sub`, `iat`, `exp`) as JSON `null`, which produced a JWT that no compliant parser accepts.
- `ES256K` is no longer skipped when choosing the OpenID4VCI proof signing algorithm. Metadata validation and proof building now share one allow-list (`ES256`, `ES256K`, `PS256`, `RS256`), so they can no longer disagree about which algorithm a configuration supports.
- The developer-mode `did:web` fallback from HTTPS to plain HTTP now only triggers on a 404. A 5xx, a TLS failure or an unreadable document used to trigger it too, silently downgrading signing-key resolution to an unauthenticated channel.
- A key provider that cannot resolve a signature's key now declines and lets the remaining providers try, instead of failing the whole verification: a `kid` alongside a non-DID `iss`, a DID document without the named verification method, and a missing `alg` header no longer abort before the other providers run.

### Internal
- `yivi/cli/eudicli` went from six programs to two, and its `internal/` tree is gone. `mdoc-demo` (in-process issue → disclose → verify) and `mdoc-e2e` (the same over the real protocols) are removed: what they demonstrated is asserted by the unit tests in `eudi/credentials/mdoc` and the mdoc groups of `TestSessionHandler`, and what they added over those was narration. `mdoc-violations` is removed too, and all **62** of its protocol-violation scenarios are now subtests in `internal/sessiontest`, each sitting with the flow it subverts — request-object, DCQL, certificate and response-posting refusals beside the disclosure they attack, issuance refusals beside the issuance — with the minting rig shared in `helper_mdoc_request_variants_test.go`. That rig is what makes a refusal attributable: the container signs a genuine request object, exactly one thing about it is changed, and the result is re-signed with the verifier's own key, so a control subtest asserting that a re-signed *unmodified* request is still accepted is what keeps every refusal meaningful. Porting them was worth more than the file count suggests: a report is read only when someone runs it, and the CLI's summary could not tell a refusal apart from a run that broke before reaching the violation — ten of the 62 were passing that way on its last run, their "refusals" being the issuer answering HTTP 500 or an offer arriving without a usable transaction code. `mint-session`, which started a real session and printed the `adb` commands to drive a physical phone through it, is removed on the same reasoning: the flows it drove are covered by those same sessiontest groups, and the issuer patch it depended on is documented in `testdata/eudi-pid-issuer-py/patches/README.md`. What stays in `eudicli` is what a test cannot answer: `mdoc-decode` and `vptoken-decode`, for reading bytes by hand. Its former `internal/mdocdecode` package moved into `mdoc-decode`, its only remaining caller.
- `StartTestSessionAtEudiVerifier` now checks the response status. It never did, so whether a rejected session request surfaced as an error depended on the shape of the verifier's error body: a rejected claim path answers with a numeric `status` member (which fails to unmarshal into `map[string]string`, so an error was returned) while a missing nonce answers `{"error":"MissingNonce"}` (which parses cleanly, so the caller was handed a session with an empty transaction id and no error at all). Found by porting the violation scenario for a nonce-less session request, which passed while proving nothing.
- The mdoc display path is now covered in two locales: `TestOpenID4VP_MdocAgeVerification` asserts that the credential name, the claim label and the issuer name each follow the wallet's UI locale, that a regional locale falls back to its base language (`nl-BE` → `nl`), that an unpublished one falls back to English rather than blanking the field, and that one credential's text never mixes languages. Worth pinning on the mdoc path specifically even though `clientmodels.Resolve` is tested on its own, because the handler resolves those three strings through three different helpers — `credentialDisplayName`, `claimDisplayName` and `issuerTrustedParty` — and one that forgot to pass the locale would still return correct English and pass every single-locale test in the file. The metadata is synthetic by necessity: the EUDI reference issuer advertises exactly one locale (all 577 display entries in its metadata are `en`), so no integration test against that container can prove translation.
- **Breaking (internal API):** `scheme.CredentialQueryInfo.ClaimPaths` is renamed to `AttributeNames`. The field holds the attribute identifiers a DCQL query requests, matched against `AuthorizedAttributeSet.Attributes` — never claim paths, since projecting paths into attribute names is format-specific and now happens in `dcql.CredentialQuery.AuthorizationAttributeNames`. The old name invited exactly the mistake that broke mdoc authorization.
- The OpenID4VP session log prints the response binding next to the selections it applies to, as one `disclosure:` entry. The selections were logged when the user answered the permission request, which is before the transport-bound fields are filled in, so `response_uri` read empty and the response encryption key thumbprint read null even for a `direct_post.jwt` session that had both — the first two values anyone checks when an mdoc's `deviceAuth` fails to verify.
- **Breaking (internal API):** removed `db.CredentialStore.GetBatchesByVCT` (now `db.SdJwtVcStore`), which had no callers. It matched on `verifiable_credential_type` alone with no format guard — harmless today, since mso_mdoc has its own table, store and `db.MdocStore.GetBatchesByDocType` accessor, but an unused, unguarded lookup only waits for its next caller. Look batches up by format-specific accessor.
- **Breaking (internal API):** removed `client.Client.EudiStorageForTesting`, which had no callers. It handed a test in another package the wallet's EUDI storage directly, to seed states an issuer will not produce and to read back what issuance wrote. Every caller went when the `internal/sessiontest` mdoc tests were changed to drive the wallet only through the public `client.Client` interface: the assertions that needed it were either re-expressed against that interface — per-instance device keys are now proven by two presentations carrying different device keys, which is what colluding relying parties can actually compare — or moved to `mdoc_dcql` unit level, for the expired and exhausted-batch cases. Keeping the accessor afterwards would leave an unused way to do the thing that change existed to stop.
- Removed `dcql.CredentialQuery.ClaimPaths`, an alias for `AllClaimPaths` with no callers. It and `VctValues` were documented as implementing a `scheme.ValidatableCredentialQuery` interface that no longer exists; `VctValues` is still used and keeps a doc comment describing what it actually returns.
- **Breaking (internal API):** `KidKeyProvider` and `NewKidKeyProvider` are renamed to `DidKeyProvider` and `NewDidKeyProvider`, matching what they resolve now that OAuth discovery handles `kid` for non-DID issuers.
- **Breaking (internal API):** `sdjwt.RegisteredClaims.Issuer`/`Subject` and `models.CredentialBatch.IssuerURL`/`CredentialIssuer` are `*string`, because all four are optional; `issuer_url` and `credential_issuer` are no longer required by the credential batch's validation.
- Tests for the OAuth-discovery key provider (including the algorithm allow-list and the no-network decline paths), the narrowed `did:web` HTTP fallback, optional `iss`/`sub` handling, and the status-list key-provider chain.
- Add prototype mDoc (ISO 18013-5) implementation for the EU Age Verification Blueprint (`eu.europa.ec.av.1`) under `eudi/credentials/mdoc`, covering issuer/holder/verifier flows, two-level IACA→DS certificate chain verification, `deviceKeyInfo`/`deviceAuth` device binding, selective disclosure, and an OpenID4VP-only presentation wire format (DCQL request, vp_token, direct_post form body with state). Not yet wired into any production issuance/verification path.

## [1.3.1] - 2026-09-01
### Added
- The Ver.iD root CAs are pinned as EUDI trust anchors, in both the issuer and the verifier trust model since the same root signs both kinds of certificates. The production root (`CN=Ver.iD Root CA`) is always trusted; the development root (`CN=Ver.iD Dev Root CA`) is only trusted in developer mode, alongside the Yivi staging anchors
- `client.GetCredentials` now also surfaces the credentials the wallet has stored but cannot render, as a new `clientmodels.ProblematicCredential` list returned alongside the normal credentials. A stored credential whose metadata will not resolve — an SD-JWT-over-IRMA credential whose type was dropped from its scheme, or one that cannot be hashed — is isolated as a `ProblematicCredential` instead of failing the whole conversion, so a single corrupt credential can no longer blank the entire overview. Each entry carries the storage hash of every format it exists in (`CredentialInstanceIds`), a `Reason`, and a best-effort `CredentialId`, so a credential the wallet cannot display can still be selected and deleted through `RemoveCredentialsByHash`. Both lists come from one pass, so they are a consistent snapshot; the error return is now reserved for a total EUDI store read failure, and even then the IRMA credentials that did load are still returned.
- A Status List Token signed with a key published inline in the issuer's OAuth 2.0 / OpenID Connect discovery metadata, in a non-standard `jwks` member instead of behind `jwks_uri`, can now be verified. `jwks_uri` stays authoritative when present; the inline set is consulted only when it is absent, and a `kid` neither source publishes is still an error rather than a silent decline.

### Changed
- Upgraded `github.com/lestrrat-go/jwx` from v3 to v4 ([#705](https://github.com/privacybydesign/irmago/issues/705)). jwx v4 uses the `encoding/json/v2` standard library package, which is one of the reasons irmago now needs Go 1.27; on Go 1.26 that package only exists behind `GOEXPERIMENT=jsonv2`. JWK Sets received from remote parties are still rejected in full when any entry is unparseable, matching the v3 behavior, via `jwk.WithStrictKeySetParsing` (jwx v4 by default keeps such entries as placeholder keys): verifier metadata, issuer metadata, and both the inline `jwks` member and the `jwks_uri` of authorization server metadata. v4 also removed `jwk.Fetch`, which capped JWKS response bodies at 10 MB; the `jwks_uri` fetch that used it now applies its own 1 MiB cap, matching the other remote-document fetches in `eudi/`. secp256k1 moved out of jwx into the `github.com/jwx-go/es256k/v4` companion module, so the `jwx_es256k` build tag now pulls that module in; a build without the tag no longer resolves the `ES256K` name at all, where jwx v3 resolved it either way. The pinned version is v4.4.0, which registers the post-quantum `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` and verifies them against Go 1.27's `crypto/mldsa`. They are not on the accepted list: this build could verify such a signature, but no OpenID4VC or EUDI profile specifies post-quantum issuer signatures yet, so accepting them would widen what irmago trusts ahead of any issuer using them. Every path that reads the allow-list refuses them, as it does the symmetric algorithms: the JWT key providers, OpenID4VCI metadata validation and SD-JWT VC verification.
- Raise the minimum Go version to 1.27; the `toolchain` directive pins `go1.27.0`
- Apply the `go fix` modernizations the Go 1.27 toolchain adds: struct literals name promoted fields directly instead of naming the embedded struct, `errors.As` into a declared variable becomes `errors.AsType`, backwards index loops become `slices.Backward`, an `int64` guarded by `atomic.AddInt64`/`atomic.LoadInt64` becomes an `atomic.Int64`, and one `strings.SplitN(s, sep, 2)[0]` becomes `strings.Cut`. The `go fix -diff` status check runs the modernizers of the pinned toolchain, so it reports files a change did not touch unless these land together with the bump

### Internal
- Storage regression snapshot for v1.3.0 (`testdata/storage_regression/v1.3.0/`), verified by `TestClientStorageRegressionV1_3_0`. This is the regeneration v1.3.0 called for: it is the first snapshot whose activity logs store text already resolved to a locale, rather than the translation maps the v1.0.0 and v1.1.1 snapshots hold, and the first whose OpenID4VCI issuance logs record the issued JWT's `vct` as the credential id instead of a placeholder. The older snapshots stay as they are, so the legacy translation-map decode path keeps its regression coverage.
- The regression fixture generator now also issues a status-list credential and revokes it, so the snapshot carries Token Status List state at rest — instances with a `status.status_list` reference and the INVALID `LastKnownStatus` the revocation left behind — which no earlier snapshot has. `TestClientStorageRegressionV1_3_0` asserts that a reloaded client reports the credential as revoked and revocation-supporting while a credential without a status reference reports neither. Both flags come from stored status with no network access, so the assertions do not depend on the status-list agent still serving that list and index.

### Fixed
- Deleting an EUDI credential through `RemoveCredentialsByHash` is no longer blocked when its removal log cannot be written. Reading the credential's metadata to enrich the log, and creating the log itself, are now best-effort: a corrupt credential — exactly the case that makes deletion necessary — could make that metadata read fail, which previously aborted the whole deletion with `failed to read eudi credentials for removal log`. A failure now logs a warning and the deletion proceeds.
- An OpenID4VCI issuer that puts a credential's `display` and `claims` directly on the credential configuration — the widely deployed pre-1.0 layout — is now understood. `CredentialConfiguration` unmarshalling synthesizes the v1.0 `credential_metadata` object (§12.2.4) from those top-level fields when it is absent, so such an issuer's credentials display and store with a name and attributes instead of arriving nameless. A present `credential_metadata` stays authoritative and the top-level fields are ignored, and a malformed legacy `display`/`claims` block is ignored too — it used to be an unknown field the parser skipped, and it must not start rejecting a document that parsed before.
- A credential whose configuration carries no resolvable display metadata is no longer silently dropped from the OpenID4VCI permission screen while still being fetched and stored. It is now offered — and later rendered — with a fallback name taken from its credential id (the SD-JWT `vct`) and no attributes, rather than fetched invisibly and left nameless in the wallet.
- `irma.HTTPTransport` now honours the `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY` environment variables, so irmago can run where outgoing traffic must pass through a proxy; it was the only outbound transport in irmago that ignored them. Operators with a system-wide proxy can keep internal traffic (requestor callbacks, keyshare and revocation servers) off it with `NO_PROXY`; loopback addresses are never proxied ([#423](https://github.com/privacybydesign/irmago/issues/423))

## [1.3.0] - 2026-08-12
### Added
- `TrustModel.RemoveCertificate` and `CertificateManager.RemoveCertificate`: remove an installed EUDI certificate chain by the hex-encoded signature (thumbprint) of its leaf certificate, the inverse of `InstallCertificate`. Enables the irmamobile debug certificate-management screen to delete certificates it installed.
- Locale-aware client: `client.New` takes an initial UI locale and `Client.SetLocale` changes it at runtime. All app-facing text resolves inside irmago through a fixed fallback chain (exact locale → base language → English → any); text of one object never mixes languages, while fields that are not displayed text — logos and issue URLs — fall back across languages independently, so they survive a locale that does not translate them.
- Background logo backfill on startup and locale change: fetches logos missing for the current locale and signals `ClientHandler.CredentialsChanged()` when a sweep actually caches something. A single worker runs the sweeps, so they never overlap and a burst of language changes collapses into one sweep for the language the user landed on; `Client.Close` cancels a running sweep, aborting any download in flight, and waits for it to unwind. Listing calls never block on the network.
- An OpenID4VCI credential offer without a `grants` member is now accepted: the grant type is taken from the authorization server's `grant_types_supported` metadata, as OID4VCI v1.0 § 4.1.1 requires for an absent or empty `grants`. An omitted `grant_types_supported` counts as `["authorization_code", "implicit"]` per RFC 8414 § 2. Only the authorization code grant can be derived this way, because the pre-authorized code flow needs a `pre-authorized_code` and only the offer can supply one, so such an offer still fails when the authorization server does not support `authorization_code`. An offer that does name grant types, but only ones the wallet does not implement, keeps failing as before.
- `client.ClientHandler`: the wallet's own app-facing callback interface, which `client.New` now takes in place of `irmaclient.ClientHandler`. It carries only what the app acts on — `CredentialsChanged`, `ReportError`, and the enrollment and change-pin results — replacing `UpdateAttributes` and `Revoked(cred)` with the single `CredentialsChanged` and dropping `UpdateConfiguration` (irma_configuration internals the app cannot use). `client.Client` adapts it to the callback surface `IrmaClient` expects internally.
- `ClientHandler.CredentialsChanged()`: one signal for "the credentials you are showing are out of date". It now also fires when a credential's revocation status changes, for both credential technologies — an idemix credential whose issuer revoked it, discovered while the client updates its non-revocation witness, and an SD-JWT VC whose Token Status List entry moved, discovered by the background sweep or a UI-initiated `Client.RefreshStatuses`. Previously an SD-JWT VC revocation never reached the app at all — the sweep wrote the new status to storage and stopped there, so it went unnoticed until the user happened to reopen the credential list — while an idemix one did arrive, through the `Revoked(cred)` this replaces, but on every rediscovery rather than once. Only a *change* fires it: the sweep is silent when it re-confirms a status the wallet already recorded, and an idemix revocation is reported once per credential rather than on every rediscovery — a revoked credential's non-revocation witness never advances, so `IrmaClient`'s witness-update job keeps finding the same revocation every few tens of seconds. Either way the app is not nagged into re-reading its credential list on a timer. Suspension and un-suspension count alongside revocation. `Client.RefreshStatuses(ctx) error` keeps its signature.
- OpenID4VP over the W3C Digital Credentials API (OpenID4VP 1.0 Appendix A), so a wallet can serve a presentation request the OS handed it through the platform credential chooser instead of a custom scheme or universal link. `openid4vp.Client.NewDcApiSession` takes the protocol identifier, the caller origin and the raw `data` member the platform reported, accepts both `openid4vp-v1-unsigned` and `openid4vp-v1-signed` requests, and returns the Authorization Response to the caller (response modes `dc_api` and `dc_api.jwt`) rather than transmitting it to a `response_uri`. Signed requests are checked against their `expected_origins`, and presentations are bound to `origin:<origin>` instead of to the client identifier. On the client API, set `SessionRequestData.DcApi` to start such a session; the response to hand back to the platform arrives on `SessionState.DcApiResponse` ([irmamobile#677](https://github.com/privacybydesign/irmamobile/issues/677)). **Breaking (internal API):** `openid4vp.Handler` gains a `DeliverDcApiResponse(response string)` method.


### Changed
- Don't wait for at least one Redis replica anymore when using Redis Sentinel mode
- **Breaking:** `client.New` takes a `client.ClientHandler` instead of an `irmaclient.ClientHandler`. The gomobile app must implement the new, smaller interface: replace `UpdateAttributes` with `CredentialsChanged`, and drop `UpdateConfiguration` and `Revoked(cred)` — whatever the app did on `Revoked` now belongs in `CredentialsChanged`.
- **Breaking:** `clientmodels` DTOs ship resolved strings instead of translation maps (17 `TranslatedString` fields). The gomobile app must update in lockstep: pass the locale to `client.New`, call `SetLocale` on language changes, and drop client-side language picking.
- Issuance downloads only the logo that resolves for the current locale, skipping cached ones, instead of the first available display's logo.
- EUDI activity logs persist text resolved at creation time; on read, entries re-resolve against the stored credential's metadata for the active locale, falling back to the snapshot for deleted credentials and verifier names. Entries written by earlier versions (translation-map format) are decoded transparently.
- Support for the IETF OAuth Token Status List (draft-ietf-oauth-status-list-15) on SD-JWT VC credentials: the wallet fetches, verifies, and caches Status List Tokens (`application/statuslist+jwt`), checks credential status at issuance, at disclosure, and on a background sweep, and exposes `Client.RefreshStatuses(ctx)` for UI-initiated refreshes.

### Fixed
- An HTTP response other than 200 or 204 whose body is not an `irma.RemoteError` is now reported in terms of its status code and a short excerpt of the body, instead of the failure to decode that body. On a binary (CBOR) transport, which the revocation client uses, the first byte of a plain 404 body decodes as a CBOR negative integer, so the error read `cbor: cannot unmarshal negative integer into Go value of type irma.RemoteError` and never mentioned the 404 that caused it ([#695](https://github.com/privacybydesign/irmago/issues/695))
- Developer mode is applied in full when the client starts up with the preference already enabled. `client.New` only loaded the staging trust anchors; the other three relaxations lived in `SetPreferences`, which is reached only when the preference is *changed*, so after a restart plain-HTTP OpenID4VCI issuers and insecure `did:web` verifiers were rejected again and certificate chains were validated in strict mode. Toggling developer mode off and on restored it until the next restart ([#698](https://github.com/privacybydesign/irmago/issues/698)).
- Switching developer mode off now takes effect immediately. None of the four relaxations had an inverse, so the wallet kept accepting plain-HTTP OpenID4VCI issuers and insecure `did:web` verifiers, kept the staging trust anchors loaded and kept validating chains in developer mode until the process was restarted. **Breaking (internal API):** `Configuration.EnableStagingTrustAnchors()` and `openid4vci.Client.AllowInsecureHttpForTesting()` are replaced by `Configuration.SetUseStagingTrustAnchors(use bool)` and `openid4vci.Client.SetAllowInsecureHttp(allow bool)`, so each flag has one setter that reaches both directions.
- The keyshare `tasks` command no longer logs a confusing `mode=development` line on startup; the tasks command has no development/production distinction, so no mode is reported
- Redis write actions not discarded when a conflict occurs due to optimistic locking
- An OpenID4VCI credential offer that omits the optional `grants` member (or sets it to `null`) no longer takes down the host process. `grants` is OPTIONAL per OID4VCI v1.0 § 4.1.1, but the pointer was dereferenced without a nil check while selecting the grant type, and that happened on a goroutine owned by irmago, so the resulting nil pointer panic was not covered by any `recover` and aborted the app rather than ending the session. As a backstop, a panic anywhere on the OpenID4VCI session goroutine is now reported as a session failure ([#643](https://github.com/privacybydesign/irmago/issues/643)).
- An OpenID4VCI credential offer whose pre-authorized code grant omits the `pre-authorized_code`, which is REQUIRED per OID4VCI v1.0 § 4.1.1, is now rejected while the offer is parsed. Previously the wallet accepted it and sent an empty `pre-authorized_code` to the token endpoint.
- EUDI storage writes are now atomic: `writeFile` writes to a temp file and renames it into place, so a crash or a concurrent write can no longer leave a partially written file behind. Previously a truncated ciphertext read back as a decryption error rather than as a missing file — the worse of the two failure modes, since it looks like corruption rather than absence.
- The data tab resolved credential and issuer logos from the first display entry only, so a logo attached to another language's display did not show.
- OpenID4VCI issuance logs recorded the issuer metadata's `vct` (possibly a placeholder like `"unknown"`) as the credential id; the issued JWT's `vct` claim now takes precedence.
- SD-JWT VC credential displays now merge per field instead of per whole locale entry: when the VCT type-metadata document defines a `display` entry for a locale, `openid4vci.Merge` keeps VCT's value for every field it specifies but inherits any field VCT leaves empty (`logo`, `description`, `background_color`, `text_color`, `background_image`) from the OpenID4VCI `credential_metadata` entry for the same locale. Previously the whole VCI entry was dropped for that locale, so issuers that put the credential logo on the VCI side while the VCT `display` omitted it ended up with a blank credential logo in the wallet ([#635](https://github.com/privacybydesign/irmago/issues/635)).
- Credential, issuer and verifier logos now keep their MIME type: the EUDI `LogoManager` stores the Content-Type reported on download (or by the verifier's scheme data) alongside the image bytes, and `LoadLogoImage` returns it in `clientmodels.Image.MimeType`. Previously the MIME type was discarded, so wallets could not tell SVG logos apart from bitmaps and SD-JWT VC credential logos in SVG format rendered blank ([irmamobile#674](https://github.com/privacybydesign/irmamobile/issues/674)). **Breaking (internal API):** `filesystem.LogoManager.Save` takes an extra `mimeType` parameter and `Get` returns it.
- Dismissing an OpenID4VP session left it running, so its permission screen reappeared on every IRMA session completed afterwards. `Dismiss` now delivers a denial through the same channel the user's own refusal travels, unwinding the session, and the permission refresh only fires while a session is genuinely awaiting an answer.
- With two OpenID4VP sessions in flight, dismissing one could cancel the other: the client kept a single current-session pointer and handed itself out as every session's dismisser, so a dismissal always reached the most recently started session. The untouched session was reported as dismissed, while the dismissed one stayed parked awaiting permission forever, leaked its goroutine, and could not be reached by any further dismissal. The dismisser `NewSession` returns is now bound to its own session, and the permission refresh for issuance-during-disclosure reaches every awaiting session instead of only the newest. A dismissal arriving while the authorization request is still being fetched and verified, previously a silent no-op, now cancels the session the moment it would first ask for permission ([#650](https://github.com/privacybydesign/irmago/issues/650)).
- `session.finish` drops a repeat of the terminal state it already dispatched, so `HandleUserInteraction`'s dismissal backstop and a protocol's own `Cancelled` no longer both emit a `Dismissed` event. Best-effort rather than guaranteed: the state it compares is written from both the UI and protocol goroutines without synchronisation, like `session.State` itself. A *different* later terminal state is still dispatched — the backstop is a guess about what the protocol will do, and OpenID4VCI's `Dismiss` only logs, so its issuance runs on past the guess and stores a credential; the wallet now reports that `Success` rather than leaving the user on the dismissal.

### Internal
- **Breaking (internal API):** `services.RevocationService.RefreshStatuses` returns `(changed int, err error)` — the number of credential batches whose status moved, which the client uses to decide whether to wake the app. `db.CredentialStatusInstance` carries `LastKnownStatus` so the sweep can tell a change from a re-confirmation.
- Integration tests in `internal/sessiontest` for the revocation half of `CredentialsChanged`, one per credential technology: an idemix credential revoked at a revocation-enabled server (needs the docker-compose postgres, like the other revocation tests), and an SD-JWT VC revoked at the real status-list agent (in the opt-in status-list group, alongside its neighbours).
- Dutch-locale and locale-switch integration tests for every protocol and integration layer.
- The storage regression tests now assert EUDI activity-log content, pinning the legacy translation-map decoding. Regenerate the regression fixture at the next release: this version changes the stored log text format and the issuance-log credential id.
- Refactor the SD-JWT implementation to correctly split the SD-JWT and SD-JWT VC specification details into separate packages.
- All three `eudi_openid4vp*` services in `docker-compose.yml` run v0.11.0 of the EUDI reference verifier, up from v0.6.0 on the two `direct_post` ones (the image was renamed to `eudi-srv-verifier-endpoint` after v0.6.5). v0.11.0 wants every transaction to name an intended use, refuses a presentation whose `vct` it cannot classify, and enforces the `request_uri_method` the transaction was started with, so the test requests name the intended use the image ships and ask for `request_uri_method: get`, which is the only one the client implements.

## [1.2.0] - 2026-07-22
### Added
- `eudi/holderkeys`: a CGO-free package providing the holder-key seam (`HolderSigner`, `SoftwareHolderSigner`, the KB-JWT `NewSignerKeyBinder` bridge) so a WSCA adapter or a server-side (Postgres) holder can implement external holder-key signing without pulling in a sqlcipher (cgo) dependency.
- Pluggable holder-key binding seams for external secure devices (WSCA/HSM): `openid4vci.NewClient` takes a required `HolderKeyBinder` and `eudi_sdjwt_dcql.NewSdJwtVcDcqlHandler` a required `sdjwtvc.KeyBinder`, and `proofs.BuildWithES256Signer` signs the OpenID4VCI proof of possession via an external signer. Callers pass the software, storage-backed binder for the existing behaviour, or a WSCA/HSM-backed implementation.
- `storage.NewStorageWithDialector(dialector, fs)`: open the EUDI holder database on any GORM dialector (e.g. `gorm.io/driver/postgres`) rather than only sqlcipher, for server-side / multi-tenant deployments. `NewStorage` is unchanged (it builds the sqlcipher dialector and delegates). The caller owns the at-rest encryption posture of a non-sqlcipher driver.

### Fixed
- Disclosure requests that pin a fixed attribute value now still offer an issuance suggestion for the requested credential type, when that type is non-singleton and publishes an `IssueURL`. Previously, if the user already held a matching credential, no option to obtain a fresh credential of that type was offered.
- EUDI holder key-metadata models (`ECDSAKeyMetadata`, `RSAKeyMetadata`) tagged `HolderBindingKeyID` as a unique index rather than the primary key the doc comment intends, so the models had no primary key. When GORM upserts the key-metadata association while storing a holder binding key it builds the `ON CONFLICT` target from the primary key; with none defined it emitted `ON CONFLICT DO UPDATE` with no target, which Postgres rejects (SQLSTATE 42601) — breaking every OpenID4VCI credential redemption on a Postgres-backed holder storage. `HolderBindingKeyID` is now `primaryKey`. Backwards-compatible: `AutoMigrate` is additive and keeps the existing unique index, which still satisfies the new `ON CONFLICT (holder_binding_key_id)` on both SQLite and Postgres.
- `AutoMigrate` of the EUDI holder models is now ordered parents-before-children, so it also runs on foreign-key-enforcing drivers (e.g. Postgres) and not only SQLite.
- `eudi/storage` no longer transitively pulls in the cgo `sqlcipher` package. The sqlcipher-only constructor moved from `storage.NewStorage` to a new `eudi/storage/sqlcipherstorage` package as `sqlcipherstorage.New`, so a pure-Go dialector consumer (e.g. `gorm.io/driver/postgres`) can import `eudi/storage` and build without compiling sqlcipher — including under `CGO_ENABLED=1` / `go test -race`, which the old layout still forced. **Breaking:** callers of `storage.NewStorage(...)` now call `sqlcipherstorage.New(...)` (identical signature); `storage.NewStorageWithDialector` is unchanged.

### Internal
- Centralize ad-hoc `http.Client` instantiations into a single shared `common.HTTPClient`, giving one source of truth for outbound client configuration.

## [1.1.1] - 2026-07-14
### Security
- The EUDI SQLCipher database was opened without its AES encryption key since v1.0.0, leaving `yivi-eudi.db` (holder binding keys, private keys, SD-JWT VC credentials and logs) unencrypted at rest despite the documented encryption-at-rest. The key is now passed to the connection so the database is encrypted.

### Internal
- Add storage regression tests for versions 1.0.0 (intentionally plaintext EUDI database, exercises the plaintext→encrypted migration) and 1.1.1 (born-encrypted EUDI database)

### Fixed
- On first launch after upgrading, an existing plaintext `yivi-eudi.db` written by v1.0.0/v1.1.0 is transparently and atomically re-encrypted in place with no data loss; already-encrypted databases are left untouched.
- Fix `200 serverResponse: context deadline exceeded (Client.Timeout or context cancellation while reading body)` on slow connections or large/slow response bodies: the outbound `http.Client` in `irma/transport.go` had a 5s `Timeout` that covered the whole request (including reading the response body) and silently overrode the intended 20s per-request context deadline. The 5s timeout is removed so the 20s deadline is the single source of truth.

## [1.1.0] - 2026-07-08
### Added
- Added support for `x509_hash` client identifier prefix in OpenID4VP flow
- Added support for Verifier Metadata in OpenID4VP flow

### Security
- Update Go toolchain 1.26.3 → 1.26.4 to fix vulnerabilities in `net/textproto` (GO-2026-5039) and `crypto/x509` (GO-2026-5037)
- Update dependencies with security relevance:
  - `github.com/go-chi/chi/v5` 5.2.5 → 5.3.0 (host header handling)
  - `github.com/golang-jwt/jwt/v5` 5.2.2 → 5.3.1
  - `github.com/hashicorp/go-retryablehttp` 0.7.7 → 0.7.8 (avoids leaking credentials embedded in request URLs)
- Sanitize user-controlled strings before writing them to log entries to prevent log injection
- Filter sensitive HTTP headers (`Authorization`, `Cookie`, `Set-Cookie`, `X-Auth-Token`) from request logs
- Fix email header injection by using the parsed recipient address in the SMTP `To:` header
- Normalize file paths via `filepath.Clean` before filesystem operations

### Changed
- Replace `github.com/go-errors/errors` `WrapPrefix` calls with stdlib `fmt.Errorf` wrapping so `errors.Is`/`errors.As` traverse wrapped errors
- Raise the minimum Go version to 1.26
- Apply `go fix` modernizations across the codebase and enforce `go fix` as a CI status check
- Update CI GitHub Action versions to Node 24 supported once
- Update other dependencies to their latest releases: `github.com/lestrrat-go/jwx/v3`, `github.com/go-co-op/gocron` (v1 and v2), `github.com/spf13/{cast,cobra,pflag,viper}`, `go.etcd.io/bbolt`, `gorm.io/driver/{mysql,postgres,sqlserver}`, `github.com/alicebob/miniredis/v2`, `github.com/go-chi/cors` and `github.com/go-errors/errors`
- Added DID First Candidate Recommendation backwards-compatibility for verification methods containing `publicKeyBase58` verification material.

### Fixed
- Treat email addresses with a non-resolvable (NXDOMAIN) domain as permanently invalid instead of a transient network error, so the keyshare email task no longer retries them indefinitely and crowds out delivery of valid emails
- Fix `panic: send on closed channel` in the in-memory session store that could crash the server when an expired session was deleted while a status update for it was still being delivered to subscribers. Session-update notifications are now delivered synchronously under the read lock (mutually exclusive with channel closing) instead of from an unsynchronized goroutine, and subscription channels are cleaned up when their subscriber goes away. This also fixes two related data races on the session store detected under `-race`.
- Fix disclosure returning the wrong credential instance after another instance of the same credential type was deleted, caused by the positional credential cache not being invalidated for the instances shifted by the deletion
- Fixed a DidDocument deserialisation bug, where the `controller` attribute can be either a single string or a set of strings.

## [1.0.0] - 2026-06-19
### Added
- Support for issuing SD-JWT VC credentials over the OpenID4VCI protocol to the new `client` package
  - Supports the Pre-Authorized Code flow, including an optional `tx_code` (with retry on incorrect entry)
  - Supports the Authorization Code flow, including Pushed Authorization Requests (PAR), in-app browser based authorization, and PKCE
  - Supports DID-based holder binding: keys are bound to the credential at issuance, stored securely on the client, and removed together with the credential
  - Supports `authorization_details` in Authorization and Token requests
  - Supports encrypted credential request bodies
  - Issuers are verified via `did:web`, `did:key` and `did:jwk`; the `did:web` resolver can be configured to accept insecure HTTP for development
- Support for disclosing SD-JWT VC credentials with nested selectively-disclosable claims and array claims over the OpenID4VP 1.0 protocol
  - DCQL support extended with `claim_sets`, the `multiple` flag, predefined claim values (also for non-string values), and `require_cryptographic_holder_binding`
  - Adds the `decentralized_identifier` client identifier prefix in addition to the existing `x509_san_dns`
  - Stricter validation of presentation nonces and verifier metadata
- New top-level Go package `client`, offering a unified `Client` that wraps the existing `irmaclient` (renamed to `IrmaClient`) together with an `OpenID4VCIClient` and an `OpenID4VPClient`
  - New schemaless session implementation that no longer relies on `IrmaConfiguration` for OpenID4VCI/VP credential types
  - New `common/clientmodels` package containing the serializable types shared between client integrations (sessions, logs, interactions)
  - API to delete individual credentials, and the ability to mark batches of size 1 as infinitely reusable
- Encrypted-at-rest EUDI storage using SQLCipher for sensitive data such as holder binding keys, key metadata, and SD-JWT VC credentials
  - File names of stored images and logos (credential, issuer, requestor) are hashed and salted with an AES-derived key
- New EUDI session log system covering both OpenID4VCI issuance and OpenID4VP disclosure sessions
  - Logs include credential metadata, issuer/credential/requestor logos, revocation status and dates
  - Logs are indexed by creation date and merged with `irmaclient` logs in chronological order using a two-pointer merge
  - `DeleteAll` now also clears the EUDI storage and database contents
- `yivi` top-level command line tool that wraps the existing `irma` command (container image published as `ghcr.io/privacybydesign/yivi`); the existing `irma` command remains available as `yivi irma ...`
- Disclosure UI improvements: support for attribute group headers, credential images shown during disclosure, and a more reliable selection of the requestor's display name

### Changed
- Raise the minimum Go version to 1.26
- Apply `go fix` modernizations across the codebase and enforce `go fix` as a CI status check
- Requests using `irma.HTTPTransport` have a doubled response timeout (20 seconds) to accommodate for slow and/or foreign connections
- `Attribute` no longer carries an `Id`; it now carries a `ClaimPath` (`[]any`) to address nested claims. The `Array` and `Object` value variants are removed from `AttributeValue`, and `TranslatedString` is no longer an `AttributeValue` variant
- Public structs across the client packages now use snake_case JSON tags
- `SessionState.Error` is now a serializable error type; `PinBlockedTimeSeconds` and `RemainingPinAttempts` are now optional; sessions can be dismissed from any state
- Revocation attributes are filtered out of the user-facing attribute list; the wrongly-issued credential view only contains the relevant attribute and only the most recent wrongly-issued credential is shown
- The repository layout has been reorganised: CLI sources moved under `yivi/cli/...`, the `irma/cmd` package now lives at `yivi/cli/irmacli`, and EUDI components live under the new `eudi/...` tree

### Security
- Update dependencies to resolve Dependabot security advisories:
  - `golang.org/x/crypto` 0.40.0 → 0.53.0 (GHSA-f6x5-jh6r-wrfv, GHSA-j5w8-q4qc-rx2x)
  - `github.com/sirupsen/logrus` 1.9.0 → 1.9.4 (GHSA-4f99-4q7p-p3gh)
  - `github.com/jackc/pgx/v5` 5.5.5 → 5.10.0 (GHSA-9jj7-4m8r-rfcm, GHSA-j88v-2chj-qfwx)
  - `filippo.io/edwards25519` 1.1.0 → 1.2.0 (GHSA-fw7p-63qq-7hpr)

### Fix
- Bug that keyshare registration failed when users email domain had no MX records.
- Bug where an empty `con` in a `condiscon` request caused all attribute disclosures to be swallowed, even when other `con`s were satisfied (irmamobile #360)

### Deprecated
- `irma server` flags `--email` / `-e` and `--no-email`, and the `email` config key, are no longer used. They are still accepted for backwards compatibility but will emit a deprecation warning when set.

### Removed
- Outbound POST of admin email and version to `privacybydesign.foundation/serverinfo/` on `irma server` startup (endpoint no longer exists)
- Production-mode requirement that `irma server` operators specify `--email` or `--no-email`; the admin email value is no longer used for anything

### Internal
- New `eudi/...` tree with packages for OpenID4VCI, OpenID4VP, DCQL, SD-JWT VC presentation/verification, DID resolution (`did:web`, `did:jwk`), JWT key providers, OAuth2/PKCE, and storage (SQLCipher + filesystem)
- Test infrastructure for OpenID4VCI: local issuance server, mock authorization server, and a Veramo-compatible OpenID4VP verifier; integration tests for both the Pre-Authorized and Authorization Code flows
- Significant expansion of the integration test suite (chained sessions, signature sessions, pairing code, optional credentials, multiple-credential issuance, schemaless disclosure, complex SD-JWT VC scenarios)
- Docker Compose now runs integration tests with TLS; CGO is enabled via env var to support SQLCipher
- SQLCipher build instructions for macOS, Debian/Ubuntu, Fedora/RHEL and Windows added to the README; CI installs the SQLCipher library. Pre-compiled release binaries are still built with `CGO_ENABLED=0` and do not include SQLCipher

## [0.19.2] - 2026-02-26
### Fix
- Bug that caused HTTP request body to not be sent upon retransmission

### Changed
- Add wildcard support for authorized credentials and attributes in relying party and attestation provider certificates

## [0.19.1] - 2025-10-13
### Fix
- Bug in `irmaclient` that caused attributes to be stored in the wrong order in credential removal logs

## [0.19.0] - 2025-09-30
### Changed
- Remove legacy storage from irmaclient
- Add support for issuing SD-JWT VC together with Idemix over the IRMA protocol to `irmaclient` and `irmaserver`
  - Irma servers can opt-in to SD-JWT VC issuance by configuring issuer certificates and private keys for SD-JWT VC
  - SD-JWT VCs are issued in batches of which the size is specified in the issuance request
  - SD-JWT VCs contain key binding public keys for which the private key is stored securely on the client
    - These holder/key binding public keys are provided to the issuer's irma server by the client during the commitments POST request
  - SD-JWT VC issuers are verified via certificates on the new Yivi trust lists, permissions are checked on the client via a custom json field in the certificates
  - Old `Client` was renamed to `IrmaClient` and was wrapped in new `Client` struct together with new `OpenID4VPClient`
- Add support for disclosing SD-JWT VC credentials over the OpenID4VP 1.0 protocol to `irmaclient`
  - Supports both `direct_post` and `direct_post.jwt` response modes
  - Supports DCQL queries for credentials that can be found in the schemes, specified by `vct_values`
  - Supports `x509_san_dns` client identifier prefix
  - Verifiers are trusted via x509 certificates on the new Yivi trust lists, attribute permissions are checked on the client via a custom json field in these certificates

### Fix
- Solve issue that made log logo paths invalid on iOS after each update/recompilation

### Security
 - Fix for [CVE GHSA-pv8v-c99h-c5q4](https://github.com/privacybydesign/irmago/security/advisories/GHSA-pv8v-c99h-c5q4) (Next session functionality can be used to do sessions on irma server without proper permissions)

## [0.18.1] - 2025-04-10
### Fix
- Bug in `irmaclient` that caused the pin challenge to always be called (at least) twice

## [0.18.0] - 2025-04-09
### Changed
- Download schemes from `https://schemes.yivi.app/` instead of `https://privacybydesign.foundation/schememanager/`

  Note: if the scheme auto-update mechanism is enabled in your `irma server` (enabled by default), please make sure outgoing
  network traffic is allowed from your `irma server` to schemes.yivi.app (51.158.130.42) and privacybydesign.foundation (37.97.206.70)

## [0.17.1] - 2025-04-01
### Changed
- Make keyshare pin challenge more resilient by retrying when `pin_challengeresponse` fails due to a server conflict

### Security
- Update github.com/golang-jwt/jwt/v4 from 4.5.1 to 4.5.2

## [0.17.0] - 2025-03-14
### Added
- Option to generate and use scheme private keys encrypted with a passphrase

### Changed
- Use golang version 1.23
- Make keyshare protocol more resilient by retrying when `getResponse` fails due to a server conflict

### Fixed
- Key ID not being set correctly in keyshare JWTs
- Infinite loop in SSE go-routine in sessions with pairing mode enabled

### Security
- Update go toolchain to 1.23.5
- Update golang.org/x/crypto to 0.32.0

### Internal
- Fix docker-compose not being available for test jobs in default GH Actions runner image
- Dev: make sure keyshare and myirmaserver don't crash when using example configuration
- Add arm64 docker build to delivery workflow

## [0.16.0] - 2024-07-17
### Added
- Option to configure client mtls redis cert and key for `irma server`, `irma keyshare server` and `irma keyshare myirmaserver`

### Security
- Update go toolchain to 1.22.5
- Update github.com/hashicorp/go-retryablehttp dependency from 0.7.1 to 0.7.7

### Internal
- Phase out deprecated GitHub Actions packages

## [0.15.2] - 2024-03-19
### Security
- Update go toolchain to 1.22.1
- Update github.com/jackc/pgx/v5 dependency from 5.4.3 to 5.5.4

### Internal
- Fix sqlserver tests in GitHub Actions workflow

## [0.15.1] - 2023-12-18
### Fixed
- `RemoveScheme` function in `irmaclient` already stripping storage before checking whether the scheme is in assets

### Security
- Update go toolchain to 1.21.5

## [0.15.0] - 2023-12-11
### Added
- Support for Redis in Sentinel mode
- Redis support for `irma keyshare server` and `irma keyshare myirmaserver`
- `/health` endpoint for `irma server`, `irma keyshare server` and `irma keyshare myirmaserver`
- `RemoveRequestorScheme` function in `irmaclient` to remove a requestor scheme from the `irma_configuration` directory

### Changed
- Using optimistic locking in the `irma server` instead of pessimistic locking
- `storage-fallback-key-file` option of `irma keyshare server` being replaced by `storage-fallback-keys-dir` option

### Fixed
- HTTP cookies not stored in `irmaclient` when received from a `Set-Cookie` header
- Invalid hostname specified in MX record bypasses e-mail address revalidation
- Background revocation tasks not stopped when closing an `irmaclient`
- `RemoveScheme` function in `irmaclient` not deleting issuer schemes without a keyshare server ([#260](https://github.com/privacybydesign/irmago/issues/260))

### Internal
- Fixed issue with expired `irma-demo.MijnOverheid` key in testdata
- Always use testdata of current branch for integration-test jobs in GitHub Actions workflow

## [0.14.2] - 2023-10-25
### Fixed
- IRMA session gets stuck in communicating status when user is requested to confirm PIN in `irmaclient`

## [0.14.1] - 2023-10-18
### Fixed
- Improve stability of database drivers by bumping their versions

### Security
- Use Go toolchain version 1.21.3 for building `irma` CLI tool

### Internal
- Fixed failing tests due to expired test.test2 idemix key

## [0.14.0] - 2023-10-02
Note for users of the `irmaclient` package (e.g. maintainers of the [Yivi app](https://github.com/privacybydesign/irmamobile)): the `KeyshareVerifyPin` function requires the renewal endpoint for the keyshare attribute to be present. Therefore, this version should first be deployed on keyshare servers before the client side can be upgraded.
### Added
- Option `skipExpiryCheck` in disclosure requests to allow disclosure of expired credentials (e.g. `"skipExpiryCheck": ["irma-demo.sidn-pbdf.email"]`)
- Option `host` in session request to overrule host name in IRMA QR if permission has been granted (see below)
  ```
  {
    "@context": "https://irma.app/ld/request/disclosure/v2",
    "host": "irma.example.com",
    "disclose": ...
  }
  ```
  This leads to the following session package:
  ```
  {
    "token":"KzxuWKwL5KGLKr4uerws",
    "sessionPtr": {"u":"https://irma.example.com/irma/session/ysDohpoySavbHAUDjmpz","irmaqr":"disclosing"},
    "frontendRequest": {
      "authorization":"qGrMmL8UZwZ88Sq8gobV",
      "minProtocolVersion": "1.0",
      "maxProtocolVersion": "1.1"
    }
  }
  ```
- Permission option `host_perms` in the requestor configuration to specify which values a requestor may use for the `host` option in session requests
  ```
  {
    "requestors": {
        "myapp": {
            "disclose_perms": [ "irma-demo.MijnOverheid.ageLower.over18" ],
            "sign_perms": [ "irma-demo.MijnOverheid.ageLower.*" ],
            "issue_perms": [ "irma-demo.MijnOverheid.ageLower" ],
            "host_perms": ["*.example.com"]
            "auth_method": "token",
            "key": "eGE2PSomOT84amVVdTU"
        }
    }
  }
  ```
- Renewal endpoint for keyshare attribute in the keyshare server (`/users/renewKeyshareAttribute`)
- Keyshare server /api/v2/prove/... endpoints for the new keyshare protocol

### Changed
- `KeyshareVerifyPin` function in irmaclient ensures the keyshare attribute is valid
- Sending the account expiry email is done when user has only valid e-mail addresses
- Strip unnecessary details from database errors

### Fixed
- User account expiry continues when one or more e-mail addresses are marked for revalidation

## [0.13.3] - 2023-09-06
### Fixed
- Auto-update mechanism of IRMA configuration not working in ghcr.io/privacybydesign/irma Docker container
- Panics occur when the timestamp file does not exist in a scheme directory

## [0.13.2] - 2023-08-22
### Changed
- Remove mail header 'Content-Transfer-Encoding: binary'
  The header gets converted to 'Content-Transfer-Encoding: quoted-printable' causing 'arc=fail (body hash mismatch)' with gmail

## [0.13.1] - 2023-08-16
### Fixed
- Invalid amount of arguments in query scan when e-mail revalidation is disabled

## [0.13.0] - 2023-08-10
### Added
- E-mail address revalidation, addressing issues where user's e-mail addresses can be (temporary) invalid
- Publish the Docker image of the `irma` CLI tool on ghcr.io/privacybydesign/irma
- Support for revocation db type `sqlserver` (Microsoft SQL Server)

### Changed
- Use separate application user in Dockerfile for entrypoint
- Rename RevocationStorage's UpdateLatest function to LatestUpdates. This name better fits its behaviour. The functionality stays the same.
- Validate revocation witness before revocation update is applied
- RevocationStorage's EnableRevocation function does not return an error anymore if it has been enabled already
- Use a Docker image created from scratch as base for the Dockerfile
- Custom WrapErrorPrefix function that respects the error's type
- Log info message of irma.SessionError errors

As part of e-mail address revalidation:
- `VerifyMXRecord` incorporates a check to see if there is an active network connection
- MyIrma server: `/user` returns an additional field `revalidate_in_progress` in the JSON response body, indicating whether the e-mail address is being revalidated or not
- MyIrma server: `/user/delete` and `/email/remove` return a 500 status code and `REVALIDATE_EMAIL` error type if one or more e-mail addresses of the user are invalid

**Note:** Enabling e-mail address revalidation requires a change in the database schema. In order to do this please add the `revalidate_on` column of type `bigint` to the `irma.emails` table. See the [schema](https://github.com/privacybydesign/irmago/tree/master/server/keyshare/schema.sql#L50) file. Otherwise e-mail address revalidation is disabled and there will not be a breaking change.

### Fixed
- Race conditions in database logic of revocation storage
- `irma scheme verify` not detecting missing files in index
- Scheme verification/signing does not reject credentials with invalid revocation settings
- Write transactions within memory implementation of revocation storage may lead to unintended changes

### Removed
- Superfluous openssl package in Dockerfile

### Security
- Let IRMA servers by default reject IRMA/Yivi apps that don't support pairing codes (IRMA protocol version <= 2.7)

**Note:** This is an important security update for issuers to make sure that pairing codes cannot be circumvented.
IRMA apps that don't support pairing codes should not be in circulation anymore, so this change won't affect users.
Yivi apps have always supported pairing codes.

### Internal
- Linter switch from golint to staticcheck
- Use Postgres 15 for unit and component tests

## [0.12.6] - 2023-05-31
### Fixed
- Legacy endpoints of keyshare server return 403 status codes when database is down

## [0.12.5] - 2023-05-25

### Changed
- Print warning in logs if log verbosity is set to trace

### Fixed
- LogoPath is incorrect after a requestor scheme update
- Parallel sessions may fail when one of the sessions requires pairing

## [0.12.4] - 2023-05-16

### Fixed
- Revocation related log messages occur twice or have wrong severity in irmaclient

## [0.12.3] - 2023-05-12

### Changed
- Move checks for missing schemes from scheme parsing to storage parsing
- Ignore directories in irma_configuration directory that don't contain a scheme

### Fixed
- Stability issues in transport logic
- Server and client timeouts are out-of-sync
- Keyshare server returns 403 status codes when database is down
- Handling invalid email or login tokens gives different status codes in different contexts
- CopyDirectory function may fail when relative paths are used

### Security
- Improve randomness of session tokens and pairing codes

### Internal
- Change contact e-mail address in README to Yivi
- Phase out deprecated io/ioutil library

## [0.12.2] - 2023-03-22

### Fixed
- Keyshare token cached by irmaclient becomes invalid when PIN is changed

## [0.12.1] - 2023-02-28

### Fixed
- Disable CGO bindings for release artifacts to natively support Alpine

## [0.12.0] - 2023-02-28

### Added
- Separate timeout constraints for the amount of time a client has to complete a session (`MaxSessionLifetime`) and a requestor has to retrieve the session result from the server (`SessionResultLifetime`)
- In `keyshareserver`, `EmailTokenValidity` allows configuring how long an e-mail address validation token is valid

### Changed
 - The maximum time a client has to complete a session is increased in `MaxSessionLifetime` to 15 minutes by default
 - `myirmaserver` returns a more appropriate `403 Invalid token` error response during e-mail address verification at `/verify` when the provided token is expired and therefore not found in the database.

### Security
 - Update dependency `golang.org/x/net` to v0.7.0, addressing [CVE-2022-27664](https://nvd.nist.gov/vuln/detail/CVE-2022-27664)
 - Update dependency `golang.org/x/text/language` to v0.7.0, addressing [CVE-2022-32149](https://nvd.nist.gov/vuln/detail/CVE-2022-32149)

## [0.11.2] - 2023-02-13

### Fixed
 - ParseFolder cannot handle legacy oldscheme and tempscheme directories

## [0.11.1] - 2023-01-19

### Added
 - Missing support for keyshare server endpoint versioning

### Removed
 - Superfluous endpoint versioning in HTTP response headers of keyshare server

### Fixed
 - Race condition in revocation gocron instance due to jobs that start too soon
 - Deal with leftover temp dirs in scheme folder if updating is aborted
 - Scheme index updates within UpdateSchemes should be written to disk atomically
 - InstallScheme does not undo its changes when an error occurs
 - Test: race condition in StartBadHttpServer handler

## [0.11.0] - 2022-11-10

### Added
- Storage encryption functionality in `irmaclient`
- Challenge response user authentication using ECDSA key pair between `irma keyshare server` and `irmaclient`
- Support for multiple keyshare servers in `irmaclient` to improve testability
- Extra configuration options for postgres database connections in `irma keyshare server` and `irma keyshare myirmaserver`
- Rate limiting on sending emails to the same email address in a short time period by `irma keyshare server` and `irma keyshare myirmaserver`
- Middleware to catch panics in HTTP handlers and return a 500 error instead
- Performance test scripts for `irma keyshare server`
- MyIRMA webclient service in docker-compose.yml to improve development setup
- CI status check for i386 architecture
- CodeQL static code analysis
- Contact details for support, discussion and responsible disclosure
- VSCode launch configuration

### Changed
- BREAKING: `irmaclient` requires minimum `irma keyshare server` version 0.11.0 (due to challenge response user authentication).
  `irma keyshare server` does support older `irmaclient` versions.
- Updated dependencies
- Phased out unmaintained jasonlvhit/gocron library and migrated to go-co-op/gocron
- Made gocron usage more consistent
- Phased out legacy `irmaclient` log entry formats
- Consistently specify charset in HTTP responses when the content type is `application/json`
- Applied the code convention changes of golang 1.19
- Always use the latest version of golang in GitHub status checks
- Improved input validation of email addresses
- Improved testability of revoked credentials
- Use new URL of timestamp server (atumd) in unit tests

### Fixed
- Broken retrieval of user from postgres database by `irma keyshare server`
- Also remove legacy file storage when calling `RemoveStorage` in `irmaclient`
- `irma keyshare myirmaserver` requests login and email attribute options as conjunction instead of as disjunction
- Chained sessions did not work due to bug in `irma keyshare server`
- Attributes from multiple issuer schemes could not be mixed in chained sessions
- Panics occurred during error handling in `irmaclient`
- Avoid gocron panics in revocation code during `irmaclient` startup
- Do not abort `irma keyshare tasks` run while looping over expired accounts and finding an invalid email address (quick fix)
- Use subject value instead of file path value as email subject in account removed email of `irma keyshare myirmaserver`
- Requestor JWT authentication did not work at revocation endpoint of `irma server`
- Concurrency issues in `irmaclient.Client.credential()` and `irma.Configuration.parseKeysFolder()`

### Security
- Prevent that a user can detect whether a certain email address is registered at `irma keyshare server` and `irma keyshare myirmaserver` (vulnerable versions have never been live in production)


## [0.10.0] - 2022-03-09

### Added
- `irma session` now supports [static sessions](https://irma.app/docs/irma-server/#static-irma-qrs) and can start sessions from a [session package](https://irma.app/docs/api-irma-server/#post-session)
- (Requestor) schemes and their contents can now [specify their languages](https://github.com/privacybydesign/irmago/pull/194/), which `irma scheme verify` takes into account
- Add Apple Silicon builds in releases

### Fixed
- Mutex deadlock that could freeze the server when using chained sessions
- Bug that would prevent warnings on 4xx and 5xx responses from showing when not in verbose/debug mode


## [0.9.0] - 2021-12-17

### Added

* Support for [stateless IRMA server using Redis](https://irma.app/docs/stateless)
* Added Dockerfile and docker-compose files for running `irma`, the unit tests, and/or the services required by the unit tests

### Changes

* Improve error messages of IRMA server in case of invalid session requests

### Fixed

* Fix panic when an issuance request contains a credential ID consisting of less than three parts
* Ensure session handler callback function, when specified, is also called when session expires
* Several small bugs in MyIRMA backend server


## [0.8.0] - 2021-07-27
This release contains several large new features. In particular, the shoulder surf prevention feature brings a number of breaking changes in the API, mainly within the `irmaserver` package.

### Added

* Support for [chained IRMA sessions](https://irma.app/docs/next/chained-sessions)
* A Go rewrite of the [keyshare server](https://irma.app/docs/overview/#irma-pin-codes-using-the-keyshare-server) (see the new `irma keyshare` commands), succeeding the [now deprecated `irma_keyshare_server`](https://github.com/credentials/irma_keyshare_server)
* Added a function `SessionStatus` in the `irmaserver` package returning a channel with status updates of an IRMA session
* Added `--api-prefix` parameter to the IRMA server for prefixing its API endpoints with a string
* Added `--max-session-lifetime` parameter to the IRMA server for setting the session expiry (default 5 minutes)
* Shoulder surfing prevention: support for device pairing to prevent shoulder surfing (i.e. make it impossible for someone in close physical proximity to a user to scan the QR code that was meant for the user)
  * Introduced new endpoints used by the [frontend](https://github.com/privacybydesign/irma-frontend-packages) to manage device pairing
  * The API of the `irmaserver` package has two new functions `SetFrontendOptions` and `PairingCompleted`
  * A new server status `"PAIRING"` is introduced

### Changes

* During scheme parsing, folders found in the scheme folder not present in the assets (when configured) are removed
* Shoulder surfing prevention:
  * The `server.SessionPackage` struct now contains a new struct `FrontendRequest` of type `*irma.FrontendSessionRequest`, containing the following:
    * A boolean `PairingRecommended` (named `pairingHint` when being marshalled to JSON) that is set to true when pairing is recommended for that session, as indication to the frontend
    * An `Authorization` token used by the frontend to set pairing options
    * Fields called `MinProtocolVersion` and `MaxProtocolVersion` indicating the frontend protocol version range supported by the IRMA server.
  * The return values of the `StartSession` function from the API of the `irmaserver` package have changed as follows:
    * The type of the second return parameter, the requestor token, has changed from `string` to `irma.RequestorToken`
    * A new return parameter (type `*irma.FrontendSessionRequest`) has been added containing the frontend pairing settings (corresponding to the `FrontendRequest` field in the `server.SessionPackage` mentioned above)
  * The `token` parameter, as used by most functions in the API of the `irmaserver` package, now has the type `irma.RequestorToken`
  * The `server.Status` type has been moved to `irma.ServerStatus`; the related constants are also moved, e.g. from `server.StatusInitialized` to `irma.ServerStatusInitialized`

### Fixed
* Bug causing IRMA server startup to fail when revocation is enabled
* Bug causing sessions to fail when revocation is enabled and the issuer has multiple revocation-enabled keys
* Incorrectly cased SQL column name used in revocation data lookup
* Bug causing issuance time in revocation records being floored to credential validity epoch boundaries
* Fixed bug when loading private key of issuer if another issuer with a similar name exists

## [0.7.0] - 2021-03-17
### Fixed
* Bug causing scheme updating to fail if OS temp dir is on other file system than the schemes
* Prevent session result JWTs from being expired immediately if no expiry is specified is set in the session request; instead in that case they expire after two minutes
* When POSTing session result to the `callbackUrl` specified in session request, set `Content-Type` to `application/json` for JSON messages
* Fixed panic during scheme downloading on Windows
* Correctly decode randomblind attributes when verifying disclosures/signatures

### Added
* Add request URL to log entry when IRMA server encounters an error (404 or otherwise) during HTTP request handling
* Add flag `--allow-unsigned-callbacks` to IRMA server to allow `callbackUrl` in session requests when no JWT private key is installed
* Add flag `--augment-client-return-url` to IRMA server to enable augmenting client return URL with server session token as query parameter (needs to be additionally enabled in session requests)
* Add new `irma issuer keyprove` and `irma issuer keyverify` commands to generate and verify zero-knowledge proofs of correct generation of issuer private/public keypairs

### Changed
* Clarify warning and suppress stacktrace in IRMA server log entry in case `/statusevents` is hit while SSE is disabled
* Force Unix (LF) line endings in schemes during scheme signing for consistency
* Moved revocation commands from `irma issuer revocation` to just `irma issuer`

## [0.6.1] - 2020-12-15
### Changed
* Change endpoint to which [IRMA server admin email address](https://irma.app/docs/email/) is sent and include IRMA server version number

### Fixed
* Bug that could cause schemes on disk to enter an inconsistent state, causing IRMA server to refuse to startup
* Nil deref during IRMA server startup in case local IP address failed to be determined
* Bug causing requestor scheme updating to fail

## [0.6.0] - 2020-10-20
### Added
* Support for "randomblind" attributes (if enabled in the scheme), for e.g. election use cases: attributes containing large random numbers issued in such a way that 1) the issuer does not learn their value while still providing a valid signature over the credential containing the attributes, and 2) the attribute value will be unequal to all previously issued randomblind attributes with overwhelming probability. Once issued, these attributes can be disclosed normally (i.e., only the issuance protocol is different for these attributes).
* Initial support (currently limited to issuing sessions) in `irmaclient` for "pretty verifier names": human-readable and translatable requestor names to show in the IRMA app during a session to identify the requestor, instead of just a hostname, defined in a new scheme type called "requestor schemes" (e.g. https://github.com/privacybydesign/pbdf-requestors)

### Changed
* Renamed and refactored several (mostly internal) functions dealing with installing, parsing and updating schemes, to support both scheme types (normal schemes as well as requestor schemes)
* `irmaclient` now includes suggestions for non-singletons in the disclosure candidates during sessions, like it does for singletons not in the user's wallet

### Fixed
* Bug that would cause the IRMA server to log required values of attributes to be disclosed, when logging the session request
* Bug in `irmaclient` leading to the wrong error message in case of bad internet connection

## [0.5.1] - 2020-09-17
### Changed
* Switched to forks of `cobra`, `viper`, and `pflag` so that depending packages don't require `replace` directives in their go.mod

## [0.5.0] - 2020-09-03
### Fixed
* Bug in scheme update mechanism leading to `UNKNOWN_PUBLIC_KEY` errors when new public keys have been added to the scheme
* Several bugfixes in `irmaclient`

## [0.5.0-rc.5] - 2020-08-11
### Added
* Support disabling scheme auto-updating in `irma session`
* Support revocation in `irma session` and `irma request`

### Fixed
* Fixed bug in server configuration defaults when enabling production mode through config file
* Fixed bug that would kill server-sent events (SSE) connections after several seconds
* Fixed invalidation of local copy of index if local scheme is newer than the remote one
* Ignore absence of FAQ fields and category in credentialtypes during `irma scheme verify`

### Security
* Abort issuance or disclosure in server and client in case of expired public keys

## [0.5.0-rc.4] - 2020-06-18
### Added
* Support for parallel sessions (e.g. issuance of missing credentials during a disclosure session) to `irmaclient`

### Fixed
* Several minor bugs in `irmaclient`

### Security
* The IRMA server now keeps issuer private keys in memory as short as possible


## [0.5.0-rc.3] - 2020-05-14
### Added
* Various additions to `irmaclient` for the [new IRMA app](https://github.com/privacybydesign/irmamobile), among others:
  * Several new fields in `irma.CredentialType` for specifying e.g. help messages and card colors
  * Added developer mode enabling non-HTTPS connections to IRMA servers for local testing (see below)

### Fixed
* Problems with `--privkeys` option to IRMA server

### Security
* `irma` command, IRMA server and `irmaclient` will now enforce HTTPS for outgoing connections whenever possible
* Update supported TLS ciphers and curves for IRMA server
* Fixed potential bug allowing MitM attacker to arbitrarily change installed schemes
* Fixed potential DoS attack in IRMA server endpoints (sending it large amounts of data or keeping connections open indefinitely)


## [0.5.0-rc.2] - 2020-04-21

### Added
* Revocation of previously issued credentials (see [documentation](https://irma.app/docs/revocation/))
* Support HTTP/2 in IRMA server and app
* Option `--skip-permission-keys-check` to IRMA server disabling checking that all required private keys are present in the server configuration

### Changed
* Use go modules instead of `dep` for tracking and locking dependencies

### Fixed
* `irmaserver` HTTP handler returns 404 an 405 as JSON error messages as expected
* Consistently use a docopt/git/aptitude like format for usage sections in help of `irma` subcommands
* Incorrect default value of `--url` flag to `irma session` subcommand
* IRMA server no longer allows nonsensical wildcard usage in [requestor permissions](https://irma.app/docs/irma-server/#permissions)

### Security
* `irma issuer keygen` now has default keylength 2048
* Added various sanity checks to files and file paths
* Fixed potential scheme downgrade attack when installing/updating schemes in MitM scenarios


## [0.5.0-rc.1] - 2020-03-03
### Added
- Include `clientReturnURL` in session request

### Changed
- All (translated) names of issuers and credential types of demo schemes (i.e. `irma-demo`) must now start with `Demo `
- `irmaclient` now uses bbolt for storage
- When the `irmaclient` receives a credential identical to another older one, the older one is overwritten
- Scheme signing and verification now supports symlinks

### Fixed
- Unclear error message when the request's `Content-Type` HTTP header is not properly set
- Unclear error message when non-optional attributes are missing in issuance request
- Scheme verification now ignores deprecated issuers and keys and ignores missing IssueURL tags in credential types
- `irma server` no longer crashes at startup if no network interfaces are available
- Various bugs in `irma server` configuration


## [0.4.1] - 2019-10-15
### Changed
- Renamed `irma session` flag `--authmethod` to `--auth-method` for consistency with server `Configuration` struct

### Fixed
- Fix bug that would prevent downloading of demo private keys of demo schemes on server startup and scheme updating
- `irma server` now respects the `disable_schemes_update` option like the `irmaserver` library (#63)
- Other small fixes


## [0.4.0] - 2019-10-09
### Added
- New irma server feature: static (e.g. printable) QRs that start preconfigured sessions, see [documentation](https://irma.app/docs/irma-server/#static-irma-qrs)
- irma server now returns attribute issuance time to the requestor after the session has finished

### Fixed
- Hopefully fix “unknown or expired session” errors that would sometimes occur in the IRMA app in bad network conditions
- Combined issuance-disclosure requests with two schemes one of which has a keyshare server now work as expected
- Various other bugfixes

[Unreleased]: https://github.com/privacybydesign/irmago/compare/v1.7.2...HEAD
[1.7.2]: https://github.com/privacybydesign/irmago/compare/v1.7.1...v1.7.2
[1.7.1]: https://github.com/privacybydesign/irmago/compare/v1.7.0...v1.7.1
[1.7.0]: https://github.com/privacybydesign/irmago/compare/v1.6.1...v1.7.0
[1.6.1]: https://github.com/privacybydesign/irmago/compare/v1.6.0...v1.6.1
[1.6.0]: https://github.com/privacybydesign/irmago/compare/v1.5.0...v1.6.0
[1.5.0]: https://github.com/privacybydesign/irmago/compare/v1.4.3...v1.5.0
[1.4.3]: https://github.com/privacybydesign/irmago/compare/v1.4.2...v1.4.3
[1.4.2]: https://github.com/privacybydesign/irmago/compare/v1.4.1...v1.4.2
[1.4.1]: https://github.com/privacybydesign/irmago/compare/v1.4.0...v1.4.1
[1.4.0]: https://github.com/privacybydesign/irmago/compare/v1.3.1...v1.4.0
[1.3.1]: https://github.com/privacybydesign/irmago/compare/v1.3.0...v1.3.1
[1.3.0]: https://github.com/privacybydesign/irmago/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/privacybydesign/irmago/compare/v1.1.1...v1.2.0
[1.1.1]: https://github.com/privacybydesign/irmago/compare/v1.1.0...v1.1.1
[1.1.0]: https://github.com/privacybydesign/irmago/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/privacybydesign/irmago/compare/v0.19.2...v1.0.0
[0.19.2]: https://github.com/privacybydesign/irmago/compare/v0.19.1...v0.19.2
[0.19.1]: https://github.com/privacybydesign/irmago/compare/v0.19.0...v0.19.1
[0.19.0]: https://github.com/privacybydesign/irmago/compare/v0.18.1...v0.19.0
[0.18.1]: https://github.com/privacybydesign/irmago/compare/v0.18.0...v0.18.1
[0.18.0]: https://github.com/privacybydesign/irmago/compare/v0.17.1...v0.18.0
[0.17.1]: https://github.com/privacybydesign/irmago/compare/v0.17.0...v0.17.1
[0.17.0]: https://github.com/privacybydesign/irmago/compare/v0.16.0...v0.17.0
[0.16.0]: https://github.com/privacybydesign/irmago/compare/v0.15.2...v0.16.0
[0.15.2]: https://github.com/privacybydesign/irmago/compare/v0.15.1...v0.15.2
[0.15.1]: https://github.com/privacybydesign/irmago/compare/v0.15.0...v0.15.1
[0.15.0]: https://github.com/privacybydesign/irmago/compare/v0.14.2...v0.15.0
[0.14.2]: https://github.com/privacybydesign/irmago/compare/v0.14.1...v0.14.2
[0.14.1]: https://github.com/privacybydesign/irmago/compare/v0.14.0...v0.14.1
[0.14.0]: https://github.com/privacybydesign/irmago/compare/v0.13.3...v0.14.0
[0.13.3]: https://github.com/privacybydesign/irmago/compare/v0.13.2...v0.13.3
[0.13.2]: https://github.com/privacybydesign/irmago/compare/v0.13.1...v0.13.2
[0.13.1]: https://github.com/privacybydesign/irmago/compare/v0.13.0...v0.13.1
[0.13.0]: https://github.com/privacybydesign/irmago/compare/v0.12.6...v0.13.0
[0.12.6]: https://github.com/privacybydesign/irmago/compare/v0.12.5...v0.12.6
[0.12.5]: https://github.com/privacybydesign/irmago/compare/v0.12.4...v0.12.5
[0.12.4]: https://github.com/privacybydesign/irmago/compare/v0.12.3...v0.12.4
[0.12.3]: https://github.com/privacybydesign/irmago/compare/v0.12.2...v0.12.3
[0.12.2]: https://github.com/privacybydesign/irmago/compare/v0.12.1...v0.12.2
[0.12.1]: https://github.com/privacybydesign/irmago/compare/v0.12.0...v0.12.1
[0.12.0]: https://github.com/privacybydesign/irmago/compare/v0.11.2...v0.12.0
[0.11.2]: https://github.com/privacybydesign/irmago/compare/v0.11.1...v0.11.2
[0.11.1]: https://github.com/privacybydesign/irmago/compare/v0.11.0...v0.11.1
[0.11.0]: https://github.com/privacybydesign/irmago/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/privacybydesign/irmago/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/privacybydesign/irmago/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/privacybydesign/irmago/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/privacybydesign/irmago/compare/v0.6.1...v0.7.0
[0.6.1]: https://github.com/privacybydesign/irmago/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/privacybydesign/irmago/compare/v0.5.1...v0.6.0
[0.5.1]: https://github.com/privacybydesign/irmago/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/privacybydesign/irmago/compare/v0.5.0-rc.5...v0.5.0
[0.5.0-rc.5]: https://github.com/privacybydesign/irmago/compare/v0.5.0-rc.4...v0.5.0-rc.5
[0.5.0-rc.4]: https://github.com/privacybydesign/irmago/compare/v0.5.0-rc.3...v0.5.0-rc.4
[0.5.0-rc.3]: https://github.com/privacybydesign/irmago/compare/v0.5.0-rc.2...v0.5.0-rc.3
[0.5.0-rc.2]: https://github.com/privacybydesign/irmago/compare/v0.5.0-rc.1...v0.5.0-rc.2
[0.5.0-rc.1]: https://github.com/privacybydesign/irmago/compare/v0.4.1...v0.5.0-rc.1
[0.4.1]: https://github.com/privacybydesign/irmago/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/privacybydesign/irmago/tree/v0.4.0
