module github.com/privacybydesign/irmago/testdata/zk-prover

go 1.27.5

require (
	github.com/privacybydesign/irmago v1.7.1-0.20261208094102-5d22895a701e
	github.com/privacybydesign/longfellow-go v0.0.0
)

// The test setup mounts both checkouts side by side.
replace (
	github.com/privacybydesign/irmago => ../..
	github.com/privacybydesign/longfellow-go => ../../../longfellow-go
)
