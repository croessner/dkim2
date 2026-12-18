package cryptodkim2

import (
	"encoding/hex"
	"github.com/croessner/dkim2/internal/signature"
	"testing"
)

// TestP384OpenSSL checks an independent OpenSSL SHA-384 signature converted from DER.
func TestP384OpenSSL(t *testing.T) {
	raw, _ := hex.DecodeString("0403a9c92e959d8dfccd1d03f075f6c18fbbe4bfa759dce243ac14d91d316aa24daaa15ad5400071a57e46f5352a750faaf11aa22ad4bd3612e3d309acb04ea46926e8b035e1399a10c7a62051d301f26575857d239d3ce3574c94329bd7339f46")
	sig, _ := hex.DecodeString("9d4b040f2ed660c7d1c1098bd2cef5c2f1274e4d80d5709cd137334df29b494dd1345334d00cb8b9eede3b7370e2d017facb66a3ea21c9ba9c04af808ebc58bdbb57944ade09f9a956507c2694d044edf58f58acd1217f49431ba5bdabfb5365")
	key, err := ParseP384PublicKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	const alg = signature.AlgorithmNISTP384SHA384
	rep, err := MessageRepresentative(alg, []byte("DKIM2 interoperability"))
	if err != nil || VerifyRepresentative(alg, key, rep, sig, DefaultLimits()) != nil {
		t.Fatal("OpenSSL vector rejected")
	}
	sig[0] ^= 1
	if VerifyRepresentative(alg, key, rep, sig, DefaultLimits()) == nil {
		t.Fatal("corrupt signature accepted")
	}
	clear(raw[1:])
	if _, err := ParseP384PublicKey(raw); err == nil {
		t.Fatal("off-curve point accepted")
	}
}
