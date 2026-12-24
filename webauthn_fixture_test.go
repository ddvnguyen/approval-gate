package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

var b64 = base64.RawURLEncoding.EncodeToString

func call(h func(), _ ...any) { h() }

func TestProbeEnrollApprove(t *testing.T) {
	for _, c := range []struct {
		name  string
		flags byte
	}{{"device-bound", 0x05}, {"synced-BE-BS", 0x1d}} {
		t.Run(c.name, func(t *testing.T) {
			db.Exec(`DELETE FROM credentials`)
			db.Exec(`DELETE FROM meta`)
			key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			cid := []byte("cred-" + c.name)
			x, y := make([]byte, 32), make([]byte, 32)
			key.X.FillBytes(x)
			key.Y.FillBytes(y)
			cose, _ := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: x, -3: y})
			rp := sha256.Sum256([]byte(rpID))
			ad := func(flags byte, n uint32) []byte {
				b := append([]byte{}, rp[:]...)
				b = append(b, flags)
				return binary.BigEndian.AppendUint32(b, n)
			}
			// register
			r := httptest.NewRequest("POST", "/api/webauthn/register/begin", nil)
			r.Header.Set("X-Owner-Session", ownerToken)
			w := httptest.NewRecorder()
			handleRegBegin(w, r)
			var o struct{ PublicKey struct{ Challenge string } }
			json.Unmarshal(w.Body.Bytes(), &o)
			cd, _ := json.Marshal(map[string]string{"type": "webauthn.create", "challenge": o.PublicKey.Challenge, "origin": rpOrigin})
			data := ad(c.flags|0x40, 0)
			data = append(data, make([]byte, 16)...)
			data = binary.BigEndian.AppendUint16(data, uint16(len(cid)))
			data = append(append(data, cid...), cose...)
			ao, _ := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": data})
			body, _ := json.Marshal(map[string]any{"id": b64(cid), "rawId": b64(cid), "type": "public-key",
				"response": map[string]string{"attestationObject": b64(ao), "clientDataJSON": b64(cd)}})
			r2 := httptest.NewRequest("POST", "/api/webauthn/register/finish", bytes.NewReader(body))
			r2.Header.Set("X-Owner-Session", ownerToken)
			r2.Header.Set("X-Session-ID", w.Header().Get("X-Session-ID"))
			w2 := httptest.NewRecorder()
			handleRegFinish(w2, r2)
			t.Logf("register/finish: %d %s", w2.Code, w2.Body.String())
			// approve
			rid := createTestRequest(t)
			ch := httptest.NewRequest("POST", "/api/requests/"+rid+"/challenge", nil)
			ch.Header.Set("X-Owner-Session", ownerToken)
			w3 := httptest.NewRecorder()
			handleRequestByID(w3, ch)
			json.Unmarshal(w3.Body.Bytes(), &o)
			cd2, _ := json.Marshal(map[string]string{"type": "webauthn.get", "challenge": o.PublicKey.Challenge, "origin": rpOrigin})
			auth := ad(c.flags, 1)
			h := sha256.Sum256(cd2)
			sum := sha256.Sum256(append(append([]byte{}, auth...), h[:]...))
			sig, _ := ecdsa.SignASN1(rand.Reader, key, sum[:])
			body, _ = json.Marshal(map[string]any{"id": b64(cid), "rawId": b64(cid), "type": "public-key",
				"response": map[string]string{"authenticatorData": b64(auth), "clientDataJSON": b64(cd2), "signature": b64(sig), "userHandle": b64([]byte("owner"))}})
			v := httptest.NewRequest("POST", "/api/requests/"+rid+"/verify", bytes.NewReader(body))
			v.Header.Set("X-Owner-Session", ownerToken)
			v.Header.Set("X-Session-ID", w3.Header().Get("X-Session-ID"))
			w4 := httptest.NewRecorder()
			handleRequestByID(w4, v)
			if w4.Code != 200 {
				t.Errorf("verify: %d %s", w4.Code, w4.Body.String())
			}
		})
	}
}
