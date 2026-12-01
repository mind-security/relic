package xar

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/mind-security/relic/v8/lib/certloader"
)

func TestSign(t *testing.T) {
	t.Parallel()
	cert := testCertificate(t)
	for _, hashType := range []crypto.Hash{crypto.SHA256, crypto.SHA1} {
		t.Run(hashType.String(), func(t *testing.T) {
			t.Parallel()
			signed := signPackage(t, cert, hashType)

			x, err := Open(signed, signed.Size())
			require.NoError(t, err)
			assert.Equal(t, crypto.SHA1, x.HashFunc)
			assert.NotNil(t, x.CMSSignature)
			require.NotNil(t, x.ClassicSignature)
			classicDigest := x.TOCHash
			if hashType != crypto.SHA1 {
				h := hashType.New()
				h.Write(x.TOCHash)
				classicDigest = h.Sum(nil)
			}
			require.NoError(t, rsa.VerifyPKCS1v15(&cert.PrivateKey.(*rsa.PrivateKey).PublicKey, hashType, classicDigest, x.ClassicSignature))
			_, err = x.Verify(false)
			require.NoError(t, err)
		})
	}
}

func signPackage(t *testing.T, cert *certloader.Certificate, hashType crypto.Hash) *bytes.Reader {
	t.Helper()
	pkg, err := os.ReadFile("../../../functest/packages/dummy.pkg")
	require.NoError(t, err)
	patch, _, err := Sign(context.Background(), bytes.NewReader(pkg), cert, hashType)
	require.NoError(t, err)

	var signed []byte
	pos := int64(0)
	for i, p := range patch.Patches {
		signed = append(signed, pkg[pos:p.Offset]...)
		signed = append(signed, patch.Blobs[i]...)
		pos = p.Offset + int64(p.OldSize)
	}
	signed = append(signed, pkg[pos:]...)
	return bytes.NewReader(signed)
}

func testCertificate(t *testing.T) *certloader.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "xar test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return &certloader.Certificate{Leaf: leaf, Certificates: []*x509.Certificate{leaf}, PrivateKey: key}
}
