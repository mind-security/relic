package machos

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"debug/macho"
	"math/big"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/mind-security/relic/v8/lib/certloader"
	"github.com/mind-security/relic/v8/lib/fruit/csblob"
)

const fatApp = "../../../functest/packages/fatfile.app/Contents/"

func TestSignFat(t *testing.T) {
	t.Parallel()
	exec, err := os.ReadFile(fatApp + "MacOS/dummy")
	require.NoError(t, err)
	infoPlist, err := os.ReadFile(fatApp + "Info.plist")
	require.NoError(t, err)
	resources, err := os.ReadFile(fatApp + "_CodeSignature/CodeResources")
	require.NoError(t, err)
	original, err := macho.NewFatFile(bytes.NewReader(exec))
	require.NoError(t, err)

	params := &csblob.SignatureParams{
		HashFunc:        crypto.SHA256,
		SigningIdentity: "io.mind.test",
		InfoPlist:       infoPlist,
		Resources:       resources,
		Flags:           csblob.FlagRuntime,
	}
	patch, tsig, err := SignFat(context.Background(), bytes.NewReader(exec), testCertificate(t), params)
	require.NoError(t, err)
	require.NotNil(t, tsig)
	signed, err := applyPatch(exec, patch)
	require.NoError(t, err)

	got, err := macho.NewFatFile(bytes.NewReader(signed))
	require.NoError(t, err)
	require.Len(t, got.Arches, len(original.Arches))
	for i, arch := range got.Arches {
		require.Equal(t, original.Arches[i].Cpu, arch.Cpu)
		require.Equal(t, original.Arches[i].SubCpu, arch.SubCpu)
		require.Equal(t, original.Arches[i].Align, arch.Align)
		require.Zero(t, arch.Offset%(1<<arch.Align))

		slice := bytes.NewReader(signed[arch.Offset : arch.Offset+arch.Size])
		sig, err := Verify(slice, infoPlist, resources, false)
		require.NoError(t, err, arch.Cpu.String())
		require.Equal(t, "io.mind.test", sig.Blob.Directories[0].SigningIdentity)
		require.NotZero(t, sig.Blob.Directories[0].Header.Flags&csblob.FlagRuntime)
	}
}

func TestSignFat_notFat(t *testing.T) {
	t.Parallel()
	exec, err := os.ReadFile("../../../functest/packages/slimfile.app/dummyapp")
	require.NoError(t, err)

	_, _, err = SignFat(context.Background(), bytes.NewReader(exec), testCertificate(t), &csblob.SignatureParams{HashFunc: crypto.SHA256})
	require.ErrorIs(t, err, macho.ErrNotFat)
}

func testCertificate(t *testing.T) *certloader.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "mach-o test"},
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
