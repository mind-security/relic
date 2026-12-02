package macho

import (
	"context"
	"fmt"
	"io"
	"os"

	"github.com/mind-security/relic/v8/lib/binpatch"
	"github.com/mind-security/relic/v8/lib/certloader"
	"github.com/mind-security/relic/v8/lib/fruit/csblob"
	"github.com/mind-security/relic/v8/lib/fruit/machos"
	"github.com/mind-security/relic/v8/lib/magic"
	"github.com/mind-security/relic/v8/lib/pkcs9"
	"github.com/mind-security/relic/v8/signers"
)

var signer = &signers.Signer{
	Name:      "mach-o",
	Magic:     magic.FileTypeMachO,
	CertTypes: signers.CertTypeX509,
	Transform: transform,
	Sign:      sign,
	Verify:    verifyMachoFile,
}

func init() {
	addFlags(signer)
	signers.Register(signer)
}

func addFlags(s *signers.Signer) {
	s.Flags().String("bundle-id", "", "(Apple) app bundle ID")
	s.Flags().String("info-plist", "", "(Apple) Info.plist file to bind to the signature")
	s.Flags().String("entitlements", "", "(Apple) entitlements file to embed")
	s.Flags().Bool("hardened-runtime", true, "(Apple) enable hardened runtime")
	s.Flags().String("requirements", "", "(Apple) requirements file to embed (binary only)")
	s.Flags().String("resources", "", "(Apple) CodeResources file to bind to the signature")
}

var fileArgs = []string{"info-plist", "entitlements", "requirements", "resources"}

func sign(r io.Reader, cert *certloader.Certificate, opts signers.SignOpts) ([]byte, error) {
	return signWith(machos.Sign, r, cert, opts)
}

type signFunc func(context.Context, io.Reader, *certloader.Certificate, *csblob.SignatureParams) (*binpatch.PatchSet, *pkcs9.TimestampedSignature, error)

func signWith(signExec signFunc, r io.Reader, cert *certloader.Certificate, opts signers.SignOpts) ([]byte, error) {
	args, exec, err := extractFiles(r)
	if err != nil {
		return nil, err
	}
	params := &csblob.SignatureParams{
		HashFunc:        opts.Hash,
		SigningIdentity: opts.Flags.GetString("bundle-id"),
	}
	if v := args["info-plist"]; v != nil {
		params.InfoPlist = v
	}
	if v := args["entitlements"]; v != nil {
		params.Entitlement = v
	}
	if v := args["requirements"]; v != nil {
		params.Requirements = v
	}
	if v := args["resources"]; v != nil {
		params.Resources = v
	}
	if opts.Flags.GetBool("hardened-runtime") {
		params.Flags |= csblob.FlagRuntime
	}
	patch, tsig, err := signExec(opts.Context(), exec, cert, params)
	if err != nil {
		return nil, err
	}
	opts.Audit.Attributes["mach-o.bundle-id"] = params.SigningIdentity
	opts.Audit.Attributes["mach-o.team-id"] = params.TeamIdentifier
	opts.Audit.SetCounterSignature(tsig.CounterSignature)
	return opts.SetBinPatch(patch)
}

func verifyMachoFile(f *os.File, opts signers.VerifyOpts) ([]*signers.Signature, error) {
	sig, err := verifyMacho(f, nil, nil, opts)
	if err != nil {
		return nil, err
	}
	return []*signers.Signature{sig}, nil
}

func verifyMacho(r io.ReaderAt, infoPlist, resources []byte, opts signers.VerifyOpts) (*signers.Signature, error) {
	sig, err := machos.Verify(r, infoPlist, resources, opts.NoDigests)
	if err != nil {
		return nil, err
	}
	si := sig.Blob.Directories[0].SigningIdentity
	if t := sig.Blob.Directories[0].TeamIdentifier; t != "" {
		si += fmt.Sprintf("[TeamID:%s]", t)
	}
	if len(sig.Blob.NotaryTicket) > 0 {
		si += "[HasNotaryTicket]"
	}
	if sig.Blob.Directories[0].Header.Flags&csblob.FlagRuntime != 0 {
		si += "[HardenedRuntime]"
	}
	for _, unk := range sig.Blob.Unknowns {
		si += fmt.Sprintf("[Unknown:%x.%x]", unk[:4], unk[4:8])
	}
	return &signers.Signature{
		Hash:          sig.HashFunc,
		X509Signature: sig.Signature,
		SigInfo:       si,
	}, nil
}
