package machos

import (
	"bytes"
	"context"
	"debug/macho"
	"encoding/binary"
	"fmt"
	"io"
	"math"

	"github.com/mind-security/relic/v8/lib/binpatch"
	"github.com/mind-security/relic/v8/lib/certloader"
	"github.com/mind-security/relic/v8/lib/fruit/csblob"
	"github.com/mind-security/relic/v8/lib/pkcs9"
)

const (
	fatHeaderSize     = 8
	fatArchHeaderSize = 20
)

// SignFat signs each architecture of a universal Mach-O file and returns a patch that replaces the whole file, since every
// slice's signature changes its size and moves the slices after it.
func SignFat(ctx context.Context, r io.Reader, cert *certloader.Certificate, params *csblob.SignatureParams) (*binpatch.PatchSet, *pkcs9.TimestampedSignature, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, nil, fmt.Errorf("io.ReadAll: %w", err)
	}
	fat, err := macho.NewFatFile(bytes.NewReader(data))
	if err != nil {
		return nil, nil, fmt.Errorf("macho.NewFatFile: %w", err)
	}

	slices := make([][]byte, len(fat.Arches))
	var tsig *pkcs9.TimestampedSignature
	for i, arch := range fat.Arches {
		end := uint64(arch.Offset) + uint64(arch.Size)
		if end > uint64(len(data)) {
			return nil, nil, fmt.Errorf("%s slice ends at %d, past the end of the file", arch.Cpu, end)
		}
		slice := data[arch.Offset:end]

		// Sign fills unset parameters from the slice's old signature, and those differ per architecture.
		archParams := *params
		patch, archTsig, err := Sign(ctx, bytes.NewReader(slice), cert, &archParams)
		if err != nil {
			return nil, nil, fmt.Errorf("Sign %s: %w", arch.Cpu, err)
		}
		slices[i], err = applyPatch(slice, patch)
		if err != nil {
			return nil, nil, fmt.Errorf("applyPatch %s: %w", arch.Cpu, err)
		}
		params.TeamIdentifier = archParams.TeamIdentifier
		tsig = archTsig
	}

	out, err := buildFat(fat.Arches, slices)
	if err != nil {
		return nil, nil, fmt.Errorf("buildFat: %w", err)
	}
	patch := binpatch.New()
	patch.Add(0, int64(len(data)), out)
	return patch, tsig, nil
}

func applyPatch(data []byte, patch *binpatch.PatchSet) ([]byte, error) {
	var out []byte
	pos := int64(0)
	for i, p := range patch.Patches {
		if p.Offset < pos || p.Offset+int64(p.OldSize) > int64(len(data)) {
			return nil, fmt.Errorf("patch at %d is out of order or past the end of the data", p.Offset)
		}
		out = append(out, data[pos:p.Offset]...)
		out = append(out, patch.Blobs[i]...)
		pos = p.Offset + int64(p.OldSize)
	}
	return append(out, data[pos:]...), nil
}

// buildFat lays out the slices in order, each at its architecture's alignment, as lipo does.
func buildFat(arches []macho.FatArch, slices [][]byte) ([]byte, error) {
	headers := make([]macho.FatArchHeader, len(arches))
	offset := int64(fatHeaderSize + fatArchHeaderSize*len(arches))
	for i, arch := range arches {
		offset = align(offset, int64(1)<<arch.Align)
		end := offset + int64(len(slices[i]))
		if end > math.MaxUint32 {
			return nil, fmt.Errorf("%s slice ends at %d, past the 4 GiB limit of a universal file", arch.Cpu, end)
		}
		headers[i] = arch.FatArchHeader
		headers[i].Offset = uint32(offset)
		headers[i].Size = uint32(len(slices[i]))
		offset = end
	}

	out := make([]byte, offset)
	binary.BigEndian.PutUint32(out[0:], macho.MagicFat)
	binary.BigEndian.PutUint32(out[4:], uint32(len(arches)))
	for i, h := range headers {
		entry := out[fatHeaderSize+fatArchHeaderSize*i:]
		binary.BigEndian.PutUint32(entry[0:], uint32(h.Cpu))
		binary.BigEndian.PutUint32(entry[4:], h.SubCpu)
		binary.BigEndian.PutUint32(entry[8:], h.Offset)
		binary.BigEndian.PutUint32(entry[12:], h.Size)
		binary.BigEndian.PutUint32(entry[16:], h.Align)
		copy(out[h.Offset:], slices[i])
	}
	return out, nil
}
