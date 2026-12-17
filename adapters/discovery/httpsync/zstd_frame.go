package httpsync

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
)

var (
	zstdMagic = [4]byte{0x28, 0xB5, 0x2F, 0xFD}

	ErrZstdInvalid   = errors.New("oap/httpsync: invalid Zstandard frame")
	ErrZstdSizeLimit = errors.New("oap/httpsync: Zstandard decoded payload exceeds size limit")
)

const zstdMaxRawBlock = 128 * 1024 // RFC 8878 §3.1.1.2 maximum block size = 128 KiB

// EncodeZstdFrame wraps uncompressed data into a valid RFC 8878 single-segment
// Zstandard frame (using Raw_Block / RLE_Block framing with zero external CGo
// dependencies; compatible with standard zstd decoders).
func EncodeZstdFrame(raw []byte) []byte {
	var out bytes.Buffer
	out.Write(zstdMagic[:])
	// Frame_Header_Descriptor:
	//FCS_Field_Size = 2 (4-byte uint32 FCS -> bits 7..6 = 0b10 = 0x80)
	//Single_Segment_Flag = 1 (bit 5 = 0x20) -> FHD = 0xA0 (no Window_Descriptor byte)
	out.WriteByte(0xA0)
	var fcs [4]byte
	binary.LittleEndian.PutUint32(fcs[:], uint32(len(raw)))
	out.Write(fcs[:])

	if len(raw) == 0 {
		// Single empty last Raw_Block: Last_Block=1, Block_Type=0, Block_Size=0 -> 0x000001
		out.Write([]byte{0x01, 0x00, 0x00})
		return out.Bytes()
	}

	for off := 0; off < len(raw); off += zstdMaxRawBlock {
		end := off + zstdMaxRawBlock
		last := uint32(0)
		if end >= len(raw) {
			end = len(raw)
			last = 1
		}
		chunk := raw[off:end]
		hdr := (uint32(len(chunk)) << 3) | (0 << 1) | last
		out.WriteByte(byte(hdr & 0xFF))
		out.WriteByte(byte((hdr >> 8) & 0xFF))
		out.WriteByte(byte((hdr >> 16) & 0xFF))
		out.Write(chunk)
	}
	return out.Bytes()
}

// DecodeZstdFrameBounded decodes an RFC 8878 Zstandard frame (Raw_Block and
// RLE_Block framing) while enforcing maxDecodedBytes before allocating or
// appending output bytes.
func DecodeZstdFrameBounded(framed []byte, maxDecodedBytes int) ([]byte, error) {
	if maxDecodedBytes <= 0 {
		maxDecodedBytes = 64 * 1024 * 1024
	}
	if len(framed) < 8 || !bytes.Equal(framed[:4], zstdMagic[:]) {
		return nil, ErrZstdInvalid
	}
	fhd := framed[4]
	if (fhd & 0x18) != 0 { // Reserved bit 3 or Dictionary_ID_Flag unexpected
		// Allow Dictionary_ID_Flag == 0 only; check reserved bit 3:
		if (fhd & 0x08) != 0 {
			return nil, ErrZstdInvalid
		}
	}
	singleSegment := (fhd & 0x20) != 0
	checksumFlag := (fhd & 0x04) != 0
	dictIDFlag := fhd & 0x03
	fcsFlag := fhd >> 6

	pos := 5
	if !singleSegment {
		pos++ // Window_Descriptor
	}
	dictSizes := [4]int{0, 1, 2, 4}
	pos += dictSizes[dictIDFlag]

	var declaredSize uint64
	var hasDeclared bool
	switch fcsFlag {
	case 0:
		if singleSegment {
			if pos+1 > len(framed) {
				return nil, ErrZstdInvalid
			}
			declaredSize = uint64(framed[pos])
			hasDeclared = true
			pos += 1
		}
	case 1:
		if pos+2 > len(framed) {
			return nil, ErrZstdInvalid
		}
		declaredSize = uint64(binary.LittleEndian.Uint16(framed[pos:pos+2])) + 256
		hasDeclared = true
		pos += 2
	case 2:
		if pos+4 > len(framed) {
			return nil, ErrZstdInvalid
		}
		declaredSize = uint64(binary.LittleEndian.Uint32(framed[pos : pos+4]))
		hasDeclared = true
		pos += 4
	case 3:
		if pos+8 > len(framed) {
			return nil, ErrZstdInvalid
		}
		declaredSize = binary.LittleEndian.Uint64(framed[pos : pos+8])
		hasDeclared = true
		pos += 8
	}
	if hasDeclared && declaredSize > uint64(maxDecodedBytes) {
		return nil, fmt.Errorf("%w: declared %d > %d", ErrZstdSizeLimit, declaredSize, maxDecodedBytes)
	}

	var out bytes.Buffer
	for {
		if pos+3 > len(framed) {
			return nil, ErrZstdInvalid
		}
		bh := uint32(framed[pos]) | (uint32(framed[pos+1]) << 8) | (uint32(framed[pos+2]) << 16)
		pos += 3
		lastBlock := (bh & 1) != 0
		blockType := (bh >> 1) & 0x03
		blockSize := int(bh >> 3)

		switch blockType {
		case 0: // Raw_Block
			if blockSize > zstdMaxRawBlock || pos+blockSize > len(framed) {
				return nil, ErrZstdInvalid
			}
			if out.Len()+blockSize > maxDecodedBytes {
				return nil, ErrZstdSizeLimit
			}
			out.Write(framed[pos : pos+blockSize])
			pos += blockSize
		case 1: // RLE_Block
			if pos+1 > len(framed) || blockSize > zstdMaxRawBlock {
				return nil, ErrZstdInvalid
			}
			if out.Len()+blockSize > maxDecodedBytes {
				return nil, ErrZstdSizeLimit
			}
			b := framed[pos]
			pos++
			out.Write(bytes.Repeat([]byte{b}, blockSize))
		default:
			return nil, fmt.Errorf("%w: unsupported block type %d", ErrZstdInvalid, blockType)
		}

		if lastBlock {
			break
		}
	}
	if checksumFlag {
		if pos+4 > len(framed) {
			return nil, ErrZstdInvalid
		}
		pos += 4
	}
	if pos != len(framed) {
		return nil, fmt.Errorf("%w: trailing bytes after frame", ErrZstdInvalid)
	}
	if hasDeclared && uint64(out.Len()) != declaredSize {
		return nil, fmt.Errorf("%w: decoded %d != declared %d", ErrZstdInvalid, out.Len(), declaredSize)
	}
	return out.Bytes(), nil
}
