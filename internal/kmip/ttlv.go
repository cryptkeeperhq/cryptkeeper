package kmip

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"
)

// KMIP TTLV Item Types (OASIS KMIP Specification Section 9.1.1.2)
const (
	TypeStructure   byte = 0x01
	TypeInteger     byte = 0x02
	TypeLongInteger byte = 0x03
	TypeBigInteger  byte = 0x04
	TypeEnumeration byte = 0x05
	TypeBoolean     byte = 0x06
	TypeTextString  byte = 0x07
	TypeByteString  byte = 0x08
	TypeDateTime    byte = 0x09
	TypeInterval    byte = 0x0A
)

// Standard KMIP Tags (3-byte unsigned integers, 0x42xxxx)
const (
	TagAttribute                   uint32 = 0x420008
	TagAttributeName               uint32 = 0x42000A
	TagAttributeValue              uint32 = 0x42000B
	TagBatchCount                  uint32 = 0x42000D
	TagBatchItem                   uint32 = 0x42000F
	TagBlockCipherMode             uint32 = 0x420011
	TagCommonTemplateAttribute     uint32 = 0x42001F
	TagCryptographicAlgorithm      uint32 = 0x420028
	TagCryptographicLength         uint32 = 0x42002A
	TagCryptographicParameters     uint32 = 0x42002B
	TagCryptographicUsageMask      uint32 = 0x42002C
	TagHashingAlgorithm            uint32 = 0x420038
	TagIVCounterNonce              uint32 = 0x42003D
	TagKeyBlock                    uint32 = 0x420040
	TagKeyFormatType               uint32 = 0x420042
	TagKeyMaterial                 uint32 = 0x420043
	TagKeyValue                    uint32 = 0x420045
	TagName                        uint32 = 0x420053
	TagNameType                    uint32 = 0x420054
	TagNameValue                   uint32 = 0x420055
	TagObjectType                  uint32 = 0x420057
	TagOperation                   uint32 = 0x42005C
	TagPaddingMethod               uint32 = 0x42005F
	TagPrivateKey                  uint32 = 0x420064
	TagPrivateKeyTemplateAttribute uint32 = 0x420065
	TagProtocolVersion             uint32 = 0x420069
	TagProtocolVersionMajor        uint32 = 0x42006A
	TagProtocolVersionMinor        uint32 = 0x42006B
	TagPublicKey                   uint32 = 0x42006D
	TagPublicKeyTemplateAttribute  uint32 = 0x42006E
	TagPublicKeyUniqueID           uint32 = 0x42006F
	TagQueryFunction               uint32 = 0x420074
	TagRequestHeader               uint32 = 0x420077
	TagRequestMessage              uint32 = 0x420078
	TagRequestPayload              uint32 = 0x420079
	TagResponseHeader              uint32 = 0x42007A
	TagResponseMessage             uint32 = 0x42007B
	TagResponsePayload             uint32 = 0x42007C
	TagResultMessage               uint32 = 0x42007D
	TagResultReason                uint32 = 0x42007E
	TagResultStatus                uint32 = 0x42007F
	TagRevocationReason            uint32 = 0x420081
	TagRevocationReasonCode        uint32 = 0x420082
	TagServerInformation           uint32 = 0x420088
	TagState                       uint32 = 0x42008D
	TagSymmetricKey                uint32 = 0x42008F
	TagTemplateAttribute           uint32 = 0x420091
	TagTimeStamp                   uint32 = 0x420092
	TagUniqueIdentifier            uint32 = 0x420094
	TagValidityIndicator           uint32 = 0x42009B
	TagData                                  uint32 = 0x4200C2
	TagSignatureData                         uint32 = 0x4200C3
	TagDigestedData                          uint32 = 0x4200C5
	TagMACData                               uint32 = 0x4200C6
	TagPrivateKeyUniqueID                    uint32 = 0x420066
	TagVendorIdentification                  uint32 = 0x42009D
	TagServerName                            uint32 = 0x420089
	TagSaltLength                            uint32 = 0x42012D
	TagAuthenticatedEncryptionAdditionalData uint32 = 0x420131
	TagAuthenticatedEncryptionTag            uint32 = 0x420132
	TagTagLength                             uint32 = 0x420133
	TagAttributes                            uint32 = 0x420137 // KMIP 2.0/2.1 Attributes structure
	TagAlgorithmName               uint32 = 0x420140 // Legacy input alias
	TagVendorAlgorithmName         uint32 = 0x540140 // OASIS §9.1.3.1 vendor extension range (0x540000-0x54FFFF)
)

// KMIP Operations (Section 9.1.3.2.27)
const (
	OpCreate           uint32 = 0x00000001
	OpCreateKeyPair    uint32 = 0x00000002
	OpRegister         uint32 = 0x00000003
	OpRekey            uint32 = 0x00000004
	OpLocate           uint32 = 0x00000008
	OpGet              uint32 = 0x0000000A
	OpGetAttributes    uint32 = 0x0000000B
	OpGetAttributeList uint32 = 0x0000000C
	OpActivate         uint32 = 0x00000012
	OpRevoke           uint32 = 0x00000013
	OpDestroy          uint32 = 0x00000014
	OpQuery            uint32 = 0x00000018
	OpDiscoverVersions uint32 = 0x0000001E
	OpEncrypt          uint32 = 0x0000001F
	OpDecrypt          uint32 = 0x00000020
	OpSign             uint32 = 0x00000021
	OpSignatureVerify  uint32 = 0x00000022
	OpMAC              uint32 = 0x00000023
)

// KMIP Key Format Types (Section 9.1.3.2.3)
const (
	KeyFormatRaw   uint32 = 0x00000001
	KeyFormatX509  uint32 = 0x00000002
	KeyFormatPKCS1 uint32 = 0x00000003
	KeyFormatPKCS8 uint32 = 0x00000004
)

// KMIP Block Cipher Modes (Section 9.1.3.2.14)
const (
	BlockCipherModeCBC uint32 = 0x00000001
	BlockCipherModeGCM uint32 = 0x0000000E
)

// KMIP Padding Methods (Section 9.1.3.2.15)
const (
	PaddingMethodNone     uint32 = 0x00000001
	PaddingMethodOAEP     uint32 = 0x00000002
	PaddingMethodPKCS5    uint32 = 0x00000003
	PaddingMethodPSS      uint32 = 0x00000008
	PaddingMethodPKCS1v15 uint32 = 0x0000000A
)

// KMIP Hashing Algorithms (Section 9.1.3.2.16)
const (
	HashAlgSHA256 uint32 = 0x00000004
	HashAlgSHA384 uint32 = 0x00000005
	HashAlgSHA512 uint32 = 0x00000006
)

// KMIP Query Functions (Section 9.1.3.2.24)
const (
	QueryOperations        uint32 = 0x00000001
	QueryObjects           uint32 = 0x00000002
	QueryServerInformation uint32 = 0x00000003
)

// KMIP Name Types & Revocation Reason Codes
const (
	NameTypeUninterpretedTextString uint32 = 0x00000001
	RevocationKeyCompromise         uint32 = 0x00000002
	RevocationCACompromise          uint32 = 0x00000003
)

// KMIP Result Status
const (
	StatusSuccess         uint32 = 0x00000000
	StatusOperationFailed uint32 = 0x00000001
)

// KMIP Result Reasons
const (
	ReasonItemNotFound         uint32 = 0x00000001
	ReasonInvalidMessage       uint32 = 0x00000003
	ReasonOperationNotSupported uint32 = 0x00000005
	ReasonPermissionDenied     uint32 = 0x00000006
	ReasonGeneralFailure       uint32 = 0x0000000B
)

// KMIP Object Types
const (
	ObjSymmetricKey uint32 = 0x00000002
	ObjPublicKey    uint32 = 0x00000003
	ObjPrivateKey   uint32 = 0x00000004
)

// KMIP Cryptographic Algorithms (OASIS Standard + §9.1.3.2.13 Vendor Extensions)
const (
	KMIPAlgAES             uint32 = 0x00000003
	KMIPAlgRSA             uint32 = 0x00000004
	KMIPAlgHMACSHA256      uint32 = 0x00000008
	KMIPAlgECDSA           uint32 = 0x0000000F
	KMIPAlgChaCha20        uint32 = 0x00000025
	KMIPAlgEd25519         uint32 = 0x00000027
	// OASIS §9.1.3.2.13 Vendor Extension range (0x80000000-0x8FFFFFFF) for NIST FIPS 203/204 PQC
	KMIPAlgVendorMLKEM768       uint32 = 0x80000101
	KMIPAlgVendorMLKEM1024      uint32 = 0x80000102
	KMIPAlgVendorX25519MLKEM768 uint32 = 0x80000103
	KMIPAlgVendorMLDSA65        uint32 = 0x80000104
	KMIPAlgVendorMLDSA87        uint32 = 0x80000105
	// Legacy input aliases kept for backward compatibility with earlier samples
	KMIPAlgMLKEM768        uint32 = 0x00000030
	KMIPAlgMLKEM1024       uint32 = 0x00000031
	KMIPAlgX25519MLKEM768  uint32 = 0x00000032
	KMIPAlgMLDSA65         uint32 = 0x00000033
	KMIPAlgMLDSA87         uint32 = 0x00000034
)

// KMIP Key States
const (
	KMIPStatePreActive   uint32 = 0x00000001
	KMIPStateActive      uint32 = 0x00000002
	KMIPStateDeactivated uint32 = 0x00000003
	KMIPStateCompromised uint32 = 0x00000004
	KMIPStateDestroyed   uint32 = 0x00000005
)

// Item represents a decoded KMIP TTLV element.
type Item struct {
	Tag      uint32
	Type     byte
	IntVal   int32
	LongVal  int64
	EnumVal  uint32
	BoolVal  bool
	StrVal   string
	BytesVal []byte
	TimeVal  time.Time
	Children []Item
}

func Struct(tag uint32, children ...Item) Item {
	return Item{Tag: tag, Type: TypeStructure, Children: children}
}
func Int(tag uint32, v int32) Item      { return Item{Tag: tag, Type: TypeInteger, IntVal: v} }
func Enum(tag uint32, v uint32) Item    { return Item{Tag: tag, Type: TypeEnumeration, EnumVal: v} }
func Bool(tag uint32, v bool) Item      { return Item{Tag: tag, Type: TypeBoolean, BoolVal: v} }
func Text(tag uint32, v string) Item    { return Item{Tag: tag, Type: TypeTextString, StrVal: v} }
func Bytes(tag uint32, v []byte) Item   { return Item{Tag: tag, Type: TypeByteString, BytesVal: v} }
func DateTime(tag uint32, t time.Time) Item {
	return Item{Tag: tag, Type: TypeDateTime, TimeVal: t}
}

func (it Item) Find(tag uint32) (*Item, bool) {
	for i := range it.Children {
		if it.Children[i].Tag == tag {
			return &it.Children[i], true
		}
	}
	return nil, false
}

func (it Item) FindAll(tag uint32) []Item {
	var out []Item
	for _, c := range it.Children {
		if c.Tag == tag {
			out = append(out, c)
		}
	}
	return out
}

// Encode serializes a TTLV Item into its OASIS KMIP wire representation.
func Encode(it Item) ([]byte, error) {
	var buf bytes.Buffer
	if err := encodeInto(&buf, it); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func encodeInto(buf *bytes.Buffer, it Item) error {
	// 3-byte tag (big-endian) + 1-byte type
	buf.WriteByte(byte((it.Tag >> 16) & 0xFF))
	buf.WriteByte(byte((it.Tag >> 8) & 0xFF))
	buf.WriteByte(byte(it.Tag & 0xFF))
	buf.WriteByte(it.Type)

	switch it.Type {
	case TypeStructure:
		var childBuf bytes.Buffer
		for _, c := range it.Children {
			if err := encodeInto(&childBuf, c); err != nil {
				return err
			}
		}
		var lenBytes [4]byte
		binary.BigEndian.PutUint32(lenBytes[:], uint32(childBuf.Len()))
		buf.Write(lenBytes[:])
		buf.Write(childBuf.Bytes())

	case TypeInteger:
		var hdr [12]byte
		binary.BigEndian.PutUint32(hdr[0:4], 4)
		binary.BigEndian.PutUint32(hdr[4:8], uint32(it.IntVal))
		buf.Write(hdr[:]) // 4-byte value + 4-byte zero padding

	case TypeEnumeration:
		var hdr [12]byte
		binary.BigEndian.PutUint32(hdr[0:4], 4)
		binary.BigEndian.PutUint32(hdr[4:8], it.EnumVal)
		buf.Write(hdr[:])

	case TypeLongInteger:
		var hdr [12]byte
		binary.BigEndian.PutUint32(hdr[0:4], 8)
		binary.BigEndian.PutUint64(hdr[4:12], uint64(it.LongVal))
		buf.Write(hdr[:])

	case TypeBoolean:
		var hdr [12]byte
		binary.BigEndian.PutUint32(hdr[0:4], 8)
		if it.BoolVal {
			binary.BigEndian.PutUint64(hdr[4:12], 1)
		}
		buf.Write(hdr[:])

	case TypeDateTime:
		var hdr [12]byte
		binary.BigEndian.PutUint32(hdr[0:4], 8)
		binary.BigEndian.PutUint64(hdr[4:12], uint64(it.TimeVal.Unix()))
		buf.Write(hdr[:])

	case TypeTextString:
		raw := []byte(it.StrVal)
		writePaddedBytes(buf, raw)

	case TypeByteString:
		writePaddedBytes(buf, it.BytesVal)

	default:
		return fmt.Errorf("kmip: unsupported TTLV type 0x%02x", it.Type)
	}
	return nil
}

func writePaddedBytes(buf *bytes.Buffer, raw []byte) {
	var lenBytes [4]byte
	binary.BigEndian.PutUint32(lenBytes[:], uint32(len(raw)))
	buf.Write(lenBytes[:])
	buf.Write(raw)
	if rem := len(raw) % 8; rem != 0 {
		pad := make([]byte, 8-rem)
		buf.Write(pad)
	}
}

const maxTTLVDepth = 32

// Decode reads a single TTLV Item (including nested Structures, capped at maxTTLVDepth) from r.
func Decode(r io.Reader) (Item, error) {
	return decodeDepth(r, 0)
}

func decodeDepth(r io.Reader, depth int) (Item, error) {
	if depth > maxTTLVDepth {
		return Item{}, errors.New("kmip: TTLV nesting depth exceeds limit")
	}
	var hdr [8]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return Item{}, err
	}

	tag := uint32(hdr[0])<<16 | uint32(hdr[1])<<8 | uint32(hdr[2])
	typ := hdr[3]
	length := binary.BigEndian.Uint32(hdr[4:8])

	if length > 16*1024*1024 {
		return Item{}, errors.New("kmip: TTLV item exceeds 16 MiB limit")
	}

	it := Item{Tag: tag, Type: typ}

	switch typ {
	case TypeStructure:
		payload := make([]byte, length)
		if _, err := io.ReadFull(r, payload); err != nil {
			return Item{}, err
		}
		cr := bytes.NewReader(payload)
		for cr.Len() > 0 {
			child, err := decodeDepth(cr, depth+1)
			if err != nil {
				return Item{}, err
			}
			it.Children = append(it.Children, child)
		}

	case TypeInteger:
		var val [8]byte
		if _, err := io.ReadFull(r, val[:]); err != nil {
			return Item{}, err
		}
		it.IntVal = int32(binary.BigEndian.Uint32(val[0:4]))

	case TypeEnumeration:
		var val [8]byte
		if _, err := io.ReadFull(r, val[:]); err != nil {
			return Item{}, err
		}
		it.EnumVal = binary.BigEndian.Uint32(val[0:4])

	case TypeLongInteger:
		var val [8]byte
		if _, err := io.ReadFull(r, val[:]); err != nil {
			return Item{}, err
		}
		it.LongVal = int64(binary.BigEndian.Uint64(val[:]))

	case TypeBoolean:
		var val [8]byte
		if _, err := io.ReadFull(r, val[:]); err != nil {
			return Item{}, err
		}
		it.BoolVal = binary.BigEndian.Uint64(val[:]) != 0

	case TypeDateTime:
		var val [8]byte
		if _, err := io.ReadFull(r, val[:]); err != nil {
			return Item{}, err
		}
		it.TimeVal = time.Unix(int64(binary.BigEndian.Uint64(val[:])), 0).UTC()

	case TypeTextString, TypeByteString:
		paddedLen := int(length)
		if rem := paddedLen % 8; rem != 0 {
			paddedLen += 8 - rem
		}
		raw := make([]byte, paddedLen)
		if _, err := io.ReadFull(r, raw); err != nil {
			return Item{}, err
		}
		if typ == TypeTextString {
			it.StrVal = string(raw[:length])
		} else {
			it.BytesVal = raw[:length]
		}

	default:
		return Item{}, fmt.Errorf("kmip: unsupported TTLV type 0x%02x", typ)
	}

	return it, nil
}
