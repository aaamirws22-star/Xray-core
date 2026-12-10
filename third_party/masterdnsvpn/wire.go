package masterdnsvpn

import (
	"fmt"

	"github.com/xtls/xray-core/third_party/masterdnsvpn/internal/dnsparser"
	"github.com/xtls/xray-core/third_party/masterdnsvpn/internal/enums"
	"github.com/xtls/xray-core/third_party/masterdnsvpn/internal/security"
	"github.com/xtls/xray-core/third_party/masterdnsvpn/internal/vpnproto"
)

const (
	// These are the constants used by the upstream client, not tunable guesses.
	dnsTXTType  = uint16(enums.DNS_RECORD_TYPE_TXT)
	dnsEDNSSize = uint16(4096)
)

// EncodeQueryPayload applies the upstream encryption and DNS label encoding
// to an already-framed MasterDnsVPN packet. The method-5 key derivation,
// AES-GCM nonce/ciphertext layout, and lower-base36 alphabet are implemented
// by the original internal/security and internal/basecodec packages.
func EncodeQueryPayload(method int, rawKey string, frame []byte) ([]byte, error) {
	codec, err := security.NewCodec(method, rawKey)
	if err != nil {
		return nil, err
	}
	return codec.EncryptAndEncodeBytes(frame)
}

// DecodeQueryPayload performs the upstream lower-base36 decode and decryption.
func DecodeQueryPayload(method int, rawKey string, encoded []byte) ([]byte, error) {
	codec, err := security.NewCodec(method, rawKey)
	if err != nil {
		return nil, err
	}
	return codec.DecodeAndDecrypt(encoded)
}

// BuildTXTQuery wraps encoded frame bytes in the exact upstream DNS question
// format (TXT/IN, RD=1, EDNS UDP size 4096, and the client's DNS name rules).
func BuildTXTQuery(domain string, encodedFrame []byte) ([]byte, error) {
	return dnsparser.BuildTunnelTXTQuestionPacket(domain, encodedFrame, dnsTXTType, dnsEDNSSize)
}

// ParseTXTResponse uses the upstream DNS response parser, including its
// response-fragment assembly and optional base64 response mode.
func ParseTXTResponse(packet []byte, baseEncoded bool) (DecodedFrame, error) {
	decoded, err := dnsparser.ExtractVPNResponse(packet, baseEncoded)
	if err != nil {
		return DecodedFrame{}, err
	}
	return DecodedFrame{
		SessionID: decoded.SessionID, PacketType: decoded.PacketType,
		SessionCookie: decoded.SessionCookie, StreamID: decoded.StreamID,
		SequenceNum: decoded.SequenceNum, FragmentID: decoded.FragmentID,
		TotalFragments: decoded.TotalFragments, Payload: append([]byte(nil), decoded.Payload...),
	}, nil
}

// BuildFrame delegates packet-header, optional-extension and integrity-byte
// construction to the upstream vpnproto builder.
func BuildFrame(frame Frame) ([]byte, error) {
	return vpnproto.BuildRawAuto(vpnproto.BuildOptions{
		SessionID: frame.SessionID, PacketType: frame.PacketType,
		SessionCookie: frame.SessionCookie, StreamID: frame.StreamID,
		SequenceNum: frame.SequenceNum, FragmentID: frame.FragmentID,
		TotalFragments: frame.TotalFragments, CompressionType: frame.CompressionType,
		Payload: frame.Payload,
	}, 0)
}

// Frame is a public projection of the upstream packet-builder inputs.
type Frame struct {
	SessionID       uint8
	PacketType      uint8
	SessionCookie   uint8
	StreamID        uint16
	SequenceNum     uint16
	FragmentID      uint8
	TotalFragments  uint8
	CompressionType uint8
	Payload         []byte
}

// DecodedFrame contains the fields extracted by the upstream DNS and VPN
// parsers. Compression inflation remains performed by the upstream parser.
type DecodedFrame struct {
	SessionID      uint8
	PacketType     uint8
	SessionCookie  uint8
	StreamID       uint16
	SequenceNum    uint16
	FragmentID     uint8
	TotalFragments uint8
	Payload        []byte
}

// BuildEncryptedTXTQuery composes the original raw packet framing, method
// encryption, lower-base36 encoding, and DNS TXT question builder.
func BuildEncryptedTXTQuery(domain string, method int, rawKey string, frame Frame) ([]byte, error) {
	raw, err := BuildFrame(frame)
	if err != nil {
		return nil, fmt.Errorf("masterdnsvpn: build VPN frame: %w", err)
	}
	encoded, err := EncodeQueryPayload(method, rawKey, raw)
	if err != nil {
		return nil, fmt.Errorf("masterdnsvpn: encode/encrypt VPN frame: %w", err)
	}
	return BuildTXTQuery(domain, encoded)
}
