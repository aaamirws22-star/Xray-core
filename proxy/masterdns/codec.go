package masterdns

import upstream "github.com/xtls/xray-core/third_party/masterdnsvpn"

// encodeTunnelQuery is a thin adapter over the upstream MasterDnsVPN wire
// implementation. Method 5 uses SHA-256(raw key) as the AES-256 key, a
// cryptographically random 12-byte GCM nonce prepended to sealed ciphertext,
// and the upstream lower-base36 label alphabet. TXT/IN and EDNS sizing are
// likewise delegated to the original DNS packet builder.
func encodeTunnelQuery(domain string, method int, key string, frame upstream.Frame) ([]byte, error) {
	return upstream.BuildEncryptedTXTQuery(domain, method, key, frame)
}

// decodeTunnelResponse delegates DNS TXT parsing, split-answer reconstruction,
// VPN header validation, decompression, and response-mode handling to the
// upstream parser. Server response frames use their source-defined response
// encoding and are not re-encrypted by this adapter.
func decodeTunnelResponse(message []byte, baseEncoded bool) (upstream.DecodedFrame, error) {
	return upstream.ParseTXTResponse(message, baseEncoded)
}
