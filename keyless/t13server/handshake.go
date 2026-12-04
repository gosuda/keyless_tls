package t13server

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	handshakeTypeClientHello         = 0x01
	handshakeTypeServerHello         = 0x02
	handshakeTypeEncryptedExtensions = 0x08
	handshakeTypeCertificate         = 0x0b
	handshakeTypeCertificateVerify   = 0x0f
	handshakeTypeFinished            = 0x14

	extensionServerName          = 0x0000
	extensionSupportedGroups     = 0x000a
	extensionSignatureAlgorithms = 0x000d
	extensionALPN                = 0x0010
	extensionSupportedVersions   = 0x002b
	extensionKeyShare            = 0x0033

	groupCurveP256          = uint16(tls.CurveP256)          // 0x0017
	groupCurveP384          = uint16(tls.CurveP384)          // 0x0018
	groupX25519             = uint16(tls.X25519)             // 0x001d
	groupSecP256r1MLKEM768  = uint16(tls.SecP256r1MLKEM768)  // 0x11eb
	groupX25519MLKEM768     = uint16(tls.X25519MLKEM768)     // 0x11ec
	groupSecP384r1MLKEM1024 = uint16(tls.SecP384r1MLKEM1024) // 0x11ed
	versionTLS13            = 0x0304

	// Supported signature schemes
	SignatureSchemeECDSAP256SHA256 = 0x0403
	SignatureSchemeECDSAP384SHA384 = 0x0503
	SignatureSchemeECDSAP521SHA512 = 0x0603
	SignatureSchemeRSAPSSSHA256    = 0x0804
	SignatureSchemeRSAPSSSHA384    = 0x0805
	SignatureSchemeRSAPSSSHA512    = 0x0806
	SignatureSchemeEd25519         = 0x0807

	ecdhP256PointSize   = 65
	ecdhP384PointSize   = 97
	ecdhX25519PointSize = 32
)

// serverKeySharePreference orders key exchange groups with post-quantum hybrids
// strictly preferred over classical groups.
var serverKeySharePreference = []uint16{
	groupSecP384r1MLKEM1024,
	groupX25519MLKEM768,
	groupSecP256r1MLKEM768,
	groupX25519,
	groupCurveP384,
	groupCurveP256,
}

type clientHelloInfo struct {
	raw              []byte
	random           []byte
	legacySessionID  []byte
	serverName       string
	alpnProtocols    []string
	signatureSchemes []uint16
	keyShares        map[uint16][]byte
	hasTLS13Version  bool
	hasAES128GCM     bool
}

func (ch *clientHelloInfo) hasSignatureScheme(scheme uint16) bool {
	for _, s := range ch.signatureSchemes {
		if s == scheme {
			return true
		}
	}
	return false
}

func parseClientHello(data []byte) (*clientHelloInfo, error) {
	if len(data) < 4 {
		return nil, errors.New("client hello too short")
	}
	if data[0] != handshakeTypeClientHello {
		return nil, fmt.Errorf("unexpected handshake type %x, want ClientHello (0x01)", data[0])
	}
	msgLen := int(data[1])<<16 | int(data[2])<<8 | int(data[3])
	if len(data) < 4+msgLen {
		return nil, errors.New("incomplete client hello message")
	}

	payload := data[4 : 4+msgLen]
	pos := 0

	// legacy_version (2 bytes)
	if len(payload) < pos+2 {
		return nil, errors.New("truncated client hello (version)")
	}
	pos += 2

	// random (32 bytes)
	if len(payload) < pos+32 {
		return nil, errors.New("truncated client hello (random)")
	}
	random := payload[pos : pos+32]
	pos += 32

	// legacy_session_id (1 byte len + bytes)
	if len(payload) < pos+1 {
		return nil, errors.New("truncated client hello (session id len)")
	}
	sessionIDLen := int(payload[pos])
	pos++
	if len(payload) < pos+sessionIDLen {
		return nil, errors.New("truncated client hello (session id)")
	}
	sessionID := payload[pos : pos+sessionIDLen]
	pos += sessionIDLen

	// cipher_suites (2 bytes len + bytes)
	if len(payload) < pos+2 {
		return nil, errors.New("truncated client hello (cipher suites len)")
	}
	cipherSuitesLen := int(binary.BigEndian.Uint16(payload[pos : pos+2]))
	pos += 2
	if len(payload) < pos+cipherSuitesLen {
		return nil, errors.New("truncated client hello (cipher suites)")
	}
	hasAES128GCM := false
	csBytes := payload[pos : pos+cipherSuitesLen]
	for i := 0; i+2 <= len(csBytes); i += 2 {
		if binary.BigEndian.Uint16(csBytes[i:i+2]) == 0x1301 {
			hasAES128GCM = true
		}
	}
	pos += cipherSuitesLen

	// legacy_compression_methods (1 byte len + bytes)
	if len(payload) < pos+1 {
		return nil, errors.New("truncated client hello (compression len)")
	}
	compressionLen := int(payload[pos])
	pos++
	if len(payload) < pos+compressionLen {
		return nil, errors.New("truncated client hello (compression)")
	}
	pos += compressionLen

	// extensions
	if len(payload) < pos+2 {
		return nil, errors.New("missing extensions in client hello")
	}
	extTotalLen := int(binary.BigEndian.Uint16(payload[pos : pos+2]))
	pos += 2
	if len(payload) < pos+extTotalLen {
		return nil, errors.New("truncated client hello extensions")
	}

	extData := payload[pos : pos+extTotalLen]
	info := &clientHelloInfo{
		raw:             data[:4+msgLen],
		random:          random,
		legacySessionID: sessionID,
		hasAES128GCM:    hasAES128GCM,
	}

	extPos := 0
	for extPos+4 <= len(extData) {
		extType := binary.BigEndian.Uint16(extData[extPos : extPos+2])
		extLen := int(binary.BigEndian.Uint16(extData[extPos+2 : extPos+4]))
		extPos += 4
		if extPos+extLen > len(extData) {
			return nil, errors.New("malformed extension length")
		}
		body := extData[extPos : extPos+extLen]
		extPos += extLen

		switch extType {
		case extensionSupportedVersions:
			// List of versions: 1 byte len + list of uint16
			if len(body) >= 1 {
				vLen := int(body[0])
				for i := 1; i+2 <= 1+vLen && i+2 <= len(body); i += 2 {
					ver := binary.BigEndian.Uint16(body[i : i+2])
					if ver == versionTLS13 {
						info.hasTLS13Version = true
					}
				}
			}
		case extensionKeyShare:
			// client_shares: 2 bytes len + list of (group uint16, len uint16, key_exchange bytes)
			if len(body) >= 2 {
				sharesLen := int(binary.BigEndian.Uint16(body[:2]))
				sPos := 2
				seenGroups := make(map[uint16]struct{})
				for sPos+4 <= 2+sharesLen && sPos+4 <= len(body) {
					grp := binary.BigEndian.Uint16(body[sPos : sPos+2])
					kLen := int(binary.BigEndian.Uint16(body[sPos+2 : sPos+4]))
					sPos += 4
					if sPos+kLen > len(body) {
						break
					}
					if _, dup := seenGroups[grp]; dup {
						return nil, fmt.Errorf("duplicate client key share for group 0x%04x", grp)
					}
					seenGroups[grp] = struct{}{}
					if expectedLen, supported := expectedClientKeyShareLen(grp); supported && kLen == expectedLen {
						if info.keyShares == nil {
							info.keyShares = make(map[uint16][]byte)
						}
						info.keyShares[grp] = body[sPos : sPos+kLen]
					}
					sPos += kLen
				}
			}
		case extensionServerName:
			// server_name_list: 2 bytes len + list of (name_type byte, name_len uint16, name)
			if len(body) >= 2 {
				snLen := int(binary.BigEndian.Uint16(body[:2]))
				sPos := 2
				for sPos+3 <= 2+snLen && sPos+3 <= len(body) {
					nameType := body[sPos]
					nameLen := int(binary.BigEndian.Uint16(body[sPos+1 : sPos+3]))
					sPos += 3
					if sPos+nameLen > len(body) {
						break
					}
					if nameType == 0 { // host_name
						info.serverName = string(body[sPos : sPos+nameLen])
					}
					sPos += nameLen
				}
			}
		case extensionALPN:
			// protocol_name_list: 2 bytes len + list of (proto_len byte, proto_name)
			if len(body) >= 2 {
				alpnLen := int(binary.BigEndian.Uint16(body[:2]))
				aPos := 2
				for aPos < 2+alpnLen && aPos < len(body) {
					pLen := int(body[aPos])
					aPos++
					if aPos+pLen > len(body) {
						break
					}
					info.alpnProtocols = append(info.alpnProtocols, string(body[aPos:aPos+pLen]))
					aPos += pLen
				}
			}
		case extensionSignatureAlgorithms:
			// 2 bytes len + list of uint16
			if len(body) >= 2 {
				saLen := int(binary.BigEndian.Uint16(body[:2]))
				for i := 2; i+2 <= 2+saLen && i+2 <= len(body); i += 2 {
					scheme := binary.BigEndian.Uint16(body[i : i+2])
					info.signatureSchemes = append(info.signatureSchemes, scheme)
				}
			}
		}
	}

	return info, nil
}

func expectedClientKeyShareLen(grp uint16) (int, bool) {
	switch grp {
	case groupX25519:
		return ecdhX25519PointSize, true
	case groupCurveP256:
		return ecdhP256PointSize, true
	case groupCurveP384:
		return ecdhP384PointSize, true
	case groupX25519MLKEM768:
		return mlkem.EncapsulationKeySize768 + ecdhX25519PointSize, true
	case groupSecP256r1MLKEM768:
		return ecdhP256PointSize + mlkem.EncapsulationKeySize768, true
	case groupSecP384r1MLKEM1024:
		return ecdhP384PointSize + mlkem.EncapsulationKeySize1024, true
	default:
		return 0, false
	}
}

func negotiateKeyShare(clientShares map[uint16][]byte) (tls.CurveID, []byte, []byte, error) {
	for _, grp := range serverKeySharePreference {
		clientShare, ok := clientShares[grp]
		if !ok {
			continue
		}
		serverShare, sharedSecret, err := computeServerKeyShare(grp, clientShare)
		if err != nil {
			return 0, nil, nil, err
		}
		return tls.CurveID(grp), serverShare, sharedSecret, nil
	}
	return 0, nil, nil, errors.New("client did not provide a supported key share")
}

func computeServerKeyShare(grp uint16, clientShare []byte) (serverShare, sharedSecret []byte, err error) {
	switch grp {
	case groupX25519:
		return computeECDHKeyShare(ecdh.X25519(), clientShare)
	case groupCurveP256:
		return computeECDHKeyShare(ecdh.P256(), clientShare)
	case groupCurveP384:
		return computeECDHKeyShare(ecdh.P384(), clientShare)
	case groupX25519MLKEM768:
		// draft-ietf-tls-ecdhe-mlkem: X25519MLKEM768 puts ML-KEM-768 first.
		mlkemShare := clientShare[:mlkem.EncapsulationKeySize768]
		ecdhShare := clientShare[mlkem.EncapsulationKeySize768:]
		ek, err := mlkem.NewEncapsulationKey768(mlkemShare)
		if err != nil {
			return nil, nil, fmt.Errorf("invalid ML-KEM-768 client key share: %w", err)
		}
		ecdhPub, ecdhSS, err := computeECDHKeyShare(ecdh.X25519(), ecdhShare)
		if err != nil {
			return nil, nil, err
		}
		defer clear(ecdhSS)
		mlkemSS, mlkemCT := ek.Encapsulate()
		defer clear(mlkemSS)
		serverShare = make([]byte, 0, len(mlkemCT)+len(ecdhPub))
		serverShare = append(serverShare, mlkemCT...)
		serverShare = append(serverShare, ecdhPub...)
		sharedSecret = make([]byte, 0, len(mlkemSS)+len(ecdhSS))
		sharedSecret = append(sharedSecret, mlkemSS...)
		sharedSecret = append(sharedSecret, ecdhSS...)
		return serverShare, sharedSecret, nil
	case groupSecP256r1MLKEM768:
		// draft-ietf-tls-ecdhe-mlkem: SecP256r1MLKEM768 puts ECDH P-256 first.
		ecdhShare := clientShare[:ecdhP256PointSize]
		mlkemShare := clientShare[ecdhP256PointSize:]
		ek, err := mlkem.NewEncapsulationKey768(mlkemShare)
		if err != nil {
			return nil, nil, fmt.Errorf("invalid ML-KEM-768 client key share: %w", err)
		}
		ecdhPub, ecdhSS, err := computeECDHKeyShare(ecdh.P256(), ecdhShare)
		if err != nil {
			return nil, nil, err
		}
		defer clear(ecdhSS)
		mlkemSS, mlkemCT := ek.Encapsulate()
		defer clear(mlkemSS)
		serverShare = make([]byte, 0, len(ecdhPub)+len(mlkemCT))
		serverShare = append(serverShare, ecdhPub...)
		serverShare = append(serverShare, mlkemCT...)
		sharedSecret = make([]byte, 0, len(ecdhSS)+len(mlkemSS))
		sharedSecret = append(sharedSecret, ecdhSS...)
		sharedSecret = append(sharedSecret, mlkemSS...)
		return serverShare, sharedSecret, nil
	case groupSecP384r1MLKEM1024:
		// draft-ietf-tls-ecdhe-mlkem: SecP384r1MLKEM1024 puts ECDH P-384 first.
		ecdhShare := clientShare[:ecdhP384PointSize]
		mlkemShare := clientShare[ecdhP384PointSize:]
		ek, err := mlkem.NewEncapsulationKey1024(mlkemShare)
		if err != nil {
			return nil, nil, fmt.Errorf("invalid ML-KEM-1024 client key share: %w", err)
		}
		ecdhPub, ecdhSS, err := computeECDHKeyShare(ecdh.P384(), ecdhShare)
		if err != nil {
			return nil, nil, err
		}
		defer clear(ecdhSS)
		mlkemSS, mlkemCT := ek.Encapsulate()
		defer clear(mlkemSS)
		serverShare = make([]byte, 0, len(ecdhPub)+len(mlkemCT))
		serverShare = append(serverShare, ecdhPub...)
		serverShare = append(serverShare, mlkemCT...)
		sharedSecret = make([]byte, 0, len(ecdhSS)+len(mlkemSS))
		sharedSecret = append(sharedSecret, ecdhSS...)
		sharedSecret = append(sharedSecret, mlkemSS...)
		return serverShare, sharedSecret, nil
	default:
		return nil, nil, fmt.Errorf("unsupported key share group: 0x%04x", grp)
	}
}

func computeECDHKeyShare(curve ecdh.Curve, clientShare []byte) ([]byte, []byte, error) {
	clientPub, err := curve.NewPublicKey(clientShare)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid client key share: %w", err)
	}
	serverPriv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate ecdh key: %w", err)
	}
	sharedSecret, err := serverPriv.ECDH(clientPub)
	if err != nil {
		return nil, nil, fmt.Errorf("ecdh failed: %w", err)
	}
	return serverPriv.PublicKey().Bytes(), sharedSecret, nil
}

func buildServerHello(sessionID []byte, selectedGroup tls.CurveID, serverKeyShare []byte) ([]byte, error) {
	// Extensions:
	// 1. supported_versions (type=0x002b, len=2, 0x0304) -> 6 bytes
	// 2. key_share (type=0x0033, len=4+len(serverKeyShare): group, kLen, key_exchange)
	keyShareExtLen := 4 + len(serverKeyShare)
	extBuf := make([]byte, 0, 6+4+keyShareExtLen)
	// supported_versions
	extBuf = append(extBuf, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04)
	// key_share
	extBuf = binary.BigEndian.AppendUint16(extBuf, extensionKeyShare)
	extBuf = binary.BigEndian.AppendUint16(extBuf, uint16(keyShareExtLen))
	extBuf = binary.BigEndian.AppendUint16(extBuf, uint16(selectedGroup))
	extBuf = binary.BigEndian.AppendUint16(extBuf, uint16(len(serverKeyShare)))
	extBuf = append(extBuf, serverKeyShare...)

	bodyLen := 2 + 32 + 1 + len(sessionID) + 2 + 1 + 2 + len(extBuf)
	out := make([]byte, 4+bodyLen)
	out[0] = handshakeTypeServerHello
	out[1] = byte(bodyLen >> 16)
	out[2] = byte(bodyLen >> 8)
	out[3] = byte(bodyLen)

	pos := 4
	// legacy_version (0x0303)
	out[pos] = 0x03
	out[pos+1] = 0x03
	pos += 2

	// random (32 bytes)
	if _, err := rand.Read(out[pos : pos+32]); err != nil {
		return nil, fmt.Errorf("generate server random: %w", err)
	}
	pos += 32

	// legacy_session_id_echo
	out[pos] = byte(len(sessionID))
	pos++
	copy(out[pos:], sessionID)
	pos += len(sessionID)

	// cipher_suite = TLS_AES_128_GCM_SHA256 (0x1301)
	out[pos] = 0x13
	out[pos+1] = 0x01
	pos += 2

	// legacy_compression_method = 0
	out[pos] = 0x00
	pos++

	// extensions length
	binary.BigEndian.PutUint16(out[pos:pos+2], uint16(len(extBuf)))
	pos += 2
	copy(out[pos:], extBuf)

	return out, nil
}

func buildEncryptedExtensions(negotiatedALPN string) []byte {
	var extBuf []byte
	if negotiatedALPN != "" {
		alpnBytes := []byte(negotiatedALPN)
		protoListLen := 1 + len(alpnBytes)
		extLen := 2 + protoListLen

		extBuf = append(extBuf, 0x00, 0x10) // extension type ALPN
		extBuf = append(extBuf, byte(extLen>>8), byte(extLen))
		extBuf = append(extBuf, byte(protoListLen>>8), byte(protoListLen))
		extBuf = append(extBuf, byte(len(alpnBytes)))
		extBuf = append(extBuf, alpnBytes...)
	}

	bodyLen := 2 + len(extBuf)
	out := make([]byte, 4+bodyLen)
	out[0] = handshakeTypeEncryptedExtensions
	out[1] = byte(bodyLen >> 16)
	out[2] = byte(bodyLen >> 8)
	out[3] = byte(bodyLen)

	binary.BigEndian.PutUint16(out[4:6], uint16(len(extBuf)))
	if len(extBuf) > 0 {
		copy(out[6:], extBuf)
	}
	return out
}

func buildCertificateMessage(certDERs [][]byte) []byte {
	// certificate_request_context: 0 bytes
	var certListBuf []byte
	for _, der := range certDERs {
		certLen := len(der)
		// 3 bytes cert length
		certListBuf = append(certListBuf, byte(certLen>>16), byte(certLen>>8), byte(certLen))
		certListBuf = append(certListBuf, der...)
		// extensions length: 0 (2 bytes)
		certListBuf = append(certListBuf, 0x00, 0x00)
	}

	listLen := len(certListBuf)
	bodyLen := 1 + 3 + listLen // 1 byte context len (0) + 3 bytes list len + list
	out := make([]byte, 4+bodyLen)
	out[0] = handshakeTypeCertificate
	out[1] = byte(bodyLen >> 16)
	out[2] = byte(bodyLen >> 8)
	out[3] = byte(bodyLen)

	out[4] = 0x00 // context length 0
	out[5] = byte(listLen >> 16)
	out[6] = byte(listLen >> 8)
	out[7] = byte(listLen)
	copy(out[8:], certListBuf)

	return out
}

func buildCertificateVerify(signatureScheme uint16, signature []byte) []byte {
	bodyLen := 2 + 2 + len(signature)
	out := make([]byte, 4+bodyLen)
	out[0] = handshakeTypeCertificateVerify
	out[1] = byte(bodyLen >> 16)
	out[2] = byte(bodyLen >> 8)
	out[3] = byte(bodyLen)

	binary.BigEndian.PutUint16(out[4:6], signatureScheme)
	binary.BigEndian.PutUint16(out[6:8], uint16(len(signature)))
	copy(out[8:], signature)
	return out
}

func buildFinishedMessage(verifyData []byte) []byte {
	bodyLen := len(verifyData)
	out := make([]byte, 4+bodyLen)
	out[0] = handshakeTypeFinished
	out[1] = byte(bodyLen >> 16)
	out[2] = byte(bodyLen >> 8)
	out[3] = byte(bodyLen)
	copy(out[4:], verifyData)
	return out
}

func parseFinished(data []byte) ([]byte, error) {
	if len(data) < 4 {
		return nil, errors.New("finished message too short")
	}
	if data[0] != handshakeTypeFinished {
		return nil, fmt.Errorf("unexpected handshake type %x, want Finished (0x14)", data[0])
	}
	msgLen := int(data[1])<<16 | int(data[2])<<8 | int(data[3])
	if len(data) < 4+msgLen {
		return nil, errors.New("incomplete finished message")
	}
	return data[4 : 4+msgLen], nil
}
