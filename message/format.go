package message

import (
	"crypto/ed25519"
	"encoding/binary"
	"errors"
)

// SoTalk Message Wire Format
// Binary serialization for network transport

const (
	// Version is the current protocol version
	Version = 1

	// Header sizes
	HeaderSize = 1 + // Version
		2 + // Sender device ID length
		2 + // Receiver device ID length
		32 + // Sender public key (Ed25519)
		32 + // Sender identity key (X25519)
		4 + // Signed pre-key ID
		4 + // One-time pre-key ID
		4 + // Counter
		4 + // Previous counter
		32 + // Ratchet public key
		32 // Ephemeral key

	MinMessageSize = HeaderSize + 4 + 2 // Header + ciphertext length + signature length
)

var (
	ErrInvalidMessageFormat = errors.New("invalid message format")
	ErrUnsupportedVersion   = errors.New("unsupported protocol version")
	ErrMessageTooShort      = errors.New("message too short")
)

// GroupEncryptedMessage represents an encrypted group message
type GroupEncryptedMessage struct {
	GroupID    string
	SenderID   string
	ChainID    string
	Iteration  uint32
	Ciphertext []byte
	Signature  []byte
}

// SerializeEncryptedMessage serializes an encrypted message to bytes
func SerializeEncryptedMessage(msg *EncryptedMessage) ([]byte, error) {
	// Calculate total size
	senderIDLen := len(msg.SenderDeviceID)
	receiverIDLen := len(msg.ReceiverDevice)
	signatureLen := len(msg.Signature)

	size := 1 + // Version
		2 + senderIDLen + // Sender device ID
		2 + receiverIDLen + // Receiver device ID
		32 + // Sender public key (Ed25519)
		32 + // Sender identity key (X25519)
		4 + // Signed pre-key ID
		4 + // One-time pre-key ID
		4 + // Counter
		4 + // Previous counter
		32 + // Ratchet key
		32 + // Ephemeral key
		4 + len(msg.Ciphertext) + // Ciphertext with length prefix
		2 + signatureLen // Signature with length prefix

	data := make([]byte, size)
	offset := 0

	// Version
	data[offset] = msg.Version
	offset++

	// Sender device ID
	binary.BigEndian.PutUint16(data[offset:], uint16(senderIDLen))
	offset += 2
	copy(data[offset:], []byte(msg.SenderDeviceID))
	offset += senderIDLen

	// Receiver device ID
	binary.BigEndian.PutUint16(data[offset:], uint16(receiverIDLen))
	offset += 2
	copy(data[offset:], []byte(msg.ReceiverDevice))
	offset += receiverIDLen

	// Sender public key (Ed25519)
	copy(data[offset:], msg.SenderPublicKey)
	offset += 32

	// Sender identity key (X25519)
	copy(data[offset:], msg.SenderIdentityKey[:])
	offset += 32

	// Signed pre-key ID
	binary.BigEndian.PutUint32(data[offset:], msg.SignedPreKeyID)
	offset += 4

	// One-time pre-key ID
	binary.BigEndian.PutUint32(data[offset:], msg.OneTimePreKeyID)
	offset += 4

	// Counter
	binary.BigEndian.PutUint32(data[offset:], msg.Counter)
	offset += 4

	// Previous counter
	binary.BigEndian.PutUint32(data[offset:], msg.PreviousCounter)
	offset += 4

	// Ratchet key
	copy(data[offset:], msg.RatchetKey[:])
	offset += 32

	// Ephemeral key
	copy(data[offset:], msg.EphemeralKey[:])
	offset += 32

	// Ciphertext (with length prefix)
	binary.BigEndian.PutUint32(data[offset:], uint32(len(msg.Ciphertext)))
	offset += 4
	copy(data[offset:], msg.Ciphertext)
	offset += len(msg.Ciphertext)

	// Signature (with length prefix)
	binary.BigEndian.PutUint16(data[offset:], uint16(signatureLen))
	offset += 2
	copy(data[offset:], msg.Signature)

	return data, nil
}

// DeserializeEncryptedMessage deserializes bytes to an encrypted message
func DeserializeEncryptedMessage(data []byte) (*EncryptedMessage, error) {
	if len(data) < MinMessageSize {
		return nil, ErrMessageTooShort
	}

	msg := &EncryptedMessage{}
	offset := 0

	// Version
	msg.Version = data[offset]
	offset++

	if msg.Version != Version {
		return nil, ErrUnsupportedVersion
	}

	// Sender device ID
	if offset+2 > len(data) {
		return nil, ErrInvalidMessageFormat
	}
	senderIDLen := binary.BigEndian.Uint16(data[offset:])
	offset += 2

	if offset+int(senderIDLen) > len(data) {
		return nil, ErrInvalidMessageFormat
	}
	msg.SenderDeviceID = string(data[offset : offset+int(senderIDLen)])
	offset += int(senderIDLen)

	// Receiver device ID
	if offset+2 > len(data) {
		return nil, ErrInvalidMessageFormat
	}
	receiverIDLen := binary.BigEndian.Uint16(data[offset:])
	offset += 2

	if offset+int(receiverIDLen) > len(data) {
		return nil, ErrInvalidMessageFormat
	}
	msg.ReceiverDevice = string(data[offset : offset+int(receiverIDLen)])
	offset += int(receiverIDLen)

	// Sender public key
	if offset+32 > len(data) {
		return nil, ErrInvalidMessageFormat
	}
	msg.SenderPublicKey = make(ed25519.PublicKey, 32)
	copy(msg.SenderPublicKey, data[offset:offset+32])
	offset += 32

	// Sender identity key
	if offset+32 > len(data) {
		return nil, ErrInvalidMessageFormat
	}
	copy(msg.SenderIdentityKey[:], data[offset:offset+32])
	offset += 32

	// Signed pre-key ID
	if offset+4 > len(data) {
		return nil, ErrInvalidMessageFormat
	}
	msg.SignedPreKeyID = binary.BigEndian.Uint32(data[offset:])
	offset += 4

	// One-time pre-key ID
	if offset+4 > len(data) {
		return nil, ErrInvalidMessageFormat
	}
	msg.OneTimePreKeyID = binary.BigEndian.Uint32(data[offset:])
	offset += 4

	// Counter
	if offset+4 > len(data) {
		return nil, ErrInvalidMessageFormat
	}
	msg.Counter = binary.BigEndian.Uint32(data[offset:])
	offset += 4

	// Previous counter
	if offset+4 > len(data) {
		return nil, ErrInvalidMessageFormat
	}
	msg.PreviousCounter = binary.BigEndian.Uint32(data[offset:])
	offset += 4

	// Ratchet key
	if offset+32 > len(data) {
		return nil, ErrInvalidMessageFormat
	}
	copy(msg.RatchetKey[:], data[offset:offset+32])
	offset += 32

	// Ephemeral key
	if offset+32 > len(data) {
		return nil, ErrInvalidMessageFormat
	}
	copy(msg.EphemeralKey[:], data[offset:offset+32])
	offset += 32

	// Ciphertext
	if offset+4 > len(data) {
		return nil, ErrInvalidMessageFormat
	}
	ciphertextLen := binary.BigEndian.Uint32(data[offset:])
	offset += 4

	if offset+int(ciphertextLen) > len(data) {
		return nil, ErrInvalidMessageFormat
	}
	msg.Ciphertext = make([]byte, ciphertextLen)
	copy(msg.Ciphertext, data[offset:offset+int(ciphertextLen)])
	offset += int(ciphertextLen)

	// Signature
	if offset+2 > len(data) {
		return nil, ErrInvalidMessageFormat
	}
	signatureLen := binary.BigEndian.Uint16(data[offset:])
	offset += 2

	if offset+int(signatureLen) > len(data) {
		return nil, ErrInvalidMessageFormat
	}
	msg.Signature = make([]byte, signatureLen)
	copy(msg.Signature, data[offset:offset+int(signatureLen)])

	return msg, nil
}

// SerializeGroupEncryptedMessage serializes a group encrypted message
func SerializeGroupEncryptedMessage(msg *GroupEncryptedMessage) ([]byte, error) {
	groupIDLen := len(msg.GroupID)
	senderIDLen := len(msg.SenderID)
	chainIDLen := len(msg.ChainID)
	signatureLen := len(msg.Signature)

	size := 2 + groupIDLen + // Group ID
		2 + senderIDLen + // Sender ID
		2 + chainIDLen + // Chain ID
		4 + // Iteration
		4 + len(msg.Ciphertext) + // Ciphertext
		2 + signatureLen // Signature

	data := make([]byte, size)
	offset := 0

	// Group ID
	binary.BigEndian.PutUint16(data[offset:], uint16(groupIDLen))
	offset += 2
	copy(data[offset:], []byte(msg.GroupID))
	offset += groupIDLen

	// Sender ID
	binary.BigEndian.PutUint16(data[offset:], uint16(senderIDLen))
	offset += 2
	copy(data[offset:], []byte(msg.SenderID))
	offset += senderIDLen

	// Chain ID
	binary.BigEndian.PutUint16(data[offset:], uint16(chainIDLen))
	offset += 2
	copy(data[offset:], []byte(msg.ChainID))
	offset += chainIDLen

	// Iteration
	binary.BigEndian.PutUint32(data[offset:], msg.Iteration)
	offset += 4

	// Ciphertext
	binary.BigEndian.PutUint32(data[offset:], uint32(len(msg.Ciphertext)))
	offset += 4
	copy(data[offset:], msg.Ciphertext)
	offset += len(msg.Ciphertext)

	// Signature
	binary.BigEndian.PutUint16(data[offset:], uint16(signatureLen))
	offset += 2
	copy(data[offset:], msg.Signature)

	return data, nil
}

// DeserializeGroupEncryptedMessage deserializes a group encrypted message
func DeserializeGroupEncryptedMessage(data []byte) (*GroupEncryptedMessage, error) {
	if len(data) < 16 { // Minimum size check
		return nil, ErrMessageTooShort
	}

	msg := &GroupEncryptedMessage{}
	offset := 0

	// Group ID
	groupIDLen := binary.BigEndian.Uint16(data[offset:])
	offset += 2
	if offset+int(groupIDLen) > len(data) {
		return nil, ErrInvalidMessageFormat
	}
	msg.GroupID = string(data[offset : offset+int(groupIDLen)])
	offset += int(groupIDLen)

	// Sender ID
	senderIDLen := binary.BigEndian.Uint16(data[offset:])
	offset += 2
	if offset+int(senderIDLen) > len(data) {
		return nil, ErrInvalidMessageFormat
	}
	msg.SenderID = string(data[offset : offset+int(senderIDLen)])
	offset += int(senderIDLen)

	// Chain ID
	chainIDLen := binary.BigEndian.Uint16(data[offset:])
	offset += 2
	if offset+int(chainIDLen) > len(data) {
		return nil, ErrInvalidMessageFormat
	}
	msg.ChainID = string(data[offset : offset+int(chainIDLen)])
	offset += int(chainIDLen)

	// Iteration
	msg.Iteration = binary.BigEndian.Uint32(data[offset:])
	offset += 4

	// Ciphertext
	ciphertextLen := binary.BigEndian.Uint32(data[offset:])
	offset += 4
	if offset+int(ciphertextLen) > len(data) {
		return nil, ErrInvalidMessageFormat
	}
	msg.Ciphertext = make([]byte, ciphertextLen)
	copy(msg.Ciphertext, data[offset:offset+int(ciphertextLen)])
	offset += int(ciphertextLen)

	// Signature
	signatureLen := binary.BigEndian.Uint16(data[offset:])
	offset += 2
	if offset+int(signatureLen) > len(data) {
		return nil, ErrInvalidMessageFormat
	}
	msg.Signature = make([]byte, signatureLen)
	copy(msg.Signature, data[offset:offset+int(signatureLen)])

	return msg, nil
}

// CalculateMessageSize calculates the size of a serialized message
func CalculateMessageSize(senderDeviceIDLen, receiverDeviceIDLen, ciphertextLen, signatureLen int) int {
	return 1 + // Version
		2 + senderDeviceIDLen +
		2 + receiverDeviceIDLen +
		32 + // Sender public key
		32 + // Sender identity key
		4 + // Signed pre-key ID
		4 + // One-time pre-key ID
		4 + // Counter
		4 + // Previous counter
		32 + // Ratchet key
		32 + // Ephemeral key
		4 + ciphertextLen +
		2 + signatureLen
}
