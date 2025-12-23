package message

import (
	"crypto/ed25519"
	"errors"

	"github.com/yourusername/sotalk-protocol/protocol"
)

// Type aliases to avoid import cycles
type RatchetSession = protocol.RatchetSession

// EncryptedMessage represents an encrypted message
type EncryptedMessage struct {
	Version           uint8
	SenderDeviceID    string
	ReceiverDevice    string
	SenderPublicKey   ed25519.PublicKey // Sender's Solana public key for signature verification
	SenderIdentityKey [32]byte          // Sender's X25519 identity key for X3DH respond
	SignedPreKeyID    uint32            // ID of the signed pre-key used for X3DH
	OneTimePreKeyID   uint32            // ID of the one-time pre-key used (0 if none)
	EphemeralKey      [32]byte
	Counter           uint32
	PreviousCounter   uint32
	Ciphertext        []byte
	AuthTag           []byte
	RatchetKey        [32]byte
	Signature         []byte
}

// EncryptMessage encrypts a plaintext message for a recipient
func EncryptMessage(
	session *RatchetSession,
	plaintext []byte,
	senderDeviceID string,
	receiverDeviceID string,
	senderIdentityKey [32]byte,
	x3dhEphemeralKey [32]byte,
	solanaPrivateKey ed25519.PrivateKey,
) (*EncryptedMessage, error) {
	// Associated data for AEAD
	associatedData := buildAssociatedData(senderDeviceID, receiverDeviceID)

	// Encrypt using Double Ratchet
	protocolMsg, err := protocol.RatchetEncrypt(session, plaintext, associatedData)
	if err != nil {
		return nil, err
	}

	// Convert to local type
	message := convertFromProtocolEncryptedMessage(protocolMsg)

	// Set device IDs
	message.SenderDeviceID = senderDeviceID
	message.ReceiverDevice = receiverDeviceID

	// Set sender's public key for signature verification
	message.SenderPublicKey = solanaPrivateKey.Public().(ed25519.PublicKey)

	// Set sender's identity key for X3DH respond
	message.SenderIdentityKey = senderIdentityKey

	// Set X3DH ephemeral key (for receiver to perform X3DH respond)
	// Override the one from RatchetEncrypt which is the current ratchet DH key
	message.EphemeralKey = x3dhEphemeralKey

	// Sign the message with Solana private key for authenticity
	messageData := buildSignatureData(message)
	signature := ed25519.Sign(solanaPrivateKey, messageData)
	message.Signature = signature

	return message, nil
}

// DecryptMessage decrypts an encrypted message
func DecryptMessage(
	session *RatchetSession,
	message *EncryptedMessage,
) ([]byte, error) {
	// Verify signature using sender's public key from message
	if !VerifyMessageSignature(message, message.SenderPublicKey) {
		return nil, errors.New("invalid signature")
	}

	// Associated data for AEAD
	associatedData := buildAssociatedData(message.SenderDeviceID, message.ReceiverDevice)

	// Convert to protocol type for decryption
	protocolMsg := convertToProtocolEncryptedMessage(message)

	// Decrypt using Double Ratchet
	plaintext, err := protocol.RatchetDecrypt(session, protocolMsg, associatedData)
	if err != nil {
		return nil, err
	}

	return plaintext, nil
}

// VerifyMessageSignature verifies the Solana signature on a message
func VerifyMessageSignature(message *EncryptedMessage, solanaPublicKey ed25519.PublicKey) bool {
	if len(message.Signature) == 0 {
		return false
	}

	messageData := buildSignatureData(message)
	return ed25519.Verify(solanaPublicKey, messageData, message.Signature)
}

// Helper functions for type conversion

// convertFromProtocolEncryptedMessage converts protocol.EncryptedMessage to local EncryptedMessage
func convertFromProtocolEncryptedMessage(msg *protocol.EncryptedMessage) *EncryptedMessage {
	return &EncryptedMessage{
		Version:         msg.Version,
		SenderDeviceID:  msg.SenderDeviceID,
		ReceiverDevice:  msg.ReceiverDevice,
		EphemeralKey:    msg.EphemeralKey,
		Counter:         msg.Counter,
		PreviousCounter: msg.PreviousCounter,
		Ciphertext:      msg.Ciphertext,
		RatchetKey:      msg.RatchetKey,
		Signature:       msg.Signature,
	}
}

// convertToProtocolEncryptedMessage converts local EncryptedMessage to protocol.EncryptedMessage
func convertToProtocolEncryptedMessage(msg *EncryptedMessage) *protocol.EncryptedMessage {
	return &protocol.EncryptedMessage{
		Version:         msg.Version,
		SenderDeviceID:  msg.SenderDeviceID,
		ReceiverDevice:  msg.ReceiverDevice,
		EphemeralKey:    msg.EphemeralKey,
		Counter:         msg.Counter,
		PreviousCounter: msg.PreviousCounter,
		Ciphertext:      msg.Ciphertext,
		RatchetKey:      msg.RatchetKey,
		Signature:       msg.Signature,
	}
}

// buildAssociatedData builds additional authenticated data for AEAD
func buildAssociatedData(senderDeviceID, receiverDeviceID string) []byte {
	// Concatenate device IDs for AAD
	aad := make([]byte, 0, len(senderDeviceID)+len(receiverDeviceID))
	aad = append(aad, []byte(senderDeviceID)...)
	aad = append(aad, []byte(receiverDeviceID)...)
	return aad
}

// buildSignatureData builds data to be signed
func buildSignatureData(message *EncryptedMessage) []byte {
	// Sign: Version || DeviceIDs || SenderPublicKey || SenderIdentityKey || Counter || PrevCounter || RatchetKey || EphemeralKey || Ciphertext
	data := make([]byte, 0, 1+len(message.SenderDeviceID)+len(message.ReceiverDevice)+32+32+8+64+len(message.Ciphertext))
	data = append(data, message.Version)
	data = append(data, []byte(message.SenderDeviceID)...)
	data = append(data, []byte(message.ReceiverDevice)...)
	data = append(data, message.SenderPublicKey...)
	data = append(data, message.SenderIdentityKey[:]...)

	// Add counters (8 bytes)
	counterBytes := make([]byte, 8)
	counterBytes[0] = byte(message.Counter >> 24)
	counterBytes[1] = byte(message.Counter >> 16)
	counterBytes[2] = byte(message.Counter >> 8)
	counterBytes[3] = byte(message.Counter)
	counterBytes[4] = byte(message.PreviousCounter >> 24)
	counterBytes[5] = byte(message.PreviousCounter >> 16)
	counterBytes[6] = byte(message.PreviousCounter >> 8)
	counterBytes[7] = byte(message.PreviousCounter)
	data = append(data, counterBytes...)

	data = append(data, message.RatchetKey[:]...)
	data = append(data, message.EphemeralKey[:]...)
	data = append(data, message.Ciphertext...)

	return data
}
