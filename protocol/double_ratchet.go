package protocol

import (
	"encoding/binary"
	"errors"
)

// Double Ratchet Algorithm
// Provides forward secrecy and break-in recovery

const (
	MaxSkippedMessageKeys = 1000 // Maximum number of skipped message keys to store
)

var (
	ErrTooManySkippedMessages = errors.New("too many skipped messages")
	ErrMessageTooOld          = errors.New("message too old")
	ErrDuplicateMessage       = errors.New("duplicate message")
	ErrDecryptionFailed       = errors.New("decryption failed")
)

// InitializeRatchetSession initializes a new ratchet session after X3DH
// sharedSecret: The shared secret from X3DH
// remoteDHPublicKey: The remote party's initial DH public key (for receiver)
// For sender (Alice): pass empty remoteDHPublicKey [32]byte{}
func InitializeRatchetSession(
	sharedSecret [32]byte,
	remoteDHPublicKey [32]byte,
	isSender bool,
) (*RatchetSession, error) {
	session := &RatchetSession{
		RootKey:            sharedSecret,
		SkippedMessageKeys: make(map[MessageKey][32]byte),
	}

	if isSender {
		// Sender (Alice) generates initial DH key pair
		privateKey, publicKey, err := GenerateX25519KeyPair()
		if err != nil {
			return nil, err
		}

		session.DHSelf = IdentityKeyPair{
			PublicKey:  publicKey,
			PrivateKey: privateKey,
		}
		session.DHRemote = [32]byte{} // Will be set when receiving first message

		// Initialize sending chain
		session.SendingChain = ChainState{
			ChainKey:      sharedSecret,
			MessageNumber: 0,
		}
	} else {
		// Receiver (Bob) uses their signed pre-key as initial DH key
		session.DHRemote = remoteDHPublicKey

		// Initialize receiving chain (will be updated on first message)
		session.ReceivingChain = ChainState{
			ChainKey:      sharedSecret,
			MessageNumber: 0,
		}
	}

	return session, nil
}

// RatchetEncrypt encrypts a message using the Double Ratchet
func RatchetEncrypt(
	session *RatchetSession,
	plaintext []byte,
	associatedData []byte,
) (*EncryptedMessage, error) {
	// Derive message key from sending chain
	messageKey, err := deriveMessageKey(session.SendingChain.ChainKey)
	if err != nil {
		return nil, err
	}

	// Advance sending chain
	newChainKey, err := advanceChainKey(session.SendingChain.ChainKey)
	if err != nil {
		return nil, err
	}
	session.SendingChain.ChainKey = newChainKey

	// Encrypt plaintext
	ciphertext, err := Encrypt(messageKey, plaintext, associatedData)
	if err != nil {
		return nil, err
	}

	// Create encrypted message
	message := &EncryptedMessage{
		Version:         1,
		EphemeralKey:    session.DHSelf.PublicKey, // Current DH public key (X3DH ephemeral for first message)
		Counter:         session.SendingChain.MessageNumber,
		PreviousCounter: session.PreviousSendingChain,
		RatchetKey:      session.DHSelf.PublicKey,
		Ciphertext:      ciphertext,
	}

	// Increment message counter
	session.SendingChain.MessageNumber++
	session.SendMessageNumber++

	// Zero the message key
	ZeroKey(&messageKey)

	return message, nil
}

// RatchetDecrypt decrypts a message using the Double Ratchet
func RatchetDecrypt(
	session *RatchetSession,
	message *EncryptedMessage,
	associatedData []byte,
) ([]byte, error) {
	// Check if this is a new ratchet step (new DH key from sender)
	if message.RatchetKey != session.DHRemote {
		// Perform DH ratchet step
		if err := performDHRatchet(session, message.RatchetKey); err != nil {
			return nil, err
		}
	}

	// Try to decrypt with current receiving chain
	plaintext, err := tryDecryptMessage(session, message, associatedData, false)
	if err == nil {
		return plaintext, nil
	}

	// Try to decrypt with skipped message keys
	messageKey := MessageKey{
		RatchetKey:    message.RatchetKey,
		MessageNumber: message.Counter,
	}

	if skippedKey, exists := session.SkippedMessageKeys[messageKey]; exists {
		// Decrypt with skipped key
		plaintext, err := Decrypt(skippedKey, message.Ciphertext, associatedData)
		if err != nil {
			return nil, ErrDecryptionFailed
		}

		// Remove used key
		delete(session.SkippedMessageKeys, messageKey)
		return plaintext, nil
	}

	// Skip message keys if necessary (out-of-order delivery)
	if message.Counter > session.ReceivingChain.MessageNumber {
		if err := skipMessageKeys(session, message.Counter); err != nil {
			return nil, err
		}

		// Try decrypt again
		return tryDecryptMessage(session, message, associatedData, true)
	}

	return nil, ErrDecryptionFailed
}

// performDHRatchet performs a DH ratchet step
func performDHRatchet(session *RatchetSession, newRemoteKey [32]byte) error {
	// Save previous sending chain length
	session.PreviousSendingChain = session.SendingChain.MessageNumber

	// Update remote DH key
	session.DHRemote = newRemoteKey

	// Compute DH output
	dhOutput, err := DH(session.DHSelf.PrivateKey, session.DHRemote)
	if err != nil {
		return err
	}

	// Derive new root key and receiving chain key
	// RootKey, ReceivingChainKey = KDF(RootKey || DH_output)
	kdfInput := append(session.RootKey[:], dhOutput[:]...)
	derived, err := DeriveKeys(kdfInput, nil, "ratchet-receiving", 64)
	if err != nil {
		return err
	}

	copy(session.RootKey[:], derived[:32])
	copy(session.ReceivingChain.ChainKey[:], derived[32:64])
	session.ReceivingChain.MessageNumber = 0

	// Generate new DH key pair for sending
	privateKey, publicKey, err := GenerateX25519KeyPair()
	if err != nil {
		return err
	}

	// Zero old private key
	ZeroKey(&session.DHSelf.PrivateKey)

	session.DHSelf = IdentityKeyPair{
		PublicKey:  publicKey,
		PrivateKey: privateKey,
	}

	// Compute new DH output
	dhOutput, err = DH(session.DHSelf.PrivateKey, session.DHRemote)
	if err != nil {
		return err
	}

	// Derive new root key and sending chain key
	kdfInput = append(session.RootKey[:], dhOutput[:]...)
	derived, err = DeriveKeys(kdfInput, nil, "ratchet-sending", 64)
	if err != nil {
		return err
	}

	copy(session.RootKey[:], derived[:32])
	copy(session.SendingChain.ChainKey[:], derived[32:64])
	session.SendingChain.MessageNumber = 0

	return nil
}

// tryDecryptMessage attempts to decrypt a message
func tryDecryptMessage(
	session *RatchetSession,
	message *EncryptedMessage,
	associatedData []byte,
	skipAllowed bool,
) ([]byte, error) {
	// Check message counter
	if message.Counter < session.ReceivingChain.MessageNumber {
		return nil, ErrMessageTooOld
	}

	if message.Counter == session.ReceivingChain.MessageNumber {
		// Derive message key
		messageKey, err := deriveMessageKey(session.ReceivingChain.ChainKey)
		if err != nil {
			return nil, err
		}

		// Decrypt
		plaintext, err := Decrypt(messageKey, message.Ciphertext, associatedData)
		if err != nil {
			ZeroKey(&messageKey)
			return nil, ErrDecryptionFailed
		}

		// Advance receiving chain
		newChainKey, err := advanceChainKey(session.ReceivingChain.ChainKey)
		if err != nil {
			ZeroKey(&messageKey)
			return nil, err
		}
		session.ReceivingChain.ChainKey = newChainKey
		session.ReceivingChain.MessageNumber++
		session.ReceiveMessageNumber++

		// Zero message key
		ZeroKey(&messageKey)

		return plaintext, nil
	}

	if skipAllowed {
		// Message is from the future - this shouldn't happen in tryDecrypt with skipAllowed
		return nil, ErrDecryptionFailed
	}

	return nil, ErrDecryptionFailed
}

// skipMessageKeys skips message keys for out-of-order delivery
func skipMessageKeys(session *RatchetSession, untilCounter uint32) error {
	if untilCounter < session.ReceivingChain.MessageNumber {
		return nil
	}

	// Check we don't skip too many
	numToSkip := untilCounter - session.ReceivingChain.MessageNumber
	if len(session.SkippedMessageKeys)+int(numToSkip) > MaxSkippedMessageKeys {
		return ErrTooManySkippedMessages
	}

	// Store skipped message keys
	for session.ReceivingChain.MessageNumber < untilCounter {
		// Derive message key
		messageKey, err := deriveMessageKey(session.ReceivingChain.ChainKey)
		if err != nil {
			return err
		}

		// Store in skipped keys map
		mk := MessageKey{
			RatchetKey:    session.DHRemote,
			MessageNumber: session.ReceivingChain.MessageNumber,
		}
		session.SkippedMessageKeys[mk] = messageKey

		// Advance chain
		newChainKey, err := advanceChainKey(session.ReceivingChain.ChainKey)
		if err != nil {
			return err
		}
		session.ReceivingChain.ChainKey = newChainKey
		session.ReceivingChain.MessageNumber++
	}

	return nil
}

// deriveMessageKey derives a message key from a chain key
func deriveMessageKey(chainKey [32]byte) ([32]byte, error) {
	// MessageKey = HMAC-SHA256(ChainKey, 0x01)
	input := append(chainKey[:], 0x01)
	return KDF(input)
}

// advanceChainKey advances a chain key to the next value
func advanceChainKey(chainKey [32]byte) ([32]byte, error) {
	// NewChainKey = HMAC-SHA256(ChainKey, 0x02)
	input := append(chainKey[:], 0x02)
	return KDF(input)
}

// SerializeRatchetSession serializes a ratchet session for storage
func SerializeRatchetSession(session *RatchetSession) []byte {
	// Simple binary serialization
	// Format: RootKey(32) | SendingChainKey(32) | ReceivingChainKey(32) |
	//         DHSelfPriv(32) | DHSelfPub(32) | DHRemote(32) |
	//         SendMsgNum(4) | RecvMsgNum(4) | PrevSendingChain(4) |
	//         NumSkipped(4) | [SkippedKeys...]

	size := 32*6 + 4*4 + len(session.SkippedMessageKeys)*(32+32+4)
	data := make([]byte, 0, size)

	// Fixed fields
	data = append(data, session.RootKey[:]...)
	data = append(data, session.SendingChain.ChainKey[:]...)
	data = append(data, session.ReceivingChain.ChainKey[:]...)
	data = append(data, session.DHSelf.PrivateKey[:]...)
	data = append(data, session.DHSelf.PublicKey[:]...)
	data = append(data, session.DHRemote[:]...)

	// Counters
	buf := make([]byte, 4)
	binary.BigEndian.PutUint32(buf, session.SendingChain.MessageNumber)
	data = append(data, buf...)
	binary.BigEndian.PutUint32(buf, session.ReceivingChain.MessageNumber)
	data = append(data, buf...)
	binary.BigEndian.PutUint32(buf, session.SendMessageNumber)
	data = append(data, buf...)
	binary.BigEndian.PutUint32(buf, session.ReceiveMessageNumber)
	data = append(data, buf...)
	binary.BigEndian.PutUint32(buf, session.PreviousSendingChain)
	data = append(data, buf...)

	// Skipped keys
	binary.BigEndian.PutUint32(buf, uint32(len(session.SkippedMessageKeys)))
	data = append(data, buf...)

	for mk, key := range session.SkippedMessageKeys {
		data = append(data, mk.RatchetKey[:]...)
		binary.BigEndian.PutUint32(buf, mk.MessageNumber)
		data = append(data, buf...)
		data = append(data, key[:]...)
	}

	return data
}

// DeserializeRatchetSession deserializes a ratchet session
func DeserializeRatchetSession(data []byte) (*RatchetSession, error) {
	if len(data) < 32*6+4*5 {
		return nil, errors.New("invalid session data")
	}

	session := &RatchetSession{
		SkippedMessageKeys: make(map[MessageKey][32]byte),
	}

	offset := 0

	// Fixed fields
	copy(session.RootKey[:], data[offset:offset+32])
	offset += 32
	copy(session.SendingChain.ChainKey[:], data[offset:offset+32])
	offset += 32
	copy(session.ReceivingChain.ChainKey[:], data[offset:offset+32])
	offset += 32
	copy(session.DHSelf.PrivateKey[:], data[offset:offset+32])
	offset += 32
	copy(session.DHSelf.PublicKey[:], data[offset:offset+32])
	offset += 32
	copy(session.DHRemote[:], data[offset:offset+32])
	offset += 32

	// Counters
	session.SendingChain.MessageNumber = binary.BigEndian.Uint32(data[offset : offset+4])
	offset += 4
	session.ReceivingChain.MessageNumber = binary.BigEndian.Uint32(data[offset : offset+4])
	offset += 4
	session.SendMessageNumber = binary.BigEndian.Uint32(data[offset : offset+4])
	offset += 4
	session.ReceiveMessageNumber = binary.BigEndian.Uint32(data[offset : offset+4])
	offset += 4
	session.PreviousSendingChain = binary.BigEndian.Uint32(data[offset : offset+4])
	offset += 4

	// Skipped keys
	numSkipped := binary.BigEndian.Uint32(data[offset : offset+4])
	offset += 4

	for i := uint32(0); i < numSkipped; i++ {
		if offset+32+4+32 > len(data) {
			return nil, errors.New("invalid session data: truncated skipped keys")
		}

		var mk MessageKey
		copy(mk.RatchetKey[:], data[offset:offset+32])
		offset += 32
		mk.MessageNumber = binary.BigEndian.Uint32(data[offset : offset+4])
		offset += 4

		var key [32]byte
		copy(key[:], data[offset:offset+32])
		offset += 32

		session.SkippedMessageKeys[mk] = key
	}

	return session, nil
}
