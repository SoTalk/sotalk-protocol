package group

import (
	"crypto/ed25519"
	"encoding/binary"
	"errors"

	"github.com/yourusername/sotalk-protocol/protocol"
)

// Sender-Keys Protocol for efficient group encryption
// Each sender has their own chain, receivers store sender states

var (
	ErrGroupNotFound       = errors.New("group not found")
	ErrSenderKeyNotFound   = errors.New("sender key not found")
	ErrInvalidGroupMessage = errors.New("invalid group message")
)

// SenderKeyState represents the state of a sender's chain in a group
type SenderKeyState struct {
	ChainID         string
	Iteration       uint32
	ChainKey        [32]byte
	SigningKey      IdentityKeyPair
	SolanaPublicKey ed25519.PublicKey // For signature verification
	MessageKeys     map[uint32][32]byte // Cached for out-of-order
}

// Copy creates a deep copy of the SenderKeyState
func (s *SenderKeyState) Copy() *SenderKeyState {
	// Copy message keys map
	messageKeysCopy := make(map[uint32][32]byte, len(s.MessageKeys))
	for k, v := range s.MessageKeys {
		messageKeysCopy[k] = v
	}

	// Copy Solana public key
	solanaPublicKeyCopy := make(ed25519.PublicKey, len(s.SolanaPublicKey))
	copy(solanaPublicKeyCopy, s.SolanaPublicKey)

	return &SenderKeyState{
		ChainID:         s.ChainID,
		Iteration:       s.Iteration,
		ChainKey:        s.ChainKey,
		SigningKey:      s.SigningKey,
		SolanaPublicKey: solanaPublicKeyCopy,
		MessageKeys:     messageKeysCopy,
	}
}

// IdentityKeyPair represents a X25519 key pair
type IdentityKeyPair struct {
	PublicKey  [32]byte
	PrivateKey [32]byte
}

// GroupSession represents a group encryption session
type GroupSession struct {
	GroupID      string
	SenderStates map[string]*SenderKeyState // userID -> state
}

// GroupEncryptedMessage represents an encrypted group message
type GroupEncryptedMessage struct {
	GroupID    string
	SenderID   string
	ChainID    string
	Iteration  uint32
	Ciphertext []byte
	Signature  []byte // Signed with sender's Solana key
}

// EncryptedMessage for distribution
type EncryptedMessage struct {
	Version         uint8
	SenderDeviceID  string
	ReceiverDevice  string
	EphemeralKey    [32]byte
	Counter         uint32
	PreviousCounter uint32
	Ciphertext      []byte
	AuthTag         []byte
	RatchetKey      [32]byte
	Signature       []byte
}

// RatchetSession from protocol
type RatchetSession = protocol.RatchetSession

// CreateSenderKey creates a new sender key state for a group member
func CreateSenderKey(groupID string, senderID string, solanaPublicKey ed25519.PublicKey) (*SenderKeyState, error) {
	// Generate random chain key
	chainKeyBytes, err := protocol.RandomBytes(32)
	if err != nil {
		return nil, err
	}

	var chainKey [32]byte
	copy(chainKey[:], chainKeyBytes)

	// Generate signing key pair
	privateKey, publicKey, err := protocol.GenerateX25519KeyPair()
	if err != nil {
		return nil, err
	}

	state := &SenderKeyState{
		ChainID:   generateChainID(groupID, senderID),
		Iteration: 0,
		ChainKey:  chainKey,
		SigningKey: IdentityKeyPair{
			PublicKey:  publicKey,
			PrivateKey: privateKey,
		},
		SolanaPublicKey: solanaPublicKey,
		MessageKeys:     make(map[uint32][32]byte),
	}

	return state, nil
}

// EncryptGroupMessage encrypts a message for a group using sender-keys
func EncryptGroupMessage(
	state *SenderKeyState,
	plaintext []byte,
	groupID string,
	senderID string,
	solanaPrivateKey ed25519.PrivateKey,
) (*GroupEncryptedMessage, error) {
	// Derive message key from current chain key
	messageKey, err := deriveSenderMessageKey(state.ChainKey)
	if err != nil {
		return nil, err
	}

	// Build associated data
	aad := buildGroupAAD(groupID, senderID, state.ChainID, state.Iteration)

	// Encrypt plaintext
	ciphertext, err := protocol.Encrypt(messageKey, plaintext, aad)
	if err != nil {
		return nil, err
	}

	// Create group message
	message := &GroupEncryptedMessage{
		GroupID:    groupID,
		SenderID:   senderID,
		ChainID:    state.ChainID,
		Iteration:  state.Iteration,
		Ciphertext: ciphertext,
	}

	// Sign the message with Solana key
	signData := buildGroupSignatureData(message)
	signature := ed25519.Sign(solanaPrivateKey, signData)
	message.Signature = signature

	// Advance sender chain
	newChainKey, err := advanceSenderChainKey(state.ChainKey)
	if err != nil {
		return nil, err
	}
	state.ChainKey = newChainKey
	state.Iteration++

	// Zero message key
	protocol.ZeroKey(&messageKey)

	return message, nil
}

// DecryptGroupMessage decrypts a group message using sender-keys
func DecryptGroupMessage(
	state *SenderKeyState,
	message *GroupEncryptedMessage,
) ([]byte, error) {
	// Verify signature using the Solana public key from sender state
	if !VerifyGroupMessageSignature(message, state.SolanaPublicKey) {
		return nil, errors.New("invalid signature")
	}

	// Check if we need to advance the chain to reach this iteration
	if message.Iteration < state.Iteration {
		// Try to use cached message key
		if cachedKey, exists := state.MessageKeys[message.Iteration]; exists {
			aad := buildGroupAAD(message.GroupID, message.SenderID, message.ChainID, message.Iteration)
			plaintext, err := protocol.Decrypt(cachedKey, message.Ciphertext, aad)
			if err != nil {
				return nil, errors.New("decryption failed")
			}
			return plaintext, nil
		}
		return nil, errors.New("message iteration too old")
	}

	// Skip iterations if necessary (out-of-order delivery)
	if message.Iteration > state.Iteration {
		if err := skipSenderIterations(state, message.Iteration); err != nil {
			return nil, err
		}
	}

	// Derive message key
	messageKey, err := deriveSenderMessageKey(state.ChainKey)
	if err != nil {
		return nil, err
	}

	// Decrypt
	aad := buildGroupAAD(message.GroupID, message.SenderID, message.ChainID, message.Iteration)
	plaintext, err := protocol.Decrypt(messageKey, message.Ciphertext, aad)
	if err != nil {
		protocol.ZeroKey(&messageKey)
		return nil, errors.New("decryption failed")
	}

	// Advance chain
	newChainKey, err := advanceSenderChainKey(state.ChainKey)
	if err != nil {
		protocol.ZeroKey(&messageKey)
		return nil, err
	}
	state.ChainKey = newChainKey
	state.Iteration++

	// Zero message key
	protocol.ZeroKey(&messageKey)

	return plaintext, nil
}

// CreateGroupSession creates a new group session
func CreateGroupSession(groupID string) *GroupSession {
	return &GroupSession{
		GroupID:      groupID,
		SenderStates: make(map[string]*SenderKeyState),
	}
}

// AddSenderState adds a sender's state to the group session
func AddSenderState(session *GroupSession, senderID string, state *SenderKeyState) {
	session.SenderStates[senderID] = state
}

// GetSenderState retrieves a sender's state from the group session
func GetSenderState(session *GroupSession, senderID string) (*SenderKeyState, error) {
	state, exists := session.SenderStates[senderID]
	if !exists {
		return nil, ErrSenderKeyNotFound
	}
	// Return a deep copy to prevent shared state issues
	return state.Copy(), nil
}

// CreateSenderKeyDistributionMessage creates a 1-to-1 encrypted message to distribute sender key
// This is sent to each group member so they can decrypt messages from this sender
func CreateSenderKeyDistributionMessage(
	state *SenderKeyState,
	recipientSession *RatchetSession,
	senderDeviceID string,
	recipientDeviceID string,
	solanaPrivateKey ed25519.PrivateKey,
) (*EncryptedMessage, error) {
	// Serialize sender key state
	stateData := serializeSenderKeyState(state)

	// Build associated data
	aad := []byte("sender-key-distribution")
	aad = append(aad, []byte(senderDeviceID)...)
	aad = append(aad, []byte(recipientDeviceID)...)

	// Encrypt using 1-to-1 ratchet session
	protocolMsg, err := protocol.RatchetEncrypt(recipientSession, stateData, aad)
	if err != nil {
		return nil, err
	}

	// Convert to local type
	message := convertFromProtocolEncryptedMessage(protocolMsg)

	// Set device IDs
	message.SenderDeviceID = senderDeviceID
	message.ReceiverDevice = recipientDeviceID

	// Sign with Solana key
	signData := buildDistributionSignatureData(message)
	signature := ed25519.Sign(solanaPrivateKey, signData)
	message.Signature = signature

	return message, nil
}

// ProcessSenderKeyDistribution processes a received sender key distribution message
func ProcessSenderKeyDistribution(
	session *RatchetSession,
	message *EncryptedMessage,
	solanaPublicKey ed25519.PublicKey,
) (*SenderKeyState, error) {
	// Verify signature
	if len(message.Signature) > 0 {
		signData := buildDistributionSignatureData(message)
		if !ed25519.Verify(solanaPublicKey, signData, message.Signature) {
			return nil, errors.New("invalid signature")
		}
	}

	// Build AAD
	aad := []byte("sender-key-distribution")
	aad = append(aad, []byte(message.SenderDeviceID)...)
	aad = append(aad, []byte(message.ReceiverDevice)...)

	// Convert to protocol type for decryption
	protocolMsg := convertToProtocolEncryptedMessage(message)

	// Decrypt
	stateData, err := protocol.RatchetDecrypt(session, protocolMsg, aad)
	if err != nil {
		return nil, err
	}

	// Deserialize sender key state
	state, err := deserializeSenderKeyState(stateData)
	if err != nil {
		return nil, err
	}

	return state, nil
}

// Helper functions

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

func generateChainID(groupID, senderID string) string {
	return groupID + ":" + senderID + ":chain"
}

func deriveSenderMessageKey(chainKey [32]byte) ([32]byte, error) {
	input := append(chainKey[:], 0x01)
	return protocol.KDF(input)
}

func advanceSenderChainKey(chainKey [32]byte) ([32]byte, error) {
	input := append(chainKey[:], 0x02)
	return protocol.KDF(input)
}

func skipSenderIterations(state *SenderKeyState, targetIteration uint32) error {
	maxSkip := uint32(1000)
	if targetIteration-state.Iteration > maxSkip {
		return errors.New("too many iterations to skip")
	}

	// Cache message keys for skipped iterations
	for state.Iteration < targetIteration {
		messageKey, err := deriveSenderMessageKey(state.ChainKey)
		if err != nil {
			return err
		}

		// Cache the key
		state.MessageKeys[state.Iteration] = messageKey

		// Advance chain
		newChainKey, err := advanceSenderChainKey(state.ChainKey)
		if err != nil {
			return err
		}
		state.ChainKey = newChainKey
		state.Iteration++
	}

	// Clean up old cached keys (keep only recent 100)
	if len(state.MessageKeys) > 100 {
		minIteration := state.Iteration - 100
		for iter := range state.MessageKeys {
			if iter < minIteration {
				key := state.MessageKeys[iter]
				protocol.ZeroKey(&key)
				delete(state.MessageKeys, iter)
			}
		}
	}

	return nil
}

func buildGroupAAD(groupID, senderID, chainID string, iteration uint32) []byte {
	aad := make([]byte, 0, len(groupID)+len(senderID)+len(chainID)+4)
	aad = append(aad, []byte(groupID)...)
	aad = append(aad, []byte(senderID)...)
	aad = append(aad, []byte(chainID)...)

	iterBytes := make([]byte, 4)
	binary.BigEndian.PutUint32(iterBytes, iteration)
	aad = append(aad, iterBytes...)

	return aad
}

func buildGroupSignatureData(message *GroupEncryptedMessage) []byte {
	data := make([]byte, 0, len(message.GroupID)+len(message.SenderID)+len(message.ChainID)+4+len(message.Ciphertext))
	data = append(data, []byte(message.GroupID)...)
	data = append(data, []byte(message.SenderID)...)
	data = append(data, []byte(message.ChainID)...)

	iterBytes := make([]byte, 4)
	binary.BigEndian.PutUint32(iterBytes, message.Iteration)
	data = append(data, iterBytes...)
	data = append(data, message.Ciphertext...)

	return data
}

func buildDistributionSignatureData(message *EncryptedMessage) []byte {
	data := make([]byte, 0)
	data = append(data, []byte("sender-key-distribution")...)
	data = append(data, []byte(message.SenderDeviceID)...)
	data = append(data, []byte(message.ReceiverDevice)...)
	data = append(data, message.Ciphertext...)
	return data
}

func VerifyGroupMessageSignature(message *GroupEncryptedMessage, solanaPublicKey ed25519.PublicKey) bool {
	if len(message.Signature) == 0 {
		return false
	}

	signData := buildGroupSignatureData(message)
	return ed25519.Verify(solanaPublicKey, signData, message.Signature)
}

func serializeSenderKeyState(state *SenderKeyState) []byte {
	chainIDBytes := []byte(state.ChainID)
	size := 2 + len(chainIDBytes) + 4 + 32 + 64 + 4 + len(state.MessageKeys)*(4+32)

	data := make([]byte, 0, size)

	// Chain ID
	binary.BigEndian.PutUint16(data[:2], uint16(len(chainIDBytes)))
	data = append(data[:2], chainIDBytes...)

	// Iteration
	iterBytes := make([]byte, 4)
	binary.BigEndian.PutUint32(iterBytes, state.Iteration)
	data = append(data, iterBytes...)

	// Chain key
	data = append(data, state.ChainKey[:]...)

	// Signing key
	data = append(data, state.SigningKey.PrivateKey[:]...)
	data = append(data, state.SigningKey.PublicKey[:]...)

	// Message keys count
	countBytes := make([]byte, 4)
	binary.BigEndian.PutUint32(countBytes, uint32(len(state.MessageKeys)))
	data = append(data, countBytes...)

	// Message keys
	for iter, key := range state.MessageKeys {
		binary.BigEndian.PutUint32(iterBytes, iter)
		data = append(data, iterBytes...)
		data = append(data, key[:]...)
	}

	return data
}

func deserializeSenderKeyState(data []byte) (*SenderKeyState, error) {
	if len(data) < 2+4+32+64+4 {
		return nil, errors.New("invalid sender key state data")
	}

	offset := 0
	state := &SenderKeyState{
		MessageKeys: make(map[uint32][32]byte),
	}

	// Chain ID
	chainIDLen := binary.BigEndian.Uint16(data[offset:])
	offset += 2
	if offset+int(chainIDLen) > len(data) {
		return nil, errors.New("invalid chain ID length")
	}
	state.ChainID = string(data[offset : offset+int(chainIDLen)])
	offset += int(chainIDLen)

	// Iteration
	state.Iteration = binary.BigEndian.Uint32(data[offset:])
	offset += 4

	// Chain key
	copy(state.ChainKey[:], data[offset:offset+32])
	offset += 32

	// Signing key
	copy(state.SigningKey.PrivateKey[:], data[offset:offset+32])
	offset += 32
	copy(state.SigningKey.PublicKey[:], data[offset:offset+32])
	offset += 32

	// Message keys count
	if offset+4 > len(data) {
		return nil, errors.New("invalid message keys count")
	}
	count := binary.BigEndian.Uint32(data[offset:])
	offset += 4

	// Message keys
	for i := uint32(0); i < count; i++ {
		if offset+4+32 > len(data) {
			return nil, errors.New("invalid message key data")
		}

		iter := binary.BigEndian.Uint32(data[offset:])
		offset += 4

		var key [32]byte
		copy(key[:], data[offset:offset+32])
		offset += 32

		state.MessageKeys[iter] = key
	}

	return state, nil
}
