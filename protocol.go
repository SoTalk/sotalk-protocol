package sotalk

import (
	"crypto/ed25519"
	"errors"
	"sync"

	"github.com/yourusername/sotalk-protocol/group"
	"github.com/yourusername/sotalk-protocol/message"
	"github.com/yourusername/sotalk-protocol/protocol"
)

// Protocol is the main interface for SoTalk encryption
type Protocol interface {
	// Initialize protocol with Solana keypair
	Initialize(solanaPrivateKey ed25519.PrivateKey, deviceID string) error

	// Device management
	RegisterDevice() (*protocol.PreKeyBundle, error)
	GeneratePreKeys(count int) ([]protocol.PreKey, error)

	// 1-to-1 messaging
	EncryptMessage(recipientID string, recipientDeviceID string, plaintext []byte) ([]byte, error)
	DecryptMessage(senderID string, encrypted []byte) ([]byte, error)

	// Session management
	InitiateSession(recipientID string, recipientDeviceID string, preKeyBundle protocol.PreKeyBundle) error
	GetSession(peerID string, peerDeviceID string) (*protocol.RatchetSession, error)
	HasSession(peerID string, peerDeviceID string) bool

	// Group messaging
	CreateGroupSession(groupID string) error
	EncryptGroupMessage(groupID string, plaintext []byte) ([]byte, error)
	DecryptGroupMessage(groupID string, senderID string, encrypted []byte) ([]byte, error)
	AddGroupMember(groupID string, memberID string, memberSolanaPublicKey ed25519.PublicKey, memberSession *protocol.RatchetSession) error
	DistributeSenderKey(groupID string, recipientID string, recipientDeviceID string) ([]byte, error)
	ProcessSenderKeyDistribution(senderID string, encrypted []byte) error

	// Utility
	GetIdentityKey() ([32]byte, error)
	GetDeviceID() string
	IsInitialized() bool

	// Testing helpers
	GetSenderKeyForGroup(groupID string) (*group.SenderKeyState, error)
	AddSenderKeyToGroup(groupID string, senderID string, state *group.SenderKeyState) error
}

// sotalkProtocol is the concrete implementation
type sotalkProtocol struct {
	mu sync.RWMutex

	// State
	initialized       bool
	deviceID          string
	solanaPrivateKey  ed25519.PrivateKey
	solanaPublicKey   ed25519.PublicKey
	identityKey       protocol.IdentityKeyPair
	signedPreKey      protocol.PreKey
	oneTimePreKeys    []protocol.PreKey
	nextPreKeyID      uint32

	// Sessions
	sessions        map[string]*protocol.RatchetSession // peerID:deviceID -> session
	peerPublicKeys  map[string]ed25519.PublicKey        // peerID:deviceID -> peer's Solana public key
	ephemeralKeys   map[string][32]byte                 // peerID:deviceID -> X3DH ephemeral key (for first message)
	preKeyInfo      map[string]PreKeyInfo               // peerID:deviceID -> which pre-keys were used
	groupSessions   map[string]*group.GroupSession      // groupID -> session

	// Config
	config Config
}

// PreKeyInfo stores which pre-keys were used for a session
type PreKeyInfo struct {
	SignedPreKeyID  uint32
	OneTimePreKeyID uint32 // 0 if no one-time pre-key was used
}

// NewProtocol creates a new SoTalk protocol instance
func NewProtocol(config Config) (Protocol, error) {
	if config.PreKeyCount == 0 {
		config.PreKeyCount = 100 // Default
	}

	return &sotalkProtocol{
		sessions:       make(map[string]*protocol.RatchetSession),
		peerPublicKeys: make(map[string]ed25519.PublicKey),
		ephemeralKeys:  make(map[string][32]byte),
		preKeyInfo:     make(map[string]PreKeyInfo),
		groupSessions:  make(map[string]*group.GroupSession),
		config:         config,
		nextPreKeyID:   1,
	}, nil
}

// Helper conversion functions between group and message types

func convertGroupToMessageGroupEncryptedMessage(msg *group.GroupEncryptedMessage) *message.GroupEncryptedMessage {
	return &message.GroupEncryptedMessage{
		GroupID:    msg.GroupID,
		SenderID:   msg.SenderID,
		ChainID:    msg.ChainID,
		Iteration:  msg.Iteration,
		Ciphertext: msg.Ciphertext,
		Signature:  msg.Signature,
	}
}

func convertMessageToGroupGroupEncryptedMessage(msg *message.GroupEncryptedMessage) *group.GroupEncryptedMessage {
	return &group.GroupEncryptedMessage{
		GroupID:    msg.GroupID,
		SenderID:   msg.SenderID,
		ChainID:    msg.ChainID,
		Iteration:  msg.Iteration,
		Ciphertext: msg.Ciphertext,
		Signature:  msg.Signature,
	}
}

func convertGroupToMessageEncryptedMessage(msg *group.EncryptedMessage) *message.EncryptedMessage {
	return &message.EncryptedMessage{
		Version:         msg.Version,
		SenderDeviceID:  msg.SenderDeviceID,
		ReceiverDevice:  msg.ReceiverDevice,
		EphemeralKey:    msg.EphemeralKey,
		Counter:         msg.Counter,
		PreviousCounter: msg.PreviousCounter,
		Ciphertext:      msg.Ciphertext,
		AuthTag:         msg.AuthTag,
		RatchetKey:      msg.RatchetKey,
		Signature:       msg.Signature,
	}
}

func convertMessageToGroupEncryptedMessage(msg *message.EncryptedMessage) *group.EncryptedMessage {
	return &group.EncryptedMessage{
		Version:         msg.Version,
		SenderDeviceID:  msg.SenderDeviceID,
		ReceiverDevice:  msg.ReceiverDevice,
		EphemeralKey:    msg.EphemeralKey,
		Counter:         msg.Counter,
		PreviousCounter: msg.PreviousCounter,
		Ciphertext:      msg.Ciphertext,
		AuthTag:         msg.AuthTag,
		RatchetKey:      msg.RatchetKey,
		Signature:       msg.Signature,
	}
}

// Initialize initializes the protocol with a Solana keypair
func (p *sotalkProtocol) Initialize(solanaPrivateKey ed25519.PrivateKey, deviceID string) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.initialized {
		return ErrAlreadyInitialized
	}

	if len(solanaPrivateKey) != ed25519.PrivateKeySize {
		return ErrInvalidKey
	}

	p.solanaPrivateKey = solanaPrivateKey
	p.solanaPublicKey = solanaPrivateKey.Public().(ed25519.PublicKey)
	p.deviceID = deviceID

	// Convert Ed25519 keys to X25519 for encryption
	x25519Private, err := protocol.Ed25519PrivateKeyToX25519(solanaPrivateKey)
	if err != nil {
		return err
	}

	x25519Public, err := protocol.Ed25519PublicKeyToX25519(p.solanaPublicKey)
	if err != nil {
		return err
	}

	p.identityKey = protocol.IdentityKeyPair{
		PublicKey:  x25519Public,
		PrivateKey: x25519Private,
	}

	// Generate signed pre-key
	signedPreKey, err := protocol.GenerateSignedPreKey(0, solanaPrivateKey)
	if err != nil {
		return err
	}
	p.signedPreKey = signedPreKey

	// Generate one-time pre-keys
	oneTimePreKeys, err := protocol.GenerateOneTimePreKeys(p.config.PreKeyCount, 1)
	if err != nil {
		return err
	}
	p.oneTimePreKeys = oneTimePreKeys
	p.nextPreKeyID = uint32(p.config.PreKeyCount + 1)

	p.initialized = true
	return nil
}

// RegisterDevice generates a pre-key bundle for this device
func (p *sotalkProtocol) RegisterDevice() (*protocol.PreKeyBundle, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()

	if !p.initialized {
		return nil, ErrNotInitialized
	}

	// Get one one-time pre-key
	var oneTimePreKey *protocol.PreKey
	if len(p.oneTimePreKeys) > 0 {
		oneTimePreKey = &p.oneTimePreKeys[0]
	}

	// Generate pre-key bundle
	bundle, err := protocol.GeneratePreKeyBundle(
		"", // UserID will be set by caller
		p.deviceID,
		p.identityKey,
		p.signedPreKey,
		oneTimePreKey,
		p.solanaPrivateKey,
	)
	if err != nil {
		return nil, err
	}

	// Add Solana public key to bundle
	bundle.SolanaPublicKey = p.solanaPublicKey

	return &bundle, nil
}

// GeneratePreKeys generates additional pre-keys
func (p *sotalkProtocol) GeneratePreKeys(count int) ([]protocol.PreKey, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if !p.initialized {
		return nil, ErrNotInitialized
	}

	newPreKeys, err := protocol.GenerateOneTimePreKeys(count, p.nextPreKeyID)
	if err != nil {
		return nil, err
	}

	p.oneTimePreKeys = append(p.oneTimePreKeys, newPreKeys...)
	p.nextPreKeyID += uint32(count)

	return newPreKeys, nil
}

// InitiateSession initiates a new session with a recipient
func (p *sotalkProtocol) InitiateSession(recipientID string, recipientDeviceID string, preKeyBundle protocol.PreKeyBundle) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if !p.initialized {
		return ErrNotInitialized
	}

	sessionKey := makeSessionKey(recipientID, recipientDeviceID)

	// Check if session already exists
	if _, exists := p.sessions[sessionKey]; exists {
		return nil // Session already exists
	}

	// Perform X3DH key exchange
	sharedSecret, ephemeralKey, err := protocol.InitiateX3DH(p.identityKey, preKeyBundle)
	if err != nil {
		return err
	}

	// Initialize Double Ratchet session
	// InitializeRatchetSession will generate a fresh DH key pair for Alice
	session, err := protocol.InitializeRatchetSession(sharedSecret, preKeyBundle.SignedPreKey.KeyPair.PublicKey, true)
	if err != nil {
		return err
	}

	// Store the X3DH ephemeral key - it will be included in messages so Bob can perform X3DH respond
	p.ephemeralKeys[sessionKey] = ephemeralKey

	p.sessions[sessionKey] = session

	// Store peer's Solana public key for signature verification
	p.peerPublicKeys[sessionKey] = preKeyBundle.SolanaPublicKey

	// Store which pre-keys were used for this session (needed for receiver to compute same shared secret)
	preKeyInfo := PreKeyInfo{
		SignedPreKeyID: preKeyBundle.SignedPreKey.ID,
	}
	if preKeyBundle.OneTimePreKey != nil {
		preKeyInfo.OneTimePreKeyID = preKeyBundle.OneTimePreKey.ID
	}
	p.preKeyInfo[sessionKey] = preKeyInfo

	return nil
}

// EncryptMessage encrypts a 1-to-1 message
func (p *sotalkProtocol) EncryptMessage(recipientID string, recipientDeviceID string, plaintext []byte) ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if !p.initialized {
		return nil, ErrNotInitialized
	}

	sessionKey := makeSessionKey(recipientID, recipientDeviceID)
	session, exists := p.sessions[sessionKey]
	if !exists {
		return nil, ErrSessionNotFound
	}

	// Get the X3DH ephemeral key if it exists (will be zero if not found)
	ephemeralKey := p.ephemeralKeys[sessionKey]

	// Get pre-key info
	preKeyInfo := p.preKeyInfo[sessionKey]

	// Encrypt message
	encryptedMsg, err := message.EncryptMessage(
		session,
		plaintext,
		p.deviceID,
		recipientDeviceID,
		p.identityKey.PublicKey,
		ephemeralKey,
		p.solanaPrivateKey,
	)
	if err != nil {
		return nil, err
	}

	// Set the pre-key IDs so receiver can perform X3DH respond with correct keys
	encryptedMsg.SignedPreKeyID = preKeyInfo.SignedPreKeyID
	encryptedMsg.OneTimePreKeyID = preKeyInfo.OneTimePreKeyID

	// Serialize to wire format
	serialized, err := message.SerializeEncryptedMessage(encryptedMsg)
	if err != nil {
		return nil, err
	}

	return serialized, nil
}

// DecryptMessage decrypts a 1-to-1 message
func (p *sotalkProtocol) DecryptMessage(senderID string, encrypted []byte) ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if !p.initialized {
		return nil, ErrNotInitialized
	}

	// Deserialize message
	encryptedMsg, err := message.DeserializeEncryptedMessage(encrypted)
	if err != nil {
		return nil, err
	}

	// Find session
	sessionKey := makeSessionKey(senderID, encryptedMsg.SenderDeviceID)
	session, exists := p.sessions[sessionKey]
	if !exists {
		// Perform X3DH respond to compute shared secret
		// Find the correct pre-keys based on the IDs in the message

		// Find signed pre-key (should match p.signedPreKey.ID)
		if p.signedPreKey.ID != encryptedMsg.SignedPreKeyID {
			return nil, ErrSessionNotFound // Wrong signed pre-key ID
		}

		// Find one-time pre-key if used
		var oneTimePreKey *protocol.PreKey
		if encryptedMsg.OneTimePreKeyID != 0 {
			// Search for the one-time pre-key with matching ID
			for i := range p.oneTimePreKeys {
				if p.oneTimePreKeys[i].ID == encryptedMsg.OneTimePreKeyID {
					oneTimePreKey = &p.oneTimePreKeys[i]
					break
				}
			}
			if oneTimePreKey == nil {
				return nil, ErrSessionNotFound // One-time pre-key not found
			}
		}

		sharedSecret, err := protocol.RespondX3DH(
			p.identityKey,
			p.signedPreKey,
			oneTimePreKey,
			encryptedMsg.EphemeralKey,
			encryptedMsg.SenderIdentityKey,
		)
		if err != nil {
			return nil, err
		}

		// Initialize Double Ratchet session as responder
		session, err = protocol.InitializeRatchetSession(
			sharedSecret,
			encryptedMsg.RatchetKey,
			false,
		)
		if err != nil {
			return nil, err
		}
		p.sessions[sessionKey] = session
	}

	// Decrypt message (sender's public key is embedded in the message)
	plaintext, err := message.DecryptMessage(session, encryptedMsg)
	if err != nil {
		return nil, err
	}

	// Store sender's public key for future reference
	p.peerPublicKeys[sessionKey] = encryptedMsg.SenderPublicKey

	return plaintext, nil
}

// CreateGroupSession creates a new group session
func (p *sotalkProtocol) CreateGroupSession(groupID string) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if !p.initialized {
		return ErrNotInitialized
	}

	// Check if group already exists
	if _, exists := p.groupSessions[groupID]; exists {
		return nil // Already exists
	}

	// Create group session
	groupSession := group.CreateGroupSession(groupID)
	p.groupSessions[groupID] = groupSession

	// Create sender key for this user
	senderKey, err := group.CreateSenderKey(groupID, p.deviceID, p.solanaPublicKey)
	if err != nil {
		return err
	}

	group.AddSenderState(groupSession, p.deviceID, senderKey)
	return nil
}

// EncryptGroupMessage encrypts a group message
func (p *sotalkProtocol) EncryptGroupMessage(groupID string, plaintext []byte) ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if !p.initialized {
		return nil, ErrNotInitialized
	}

	groupSession, exists := p.groupSessions[groupID]
	if !exists {
		return nil, ErrGroupNotFound
	}

	// Get our sender state
	senderState, err := group.GetSenderState(groupSession, p.deviceID)
	if err != nil {
		return nil, err
	}

	// Encrypt
	groupEncryptedMsg, err := group.EncryptGroupMessage(
		senderState,
		plaintext,
		groupID,
		p.deviceID,
		p.solanaPrivateKey,
	)
	if err != nil {
		return nil, err
	}

	// Convert to message type for serialization
	msgForSerialization := convertGroupToMessageGroupEncryptedMessage(groupEncryptedMsg)

	// Serialize
	serialized, err := message.SerializeGroupEncryptedMessage(msgForSerialization)
	if err != nil {
		return nil, err
	}

	return serialized, nil
}

// DecryptGroupMessage decrypts a group message
func (p *sotalkProtocol) DecryptGroupMessage(groupID string, senderID string, encrypted []byte) ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if !p.initialized {
		return nil, ErrNotInitialized
	}

	groupSession, exists := p.groupSessions[groupID]
	if !exists {
		return nil, ErrGroupNotFound
	}

	// Deserialize
	messageEncryptedMsg, err := message.DeserializeGroupEncryptedMessage(encrypted)
	if err != nil {
		return nil, err
	}

	// Convert to group type for decryption
	groupEncryptedMsg := convertMessageToGroupGroupEncryptedMessage(messageEncryptedMsg)

	// Get sender state
	senderState, err := group.GetSenderState(groupSession, senderID)
	if err != nil {
		return nil, err
	}

	// Decrypt
	plaintext, err := group.DecryptGroupMessage(senderState, groupEncryptedMsg)
	if err != nil {
		return nil, err
	}

	return plaintext, nil
}

// AddGroupMember adds a member to a group session
func (p *sotalkProtocol) AddGroupMember(groupID string, memberID string, memberSolanaPublicKey ed25519.PublicKey, memberSession *protocol.RatchetSession) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if !p.initialized {
		return ErrNotInitialized
	}

	groupSession, exists := p.groupSessions[groupID]
	if !exists {
		return ErrGroupNotFound
	}

	// Create sender key for the new member
	senderKey, err := group.CreateSenderKey(groupID, memberID, memberSolanaPublicKey)
	if err != nil {
		return err
	}

	group.AddSenderState(groupSession, memberID, senderKey)
	return nil
}

// DistributeSenderKey distributes our sender key to a group member
func (p *sotalkProtocol) DistributeSenderKey(groupID string, recipientID string, recipientDeviceID string) ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if !p.initialized {
		return nil, ErrNotInitialized
	}

	groupSession, exists := p.groupSessions[groupID]
	if !exists {
		return nil, ErrGroupNotFound
	}

	// Get our sender state
	senderState, err := group.GetSenderState(groupSession, p.deviceID)
	if err != nil {
		return nil, err
	}

	// Get 1-to-1 session with recipient
	sessionKey := makeSessionKey(recipientID, recipientDeviceID)
	recipientSession, exists := p.sessions[sessionKey]
	if !exists {
		return nil, ErrSessionNotFound
	}

	// Create distribution message
	groupDistMsg, err := group.CreateSenderKeyDistributionMessage(
		senderState,
		recipientSession,
		p.deviceID,
		recipientDeviceID,
		p.solanaPrivateKey,
	)
	if err != nil {
		return nil, err
	}

	// Convert to message type for serialization
	msgForSerialization := convertGroupToMessageEncryptedMessage(groupDistMsg)

	// Serialize
	serialized, err := message.SerializeEncryptedMessage(msgForSerialization)
	if err != nil {
		return nil, err
	}

	return serialized, nil
}

// ProcessSenderKeyDistribution processes a received sender key distribution
func (p *sotalkProtocol) ProcessSenderKeyDistribution(senderID string, encrypted []byte) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if !p.initialized {
		return ErrNotInitialized
	}

	// Deserialize
	messageDistMsg, err := message.DeserializeEncryptedMessage(encrypted)
	if err != nil {
		return err
	}

	// Get session with sender
	sessionKey := makeSessionKey(senderID, messageDistMsg.SenderDeviceID)
	senderSession, exists := p.sessions[sessionKey]
	if !exists {
		return ErrSessionNotFound
	}

	// Convert to group type for processing
	groupDistMsg := convertMessageToGroupEncryptedMessage(messageDistMsg)

	// Process distribution
	senderState, err := group.ProcessSenderKeyDistribution(senderSession, groupDistMsg, p.solanaPublicKey)
	if err != nil {
		return err
	}

	// Extract group ID from chain ID (format: groupID:senderID:chain)
	chainParts := []byte(senderState.ChainID)
	var groupID string
	for i, b := range chainParts {
		if b == ':' {
			groupID = string(chainParts[:i])
			break
		}
	}

	if groupID == "" {
		return errors.New("invalid chain ID format")
	}

	// Get or create group session
	groupSession, exists := p.groupSessions[groupID]
	if !exists {
		groupSession = group.CreateGroupSession(groupID)
		p.groupSessions[groupID] = groupSession
	}

	// Add sender state
	group.AddSenderState(groupSession, senderID, senderState)
	return nil
}

// GetSession retrieves a session
func (p *sotalkProtocol) GetSession(peerID string, peerDeviceID string) (*protocol.RatchetSession, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()

	sessionKey := makeSessionKey(peerID, peerDeviceID)
	session, exists := p.sessions[sessionKey]
	if !exists {
		return nil, ErrSessionNotFound
	}

	return session, nil
}

// HasSession checks if a session exists
func (p *sotalkProtocol) HasSession(peerID string, peerDeviceID string) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()

	sessionKey := makeSessionKey(peerID, peerDeviceID)
	_, exists := p.sessions[sessionKey]
	return exists
}

// GetIdentityKey returns the identity public key
func (p *sotalkProtocol) GetIdentityKey() ([32]byte, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()

	if !p.initialized {
		return [32]byte{}, ErrNotInitialized
	}

	return p.identityKey.PublicKey, nil
}

// GetDeviceID returns the device ID
func (p *sotalkProtocol) GetDeviceID() string {
	p.mu.RLock()
	defer p.mu.RUnlock()

	return p.deviceID
}

// IsInitialized checks if the protocol is initialized
func (p *sotalkProtocol) IsInitialized() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()

	return p.initialized
}

// GetSenderKeyForGroup returns the sender key state for this device in a group (for testing)
func (p *sotalkProtocol) GetSenderKeyForGroup(groupID string) (*group.SenderKeyState, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()

	if !p.initialized {
		return nil, ErrNotInitialized
	}

	groupSession, exists := p.groupSessions[groupID]
	if !exists {
		return nil, ErrGroupNotFound
	}

	state, err := group.GetSenderState(groupSession, p.deviceID)
	if err != nil {
		return nil, err
	}

	return state, nil
}

// AddSenderKeyToGroup adds a sender key state to a group (for testing)
func (p *sotalkProtocol) AddSenderKeyToGroup(groupID string, senderID string, state *group.SenderKeyState) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if !p.initialized {
		return ErrNotInitialized
	}

	groupSession, exists := p.groupSessions[groupID]
	if !exists {
		return ErrGroupNotFound
	}

	group.AddSenderState(groupSession, senderID, state)
	return nil
}

// Helper functions

func makeSessionKey(peerID, deviceID string) string {
	return peerID + ":" + deviceID
}
