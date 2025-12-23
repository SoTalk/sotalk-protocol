package sotalk

import "time"

// IdentityKeyPair represents a X25519 key pair for encryption
// Derived from Solana Ed25519 keys
type IdentityKeyPair struct {
	PublicKey  [32]byte
	PrivateKey [32]byte
}

// PreKey represents a pre-generated key for X3DH
type PreKey struct {
	ID        uint32
	KeyPair   IdentityKeyPair
	Signature []byte // Signed with Solana Ed25519 key
}

// PreKeyBundle contains all keys needed to initiate a session
type PreKeyBundle struct {
	UserID          string
	DeviceID        string
	IdentityKey     [32]byte // X25519 public key
	SignedPreKey    PreKey
	PreKeySignature []byte // Signed with Solana Ed25519 key
	OneTimePreKey   *PreKey
}

// Device represents a registered device
type Device struct {
	ID             string
	IdentityKey    IdentityKeyPair
	SignedPreKey   PreKey
	OneTimePreKeys []PreKey
	RegistrationID uint32
	Timestamp      time.Time
}

// ChainKey represents a symmetric key in the ratchet chain
type ChainKey struct {
	Key   [32]byte
	Index uint32
}

// ChainState represents the state of a message chain
type ChainState struct {
	ChainKey      [32]byte
	MessageNumber uint32
}

// MessageKey is used as a key in the skipped message keys map
type MessageKey struct {
	RatchetKey     [32]byte
	MessageNumber  uint32
}

// RatchetSession represents a Double Ratchet session state
type RatchetSession struct {
	RootKey              [32]byte
	SendingChain         ChainState
	ReceivingChain       ChainState
	DHSelf               IdentityKeyPair // Current DH key pair
	DHRemote             [32]byte         // Remote's current DH public key
	SendMessageNumber    uint32
	ReceiveMessageNumber uint32
	PreviousSendingChain uint32
	SkippedMessageKeys   map[MessageKey][32]byte // For out-of-order messages
}

// EncryptedMessage represents an encrypted message in wire format
type EncryptedMessage struct {
	Version         uint8
	SenderDeviceID  string
	ReceiverDevice  string
	EphemeralKey    [32]byte // For X3DH
	Counter         uint32
	PreviousCounter uint32
	Ciphertext      []byte
	AuthTag         []byte   // AES-GCM authentication tag
	RatchetKey      [32]byte // Current ratchet public key
	Signature       []byte   // Solana signature for authenticity
}

// SenderKeyState represents the state of a sender's chain in a group
type SenderKeyState struct {
	ChainID     string
	Iteration   uint32
	ChainKey    [32]byte
	SigningKey  IdentityKeyPair
	MessageKeys map[uint32][32]byte // Cached for out-of-order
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

// KeyBackup represents an encrypted backup of all keys
type KeyBackup struct {
	Version       uint8
	UserID        string
	Devices       []DeviceBackup
	Sessions      []SessionBackup
	SenderKeys    []SenderKeyBackup
	Timestamp     time.Time
	EncryptedBlob []byte // Encrypted with recovery key
}

// DeviceBackup represents a backed up device
type DeviceBackup struct {
	DeviceID    string
	IdentityKey []byte // Encrypted
	PreKeys     []byte // Encrypted
}

// SessionBackup represents a backed up session
type SessionBackup struct {
	PeerUserID   string
	PeerDeviceID string
	SessionState []byte // Encrypted
}

// SenderKeyBackup represents a backed up sender key
type SenderKeyBackup struct {
	GroupID  string
	ChainID  string
	KeyState []byte // Encrypted
}

// Config holds configuration for the SoTalk Protocol
type Config struct {
	DeviceID string
	// Number of pre-keys to generate (default: 100)
	PreKeyCount int
	// Enable debug logging
	Debug bool
}
