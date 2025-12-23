package protocol

// Types for the Double Ratchet algorithm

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
	RatchetKey    [32]byte
	MessageNumber uint32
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

// IdentityKeyPair represents a X25519 key pair for encryption
type IdentityKeyPair struct {
	PublicKey  [32]byte
	PrivateKey [32]byte
}

// EncryptedMessage represents an encrypted message (for Double Ratchet output)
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
