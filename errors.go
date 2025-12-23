package sotalk

import "errors"

var (
	// ErrInvalidKey indicates an invalid cryptographic key
	ErrInvalidKey = errors.New("sotalk: invalid key")

	// ErrInvalidKeySize indicates incorrect key size
	ErrInvalidKeySize = errors.New("sotalk: invalid key size")

	// ErrInvalidSignature indicates signature verification failed
	ErrInvalidSignature = errors.New("sotalk: invalid signature")

	// ErrSessionNotFound indicates no session exists
	ErrSessionNotFound = errors.New("sotalk: session not found")

	// ErrDeviceNotFound indicates device doesn't exist
	ErrDeviceNotFound = errors.New("sotalk: device not found")

	// ErrPreKeyNotFound indicates no pre-keys available
	ErrPreKeyNotFound = errors.New("sotalk: pre-key not found")

	// ErrDecryptionFailed indicates message decryption failed
	ErrDecryptionFailed = errors.New("sotalk: decryption failed")

	// ErrEncryptionFailed indicates message encryption failed
	ErrEncryptionFailed = errors.New("sotalk: encryption failed")

	// ErrInvalidMessage indicates malformed message
	ErrInvalidMessage = errors.New("sotalk: invalid message format")

	// ErrMessageTooOld indicates message is too old (counter too low)
	ErrMessageTooOld = errors.New("sotalk: message too old")

	// ErrDuplicateMessage indicates duplicate message counter
	ErrDuplicateMessage = errors.New("sotalk: duplicate message")

	// ErrGroupNotFound indicates group session doesn't exist
	ErrGroupNotFound = errors.New("sotalk: group not found")

	// ErrSenderKeyNotFound indicates sender key state not found
	ErrSenderKeyNotFound = errors.New("sotalk: sender key not found")

	// ErrInvalidPreKeyBundle indicates invalid pre-key bundle
	ErrInvalidPreKeyBundle = errors.New("sotalk: invalid pre-key bundle")

	// ErrNotInitialized indicates protocol not initialized
	ErrNotInitialized = errors.New("sotalk: protocol not initialized")

	// ErrAlreadyInitialized indicates protocol already initialized
	ErrAlreadyInitialized = errors.New("sotalk: already initialized")

	// ErrInvalidPassword indicates incorrect backup password
	ErrInvalidPassword = errors.New("sotalk: invalid backup password")

	// ErrBackupCorrupted indicates backup data is corrupted
	ErrBackupCorrupted = errors.New("sotalk: backup corrupted")
)
