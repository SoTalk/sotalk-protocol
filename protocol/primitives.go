package protocol

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"errors"
	"io"

	"filippo.io/edwards25519"
	"filippo.io/edwards25519/field"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"
)

const (
	// KeySize is the size of symmetric keys (256 bits)
	KeySize = 32

	// NonceSize is the size of AES-GCM nonces (96 bits)
	NonceSize = 12

	// TagSize is the size of AES-GCM authentication tags (128 bits)
	TagSize = 16

	// Ed25519PublicKeySize is the size of Ed25519 public keys
	Ed25519PublicKeySize = 32

	// Ed25519PrivateKeySize is the size of Ed25519 private keys
	Ed25519PrivateKeySize = 64

	// X25519PublicKeySize is the size of X25519 public keys
	X25519PublicKeySize = 32

	// X25519PrivateKeySize is the size of X25519 private keys
	X25519PrivateKeySize = 32
)

var (
	ErrInvalidKeySize     = errors.New("invalid key size")
	ErrInvalidNonceSize   = errors.New("invalid nonce size")
	ErrInvalidCiphertext  = errors.New("invalid ciphertext")
	ErrAuthenticationFailed = errors.New("authentication failed")
)

// Ed25519PublicKeyToX25519 converts an Ed25519 public key to X25519
// This allows using Solana signing keys for encryption
// Uses the birational map from Edwards25519 to Curve25519: u = (1+y)/(1-y) mod p
func Ed25519PublicKeyToX25519(ed25519PublicKey ed25519.PublicKey) ([32]byte, error) {
	var x25519PublicKey [32]byte

	if len(ed25519PublicKey) != Ed25519PublicKeySize {
		return x25519PublicKey, ErrInvalidKeySize
	}

	// Decode the Ed25519 public key as a point on the Edwards curve
	point, err := (&edwards25519.Point{}).SetBytes(ed25519PublicKey)
	if err != nil {
		return x25519PublicKey, errors.New("invalid Ed25519 public key")
	}

	// Extract the y-coordinate from the Edwards point
	// The Ed25519 public key encodes the y-coordinate
	yBytes := point.Bytes()

	// Decode y as a field element
	y := &field.Element{}
	if _, err := y.SetBytes(yBytes); err != nil {
		return x25519PublicKey, errors.New("failed to decode y coordinate")
	}

	// Perform the birational map: u = (1+y)/(1-y) mod p
	// This converts from Edwards curve to Montgomery curve

	one := &field.Element{}
	one.One()

	// Compute numerator: 1 + y
	numerator := &field.Element{}
	numerator.Add(one, y)

	// Compute denominator: 1 - y
	denominator := &field.Element{}
	denominator.Subtract(one, y)

	// Compute u = numerator / denominator = numerator * denominator^(-1)
	denominatorInv := &field.Element{}
	denominatorInv.Invert(denominator)

	u := &field.Element{}
	u.Multiply(numerator, denominatorInv)

	// Encode u as the X25519 public key
	copy(x25519PublicKey[:], u.Bytes())

	return x25519PublicKey, nil
}

// Ed25519PrivateKeyToX25519 converts an Ed25519 private key to X25519
// This allows using Solana signing keys for encryption
func Ed25519PrivateKeyToX25519(ed25519PrivateKey ed25519.PrivateKey) ([32]byte, error) {
	var x25519PrivateKey [32]byte

	if len(ed25519PrivateKey) != Ed25519PrivateKeySize {
		return x25519PrivateKey, ErrInvalidKeySize
	}

	// Ed25519 private key is 64 bytes: 32-byte seed + 32-byte public key
	// We need the seed (first 32 bytes) and hash it with SHA-512
	// Then use the first 32 bytes of the hash as the X25519 private key

	seed := ed25519PrivateKey[:32]
	hash := sha512.Sum512(seed)

	// Copy first 32 bytes of the hash
	copy(x25519PrivateKey[:], hash[:32])

	// Clamp the key according to Curve25519 requirements
	// Clear bits 0, 1, 2 of first byte
	x25519PrivateKey[0] &= 248
	// Clear bit 7 of last byte
	x25519PrivateKey[31] &= 127
	// Set bit 6 of last byte
	x25519PrivateKey[31] |= 64

	return x25519PrivateKey, nil
}

// GenerateX25519KeyPair generates a new X25519 key pair
func GenerateX25519KeyPair() ([32]byte, [32]byte, error) {
	var privateKey, publicKey [32]byte

	// Generate random private key
	if _, err := rand.Read(privateKey[:]); err != nil {
		return privateKey, publicKey, err
	}

	// Clamp the private key
	privateKey[0] &= 248
	privateKey[31] &= 127
	privateKey[31] |= 64

	// Compute public key
	curve25519.ScalarBaseMult(&publicKey, &privateKey)

	return privateKey, publicKey, nil
}

// DH performs Diffie-Hellman key exchange using X25519
// Returns the shared secret
func DH(privateKey, publicKey [32]byte) ([32]byte, error) {
	var sharedSecret [32]byte

	curve25519.ScalarMult(&sharedSecret, &privateKey, &publicKey)

	// Check for weak keys (all-zero shared secret)
	if isZeroKey(sharedSecret) {
		return sharedSecret, errors.New("weak key detected")
	}

	return sharedSecret, nil
}

// DeriveKeys derives multiple keys from input key material using HKDF-SHA256
// inputKeyMaterial: The input secret (IKM)
// salt: Optional salt value (can be nil)
// info: Optional context and application specific information
// outputLen: Desired output length in bytes
func DeriveKeys(inputKeyMaterial, salt []byte, info string, outputLen int) ([]byte, error) {
	if len(inputKeyMaterial) == 0 {
		return nil, errors.New("input key material cannot be empty")
	}

	if outputLen <= 0 {
		return nil, errors.New("output length must be positive")
	}

	// Create HKDF with SHA-256
	kdf := hkdf.New(sha256.New, inputKeyMaterial, salt, []byte(info))

	// Generate output
	output := make([]byte, outputLen)
	if _, err := io.ReadFull(kdf, output); err != nil {
		return nil, err
	}

	return output, nil
}

// KDF derives a 32-byte key from input using HKDF-SHA256
// Convenience function for common case
func KDF(inputKeyMaterial []byte) ([32]byte, error) {
	var output [32]byte

	derived, err := DeriveKeys(inputKeyMaterial, nil, "sotalk-kdf", 32)
	if err != nil {
		return output, err
	}

	copy(output[:], derived)
	return output, nil
}

// Encrypt encrypts plaintext using AES-256-GCM
// key: 32-byte encryption key
// plaintext: Data to encrypt
// associatedData: Additional authenticated data (AAD)
// Returns: ciphertext (with nonce prepended) and error
func Encrypt(key [32]byte, plaintext, associatedData []byte) ([]byte, error) {
	// Create AES cipher
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}

	// Create GCM mode
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	// Generate random nonce
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}

	// Encrypt and authenticate
	// GCM appends the tag to the ciphertext
	ciphertext := gcm.Seal(nil, nonce, plaintext, associatedData)

	// Prepend nonce to ciphertext for transport
	result := make([]byte, len(nonce)+len(ciphertext))
	copy(result, nonce)
	copy(result[len(nonce):], ciphertext)

	return result, nil
}

// Decrypt decrypts ciphertext using AES-256-GCM
// key: 32-byte decryption key
// ciphertext: Encrypted data (with nonce prepended)
// associatedData: Additional authenticated data (AAD)
// Returns: plaintext and error
func Decrypt(key [32]byte, ciphertext, associatedData []byte) ([]byte, error) {
	// Create AES cipher
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}

	// Create GCM mode
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonceSize := gcm.NonceSize()
	if len(ciphertext) < nonceSize {
		return nil, ErrInvalidCiphertext
	}

	// Extract nonce and ciphertext
	nonce := ciphertext[:nonceSize]
	ciphertextOnly := ciphertext[nonceSize:]

	// Decrypt and verify
	plaintext, err := gcm.Open(nil, nonce, ciphertextOnly, associatedData)
	if err != nil {
		return nil, ErrAuthenticationFailed
	}

	return plaintext, nil
}

// ConstantTimeCompare compares two byte slices in constant time
func ConstantTimeCompare(a, b []byte) bool {
	return subtle.ConstantTimeCompare(a, b) == 1
}

// ZeroBytes securely zeroes a byte slice
func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// ZeroKey securely zeroes a 32-byte key
func ZeroKey(key *[32]byte) {
	for i := range key {
		key[i] = 0
	}
}

// isZeroKey checks if a key is all zeros (weak key)
func isZeroKey(key [32]byte) bool {
	var zero [32]byte
	return subtle.ConstantTimeCompare(key[:], zero[:]) == 1
}

// RandomBytes generates cryptographically random bytes
func RandomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

// ConcatKDF is a simple concatenation-based KDF
// Used for specific protocol steps
func ConcatKDF(inputs ...[]byte) [32]byte {
	h := sha256.New()
	for _, input := range inputs {
		h.Write(input)
	}
	var output [32]byte
	copy(output[:], h.Sum(nil))
	return output
}
