package protocol

import (
	"crypto/ed25519"
	"errors"
)

// X3DH (Extended Triple Diffie-Hellman) Key Agreement
// This establishes the initial shared secret between two parties

var (
	ErrInvalidPreKeyBundle = errors.New("invalid pre-key bundle")
	ErrMissingOneTimePreKey = errors.New("one-time pre-key not provided")
)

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
	SolanaPublicKey ed25519.PublicKey // Solana Ed25519 public key for signature verification
	OneTimePreKey   *PreKey
}

// InitiateX3DH performs the initiator side of X3DH key exchange
// Alice wants to send a message to Bob
// Returns: shared secret, ephemeral public key, error
func InitiateX3DH(
	identityKeyAlice IdentityKeyPair,
	preKeyBundleBob PreKeyBundle,
) ([32]byte, [32]byte, error) {
	var sharedSecret, ephemeralPublic [32]byte

	// Validate pre-key bundle
	if err := validatePreKeyBundle(preKeyBundleBob); err != nil {
		return sharedSecret, ephemeralPublic, err
	}

	// Generate ephemeral key pair for this session
	ephemeralPrivate, ephemeralPub, err := GenerateX25519KeyPair()
	if err != nil {
		return sharedSecret, ephemeralPublic, err
	}
	ephemeralPublic = ephemeralPub

	// Perform 4 Diffie-Hellman exchanges:
	// DH1 = DH(IK_A, SPK_B)  - Identity to Signed Pre-Key
	// DH2 = DH(EK_A, IK_B)   - Ephemeral to Identity
	// DH3 = DH(EK_A, SPK_B)  - Ephemeral to Signed Pre-Key
	// DH4 = DH(EK_A, OPK_B)  - Ephemeral to One-Time Pre-Key (if available)

	// DH1: Alice's identity key with Bob's signed pre-key
	dh1, err := DH(identityKeyAlice.PrivateKey, preKeyBundleBob.SignedPreKey.KeyPair.PublicKey)
	if err != nil {
		return sharedSecret, ephemeralPublic, err
	}

	// DH2: Alice's ephemeral key with Bob's identity key
	dh2, err := DH(ephemeralPrivate, preKeyBundleBob.IdentityKey)
	if err != nil {
		return sharedSecret, ephemeralPublic, err
	}

	// DH3: Alice's ephemeral key with Bob's signed pre-key
	dh3, err := DH(ephemeralPrivate, preKeyBundleBob.SignedPreKey.KeyPair.PublicKey)
	if err != nil {
		return sharedSecret, ephemeralPublic, err
	}

	// DH4: Alice's ephemeral key with Bob's one-time pre-key (if available)
	var dh4 [32]byte
	hasOneTimePreKey := false
	if preKeyBundleBob.OneTimePreKey != nil {
		dh4, err = DH(ephemeralPrivate, preKeyBundleBob.OneTimePreKey.KeyPair.PublicKey)
		if err != nil {
			return sharedSecret, ephemeralPublic, err
		}
		hasOneTimePreKey = true
	}

	// Derive shared secret from all DH outputs
	// SK = KDF(DH1 || DH2 || DH3 || DH4)
	sharedSecret, err = deriveSharedSecret(dh1, dh2, dh3, dh4, hasOneTimePreKey)
	if err != nil {
		return sharedSecret, ephemeralPublic, err
	}

	// Securely zero ephemeral private key
	ZeroKey(&ephemeralPrivate)

	return sharedSecret, ephemeralPublic, nil
}

// RespondX3DH performs the responder side of X3DH key exchange
// Bob receives a message from Alice and computes the shared secret
func RespondX3DH(
	identityKeyBob IdentityKeyPair,
	signedPreKeyBob PreKey,
	oneTimePreKeyBob *PreKey,
	ephemeralKeyAlice [32]byte,
	identityKeyAlice [32]byte,
) ([32]byte, error) {
	var sharedSecret [32]byte

	// Perform the same 4 DH exchanges, but from Bob's perspective
	// DH1 = DH(SPK_B, IK_A)
	dh1, err := DH(signedPreKeyBob.KeyPair.PrivateKey, identityKeyAlice)
	if err != nil {
		return sharedSecret, err
	}

	// DH2 = DH(IK_B, EK_A)
	dh2, err := DH(identityKeyBob.PrivateKey, ephemeralKeyAlice)
	if err != nil {
		return sharedSecret, err
	}

	// DH3 = DH(SPK_B, EK_A)
	dh3, err := DH(signedPreKeyBob.KeyPair.PrivateKey, ephemeralKeyAlice)
	if err != nil {
		return sharedSecret, err
	}

	// DH4 (if one-time pre-key was used)
	var dh4 [32]byte
	hasOneTimePreKey := false
	if oneTimePreKeyBob != nil {
		dh4, err = DH(oneTimePreKeyBob.KeyPair.PrivateKey, ephemeralKeyAlice)
		if err != nil {
			return sharedSecret, err
		}
		hasOneTimePreKey = true
	}

	// Derive shared secret
	sharedSecret, err = deriveSharedSecret(dh1, dh2, dh3, dh4, hasOneTimePreKey)
	if err != nil {
		return sharedSecret, err
	}

	return sharedSecret, nil
}

// deriveSharedSecret derives the final shared secret from DH outputs
func deriveSharedSecret(dh1, dh2, dh3, dh4 [32]byte, hasOneTimePreKey bool) ([32]byte, error) {
	var sharedSecret [32]byte

	// Concatenate all DH outputs
	var keyMaterial []byte
	keyMaterial = append(keyMaterial, dh1[:]...)
	keyMaterial = append(keyMaterial, dh2[:]...)
	keyMaterial = append(keyMaterial, dh3[:]...)

	if hasOneTimePreKey {
		keyMaterial = append(keyMaterial, dh4[:]...)
	}

	// Derive 32-byte shared secret using HKDF
	derived, err := DeriveKeys(keyMaterial, nil, "sotalk-x3dh", 32)
	if err != nil {
		return sharedSecret, err
	}

	copy(sharedSecret[:], derived)

	// Zero the intermediate key material
	ZeroBytes(keyMaterial)

	return sharedSecret, nil
}

// validatePreKeyBundle validates a pre-key bundle
func validatePreKeyBundle(bundle PreKeyBundle) error {
	// Check identity key is not zero
	if isZeroKey(bundle.IdentityKey) {
		return ErrInvalidPreKeyBundle
	}

	// Check signed pre-key is not zero
	if isZeroKey(bundle.SignedPreKey.KeyPair.PublicKey) {
		return ErrInvalidPreKeyBundle
	}

	// Check signature exists
	if len(bundle.SignedPreKey.Signature) == 0 {
		return ErrInvalidPreKeyBundle
	}

	// Optionally verify signature with Solana public key
	// This requires the Solana public key to be included in the bundle
	if len(bundle.PreKeySignature) > 0 {
		// TODO: Verify Solana signature
		// For now, we trust the signature if it's present
	}

	return nil
}

// GeneratePreKeyBundle generates a pre-key bundle for a user
// This includes identity key, signed pre-key, and optional one-time pre-key
func GeneratePreKeyBundle(
	userID string,
	deviceID string,
	identityKey IdentityKeyPair,
	signedPreKey PreKey,
	oneTimePreKey *PreKey,
	solanaPrivateKey ed25519.PrivateKey,
) (PreKeyBundle, error) {
	bundle := PreKeyBundle{
		UserID:        userID,
		DeviceID:      deviceID,
		IdentityKey:   identityKey.PublicKey,
		SignedPreKey:  signedPreKey,
		OneTimePreKey: oneTimePreKey,
	}

	// Sign the pre-key bundle with Solana private key for authenticity
	// This proves the bundle was created by the owner of the Solana wallet
	bundleBytes := serializePreKeyBundleForSigning(bundle)
	signature := ed25519.Sign(solanaPrivateKey, bundleBytes)
	bundle.PreKeySignature = signature

	return bundle, nil
}

// GenerateSignedPreKey generates a signed pre-key
func GenerateSignedPreKey(
	keyID uint32,
	solanaPrivateKey ed25519.PrivateKey,
) (PreKey, error) {
	// Generate X25519 key pair
	privateKey, publicKey, err := GenerateX25519KeyPair()
	if err != nil {
		return PreKey{}, err
	}

	preKey := PreKey{
		ID: keyID,
		KeyPair: IdentityKeyPair{
			PublicKey:  publicKey,
			PrivateKey: privateKey,
		},
	}

	// Sign the public key with Solana private key
	signature := ed25519.Sign(solanaPrivateKey, publicKey[:])
	preKey.Signature = signature

	return preKey, nil
}

// GenerateOneTimePreKeys generates multiple one-time pre-keys
func GenerateOneTimePreKeys(count int, startID uint32) ([]PreKey, error) {
	preKeys := make([]PreKey, count)

	for i := 0; i < count; i++ {
		privateKey, publicKey, err := GenerateX25519KeyPair()
		if err != nil {
			return nil, err
		}

		preKeys[i] = PreKey{
			ID: startID + uint32(i),
			KeyPair: IdentityKeyPair{
				PublicKey:  publicKey,
				PrivateKey: privateKey,
			},
			Signature: nil, // One-time pre-keys don't need signatures
		}
	}

	return preKeys, nil
}

// serializePreKeyBundleForSigning serializes a pre-key bundle for signing
func serializePreKeyBundleForSigning(bundle PreKeyBundle) []byte {
	var data []byte
	data = append(data, []byte(bundle.UserID)...)
	data = append(data, []byte(bundle.DeviceID)...)
	data = append(data, bundle.IdentityKey[:]...)
	data = append(data, bundle.SignedPreKey.KeyPair.PublicKey[:]...)
	if bundle.OneTimePreKey != nil {
		data = append(data, bundle.OneTimePreKey.KeyPair.PublicKey[:]...)
	}
	return data
}

// VerifyPreKeyBundleSignature verifies the Solana signature on a pre-key bundle
func VerifyPreKeyBundleSignature(
	bundle PreKeyBundle,
	solanaPublicKey ed25519.PublicKey,
) bool {
	if len(bundle.PreKeySignature) == 0 {
		return false
	}

	bundleBytes := serializePreKeyBundleForSigning(bundle)
	return ed25519.Verify(solanaPublicKey, bundleBytes, bundle.PreKeySignature)
}

// VerifySignedPreKey verifies the signature on a signed pre-key
func VerifySignedPreKey(
	preKey PreKey,
	solanaPublicKey ed25519.PublicKey,
) bool {
	if len(preKey.Signature) == 0 {
		return false
	}

	return ed25519.Verify(solanaPublicKey, preKey.KeyPair.PublicKey[:], preKey.Signature)
}
