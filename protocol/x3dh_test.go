package protocol

import (
	"crypto/ed25519"
	"testing"
)

// TestGenerateSignedPreKey tests signed pre-key generation
func TestGenerateSignedPreKey(t *testing.T) {
	// Generate Solana keypair
	solanaPublic, solanaPrivate, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("Failed to generate Solana keypair: %v", err)
	}

	// Generate signed pre-key
	preKey, err := GenerateSignedPreKey(0, solanaPrivate)
	if err != nil {
		t.Fatalf("Failed to generate signed pre-key: %v", err)
	}

	// Verify pre-key has valid structure
	if preKey.ID != 0 {
		t.Errorf("Expected pre-key ID 0, got %d", preKey.ID)
	}

	if len(preKey.Signature) != ed25519.SignatureSize {
		t.Errorf("Expected signature size %d, got %d", ed25519.SignatureSize, len(preKey.Signature))
	}

	// Verify signature
	if !VerifySignedPreKey(preKey, solanaPublic) {
		t.Error("Signature verification failed")
	}

	// Test with invalid public key
	_, invalidPrivate, _ := ed25519.GenerateKey(nil)
	invalidPublic := invalidPrivate.Public().(ed25519.PublicKey)
	if VerifySignedPreKey(preKey, invalidPublic) {
		t.Error("Signature verification should fail with wrong public key")
	}
}

// TestGenerateOneTimePreKeys tests one-time pre-key generation
func TestGenerateOneTimePreKeys(t *testing.T) {
	count := 10
	startID := uint32(1)

	preKeys, err := GenerateOneTimePreKeys(count, startID)
	if err != nil {
		t.Fatalf("Failed to generate one-time pre-keys: %v", err)
	}

	if len(preKeys) != count {
		t.Errorf("Expected %d pre-keys, got %d", count, len(preKeys))
	}

	// Verify IDs are sequential
	for i, preKey := range preKeys {
		expectedID := startID + uint32(i)
		if preKey.ID != expectedID {
			t.Errorf("Expected pre-key ID %d, got %d", expectedID, preKey.ID)
		}

		// Verify key is not zero
		if isZeroKey(preKey.KeyPair.PublicKey) {
			t.Error("Pre-key public key should not be zero")
		}
	}
}

// TestGeneratePreKeyBundle tests pre-key bundle generation
func TestGeneratePreKeyBundle(t *testing.T) {
	// Generate Solana keypair
	solanaPublic, solanaPrivate, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("Failed to generate Solana keypair: %v", err)
	}

	// Generate identity key
	identityPrivate, identityPublic, err := GenerateX25519KeyPair()
	if err != nil {
		t.Fatalf("Failed to generate identity key: %v", err)
	}

	identityKey := IdentityKeyPair{
		PublicKey:  identityPublic,
		PrivateKey: identityPrivate,
	}

	// Generate signed pre-key
	signedPreKey, err := GenerateSignedPreKey(0, solanaPrivate)
	if err != nil {
		t.Fatalf("Failed to generate signed pre-key: %v", err)
	}

	// Generate one-time pre-keys
	oneTimePreKeys, err := GenerateOneTimePreKeys(10, 1)
	if err != nil {
		t.Fatalf("Failed to generate one-time pre-keys: %v", err)
	}

	// Create bundle
	bundle, err := GeneratePreKeyBundle(
		"alice",
		"device1",
		identityKey,
		signedPreKey,
		&oneTimePreKeys[0],
		solanaPrivate,
	)
	if err != nil {
		t.Fatalf("Failed to generate pre-key bundle: %v", err)
	}

	// Verify bundle
	if bundle.UserID != "alice" {
		t.Errorf("Expected UserID 'alice', got '%s'", bundle.UserID)
	}

	if bundle.DeviceID != "device1" {
		t.Errorf("Expected DeviceID 'device1', got '%s'", bundle.DeviceID)
	}

	if bundle.IdentityKey != identityPublic {
		t.Error("Identity key mismatch")
	}

	// Verify bundle signature
	if !VerifyPreKeyBundleSignature(bundle, solanaPublic) {
		t.Error("Bundle signature verification failed")
	}
}

// TestX3DHKeyExchange tests the complete X3DH key exchange
func TestX3DHKeyExchange(t *testing.T) {
	// Alice's keys
	aliceIdentityPrivate, aliceIdentityPublic, _ := GenerateX25519KeyPair()
	aliceIdentity := IdentityKeyPair{
		PublicKey:  aliceIdentityPublic,
		PrivateKey: aliceIdentityPrivate,
	}

	// Bob's keys
	_, bobPrivate, _ := ed25519.GenerateKey(nil)
	bobIdentityPrivate, bobIdentityPublic, _ := GenerateX25519KeyPair()
	bobIdentity := IdentityKeyPair{
		PublicKey:  bobIdentityPublic,
		PrivateKey: bobIdentityPrivate,
	}

	// Bob generates pre-keys
	bobSignedPreKey, err := GenerateSignedPreKey(1, bobPrivate)
	if err != nil {
		t.Fatalf("Failed to generate Bob's signed pre-key: %v", err)
	}

	bobOneTimePreKeys, err := GenerateOneTimePreKeys(5, 1)
	if err != nil {
		t.Fatalf("Failed to generate Bob's one-time pre-keys: %v", err)
	}

	// Bob creates pre-key bundle
	bobBundle, err := GeneratePreKeyBundle(
		"bob",
		"device1",
		bobIdentity,
		bobSignedPreKey,
		&bobOneTimePreKeys[0],
		bobPrivate,
	)
	if err != nil {
		t.Fatalf("Failed to generate Bob's bundle: %v", err)
	}

	// Alice initiates X3DH
	aliceSharedSecret, aliceEphemeral, err := InitiateX3DH(aliceIdentity, bobBundle)
	if err != nil {
		t.Fatalf("Alice's X3DH initiation failed: %v", err)
	}

	// Bob responds to X3DH
	bobSharedSecret, err := RespondX3DH(
		bobIdentity,
		bobSignedPreKey,
		&bobOneTimePreKeys[0],
		aliceEphemeral,
		aliceIdentity.PublicKey,
	)
	if err != nil {
		t.Fatalf("Bob's X3DH response failed: %v", err)
	}

	// Verify both parties have the same shared secret
	if aliceSharedSecret != bobSharedSecret {
		t.Error("Shared secrets don't match!")
	}

	// Verify shared secret is not zero
	if isZeroKey(aliceSharedSecret) {
		t.Error("Shared secret should not be zero")
	}
}

// TestX3DHWithoutOneTimePreKey tests X3DH without one-time pre-key
func TestX3DHWithoutOneTimePreKey(t *testing.T) {
	// Alice's keys
	aliceIdentityPrivate, aliceIdentityPublic, _ := GenerateX25519KeyPair()
	aliceIdentity := IdentityKeyPair{
		PublicKey:  aliceIdentityPublic,
		PrivateKey: aliceIdentityPrivate,
	}

	// Bob's keys
	_, bobPrivate, _ := ed25519.GenerateKey(nil)
	bobIdentityPrivate, bobIdentityPublic, _ := GenerateX25519KeyPair()
	bobIdentity := IdentityKeyPair{
		PublicKey:  bobIdentityPublic,
		PrivateKey: bobIdentityPrivate,
	}

	// Bob generates signed pre-key only
	bobSignedPreKey, err := GenerateSignedPreKey(1, bobPrivate)
	if err != nil {
		t.Fatalf("Failed to generate Bob's signed pre-key: %v", err)
	}

	// Bob creates bundle without one-time pre-key
	bobBundle, err := GeneratePreKeyBundle(
		"bob",
		"device1",
		bobIdentity,
		bobSignedPreKey,
		nil, // No one-time pre-key
		bobPrivate,
	)
	if err != nil {
		t.Fatalf("Failed to generate Bob's bundle: %v", err)
	}

	// Alice initiates X3DH
	aliceSharedSecret, aliceEphemeral, err := InitiateX3DH(aliceIdentity, bobBundle)
	if err != nil {
		t.Fatalf("Alice's X3DH initiation failed: %v", err)
	}

	// Bob responds to X3DH
	bobSharedSecret, err := RespondX3DH(
		bobIdentity,
		bobSignedPreKey,
		nil, // No one-time pre-key
		aliceEphemeral,
		aliceIdentity.PublicKey,
	)
	if err != nil {
		t.Fatalf("Bob's X3DH response failed: %v", err)
	}

	// Verify both parties have the same shared secret
	if aliceSharedSecret != bobSharedSecret {
		t.Error("Shared secrets don't match!")
	}
}

// TestInvalidPreKeyBundle tests validation of pre-key bundle
func TestInvalidPreKeyBundle(t *testing.T) {
	// Test with zero identity key
	invalidBundle := PreKeyBundle{
		UserID:      "test",
		DeviceID:    "device1",
		IdentityKey: [32]byte{}, // Zero key
	}

	err := validatePreKeyBundle(invalidBundle)
	if err == nil {
		t.Error("Expected validation error for zero identity key")
	}

	// Test with zero signed pre-key
	_, validIdentityPublic, _ := GenerateX25519KeyPair()
	invalidBundle2 := PreKeyBundle{
		UserID:      "test",
		DeviceID:    "device1",
		IdentityKey: validIdentityPublic,
		SignedPreKey: PreKey{
			ID: 1,
			KeyPair: IdentityKeyPair{
				PublicKey: [32]byte{}, // Zero key
			},
		},
	}

	err = validatePreKeyBundle(invalidBundle2)
	if err == nil {
		t.Error("Expected validation error for zero signed pre-key")
	}

	// Test with missing signature
	_, testSolanaPrivate, _ := ed25519.GenerateKey(nil)
	signedPreKey, _ := GenerateSignedPreKey(1, testSolanaPrivate)
	signedPreKey.Signature = nil // Remove signature

	invalidBundle3 := PreKeyBundle{
		UserID:       "test",
		DeviceID:     "device1",
		IdentityKey:  validIdentityPublic,
		SignedPreKey: signedPreKey,
	}

	err = validatePreKeyBundle(invalidBundle3)
	if err == nil {
		t.Error("Expected validation error for missing signature")
	}
}

// TestPreKeyBundleSignatureVerification tests signature verification
func TestPreKeyBundleSignatureVerification(t *testing.T) {
	// Generate Solana keypair
	solanaPublic, solanaPrivate, _ := ed25519.GenerateKey(nil)

	// Generate identity key
	identityPrivate, identityPublic, _ := GenerateX25519KeyPair()
	identityKey := IdentityKeyPair{
		PublicKey:  identityPublic,
		PrivateKey: identityPrivate,
	}

	// Generate signed pre-key
	signedPreKey, _ := GenerateSignedPreKey(0, solanaPrivate)

	// Create bundle
	bundle, _ := GeneratePreKeyBundle(
		"alice",
		"device1",
		identityKey,
		signedPreKey,
		nil,
		solanaPrivate,
	)

	// Verify with correct key
	if !VerifyPreKeyBundleSignature(bundle, solanaPublic) {
		t.Error("Signature verification should succeed with correct key")
	}

	// Verify with wrong key
	_, wrongPrivate, _ := ed25519.GenerateKey(nil)
	wrongPublic := wrongPrivate.Public().(ed25519.PublicKey)
	if VerifyPreKeyBundleSignature(bundle, wrongPublic) {
		t.Error("Signature verification should fail with wrong key")
	}

	// Verify bundle with no signature
	bundleNoSig := bundle
	bundleNoSig.PreKeySignature = nil
	if VerifyPreKeyBundleSignature(bundleNoSig, solanaPublic) {
		t.Error("Signature verification should fail with missing signature")
	}
}

// TestMultipleX3DHExchanges tests multiple sequential key exchanges
func TestMultipleX3DHExchanges(t *testing.T) {
	// Bob's keys (stays constant)
	_, bobPrivate, _ := ed25519.GenerateKey(nil)
	bobIdentityPrivate, bobIdentityPublic, _ := GenerateX25519KeyPair()
	bobIdentity := IdentityKeyPair{
		PublicKey:  bobIdentityPublic,
		PrivateKey: bobIdentityPrivate,
	}

	bobSignedPreKey, _ := GenerateSignedPreKey(1, bobPrivate)
	bobOneTimePreKeys, _ := GenerateOneTimePreKeys(3, 1)

	// Test with 3 different Alices using different one-time pre-keys
	for i := 0; i < 3; i++ {
		// Alice's keys
		aliceIdentityPrivate, aliceIdentityPublic, _ := GenerateX25519KeyPair()
		aliceIdentity := IdentityKeyPair{
			PublicKey:  aliceIdentityPublic,
			PrivateKey: aliceIdentityPrivate,
		}

		// Bob creates bundle with different one-time pre-key each time
		bobBundle, _ := GeneratePreKeyBundle(
			"bob",
			"device1",
			bobIdentity,
			bobSignedPreKey,
			&bobOneTimePreKeys[i],
			bobPrivate,
		)

		// Alice initiates X3DH
		aliceSharedSecret, aliceEphemeral, err := InitiateX3DH(aliceIdentity, bobBundle)
		if err != nil {
			t.Fatalf("Exchange %d: Alice's X3DH initiation failed: %v", i, err)
		}

		// Bob responds to X3DH
		bobSharedSecret, err := RespondX3DH(
			bobIdentity,
			bobSignedPreKey,
			&bobOneTimePreKeys[i],
			aliceEphemeral,
			aliceIdentity.PublicKey,
		)
		if err != nil {
			t.Fatalf("Exchange %d: Bob's X3DH response failed: %v", i, err)
		}

		// Verify shared secrets match
		if aliceSharedSecret != bobSharedSecret {
			t.Errorf("Exchange %d: Shared secrets don't match", i)
		}
	}
}
