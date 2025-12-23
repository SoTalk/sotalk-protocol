package message

import (
	"bytes"
	"crypto/ed25519"
	"testing"

	"github.com/yourusername/sotalk-protocol/protocol"
)

// TestEncryptDecryptMessage tests basic message encryption and decryption
func TestEncryptDecryptMessage(t *testing.T) {
	// Setup X3DH and ratchet sessions
	aliceIdentityPrivate, aliceIdentityPublic, _ := protocol.GenerateX25519KeyPair()
	aliceIdentity := protocol.IdentityKeyPair{PublicKey: aliceIdentityPublic, PrivateKey: aliceIdentityPrivate}

	_, bobPrivate, _ := ed25519.GenerateKey(nil)
	bobIdentityPrivate, bobIdentityPublic, _ := protocol.GenerateX25519KeyPair()
	bobIdentity := protocol.IdentityKeyPair{PublicKey: bobIdentityPublic, PrivateKey: bobIdentityPrivate}

	bobSignedPreKey, _ := protocol.GenerateSignedPreKey(1, bobPrivate)
	bobOneTimePreKeys, _ := protocol.GenerateOneTimePreKeys(1, 1)
	bobBundle, _ := protocol.GeneratePreKeyBundle("bob", "device1", bobIdentity, bobSignedPreKey, &bobOneTimePreKeys[0], bobPrivate)

	// X3DH exchange
	aliceSharedSecret, aliceEphemeral, _ := protocol.InitiateX3DH(aliceIdentity, bobBundle)
	bobSharedSecret, _ := protocol.RespondX3DH(bobIdentity, bobSignedPreKey, &bobOneTimePreKeys[0], aliceEphemeral, aliceIdentity.PublicKey)

	// Initialize ratchet sessions
	aliceSession, _ := protocol.InitializeRatchetSession(aliceSharedSecret, bobSignedPreKey.KeyPair.PublicKey, true)
	aliceSession.DHSelf.PublicKey = aliceEphemeral

	bobSession, _ := protocol.InitializeRatchetSession(bobSharedSecret, aliceEphemeral, false)

	// Generate Solana keypair for signing
	_, alicesolanaPrivate, _ := ed25519.GenerateKey(nil)

	// Test message encryption
	plaintext := []byte("Hello Bob! This is a secret message.")
	encrypted, err := EncryptMessage(aliceSession, plaintext, "alice-device", "bob-device", aliceIdentity.PublicKey, [32]byte{}, alicesolanaPrivate)
	if err != nil {
		t.Fatalf("Encryption failed: %v", err)
	}

	// Verify encrypted message structure
	if encrypted.SenderDeviceID != "alice-device" {
		t.Errorf("Expected sender device ID 'alice-device', got '%s'", encrypted.SenderDeviceID)
	}

	if encrypted.ReceiverDevice != "bob-device" {
		t.Errorf("Expected receiver device ID 'bob-device', got '%s'", encrypted.ReceiverDevice)
	}

	if len(encrypted.Signature) != ed25519.SignatureSize {
		t.Errorf("Expected signature size %d, got %d", ed25519.SignatureSize, len(encrypted.Signature))
	}

	// Test message decryption
	decrypted, err := DecryptMessage(bobSession, encrypted)
	if err != nil {
		t.Fatalf("Decryption failed: %v", err)
	}

	if !bytes.Equal(plaintext, decrypted) {
		t.Errorf("Decrypted text doesn't match. Expected: %s, Got: %s", plaintext, decrypted)
	}
}

// TestMessageSignatureVerification tests signature verification
func TestMessageSignatureVerification(t *testing.T) {
	// Setup session
	sharedSecret := [32]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32}
	alicePrivate, alicePublic, _ := protocol.GenerateX25519KeyPair()
	_, bobPublic, _ := protocol.GenerateX25519KeyPair()

	aliceSession, _ := protocol.InitializeRatchetSession(sharedSecret, bobPublic, true)
	aliceSession.DHSelf = protocol.IdentityKeyPair{PublicKey: alicePublic, PrivateKey: alicePrivate}

	// Generate Solana keypairs
	_, alicesolanaPrivate, _ := ed25519.GenerateKey(nil)
	alicesolanaPublic := alicesolanaPrivate.Public().(ed25519.PublicKey)
	_, wrongPrivate, _ := ed25519.GenerateKey(nil)
	wrongPublic := wrongPrivate.Public().(ed25519.PublicKey)

	// Encrypt message with correct key
	plaintext := []byte("Test message")
	encrypted, _ := EncryptMessage(aliceSession, plaintext, "alice-device", "bob-device", alicePublic, [32]byte{}, alicesolanaPrivate)

	// Verify with correct key
	if !VerifyMessageSignature(encrypted, alicesolanaPublic) {
		t.Error("Signature verification should succeed with correct key")
	}

	// Verify with wrong key
	if VerifyMessageSignature(encrypted, wrongPublic) {
		t.Error("Signature verification should fail with wrong key")
	}

	// Test with no signature
	encrypted.Signature = nil
	if VerifyMessageSignature(encrypted, alicesolanaPublic) {
		t.Error("Signature verification should fail with missing signature")
	}
}

// TestEncryptDecryptMultipleMessages tests multiple sequential messages
func TestEncryptDecryptMultipleMessages(t *testing.T) {
	// Setup sessions
	sharedSecret := [32]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32}

	alicePrivate, alicePublic, _ := protocol.GenerateX25519KeyPair()
	bobPrivate, bobPublic, _ := protocol.GenerateX25519KeyPair()

	aliceSession, _ := protocol.InitializeRatchetSession(sharedSecret, bobPublic, true)
	aliceSession.DHSelf = protocol.IdentityKeyPair{PublicKey: alicePublic, PrivateKey: alicePrivate}

	bobSession, _ := protocol.InitializeRatchetSession(sharedSecret, alicePublic, false)
	bobSession.DHSelf = protocol.IdentityKeyPair{PublicKey: bobPublic, PrivateKey: bobPrivate}

	// Generate Solana keypair
	_,alicesolanaPrivate, _ := ed25519.GenerateKey(nil)

	messages := []string{
		"First message",
		"Second message",
		"Third message",
		"Fourth message",
		"Fifth message",
	}

	// Send and receive multiple messages
	for i, msg := range messages {
		plaintext := []byte(msg)

		// Encrypt
		encrypted, err := EncryptMessage(aliceSession, plaintext, "alice-device", "bob-device", alicePublic, [32]byte{}, alicesolanaPrivate)
		if err != nil {
			t.Fatalf("Message %d: Encryption failed: %v", i, err)
		}

		// Decrypt
		decrypted, err := DecryptMessage(bobSession, encrypted)
		if err != nil {
			t.Fatalf("Message %d: Decryption failed: %v", i, err)
		}

		if !bytes.Equal(plaintext, decrypted) {
			t.Errorf("Message %d: Decrypted text doesn't match", i)
		}
	}
}

// TestInvalidSignature tests decryption with invalid signature
func TestInvalidSignature(t *testing.T) {
	// Setup sessions
	sharedSecret := [32]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32}

	alicePrivate, alicePublic, _ := protocol.GenerateX25519KeyPair()
	bobPrivate, bobPublic, _ := protocol.GenerateX25519KeyPair()

	aliceSession, _ := protocol.InitializeRatchetSession(sharedSecret, bobPublic, true)
	aliceSession.DHSelf = protocol.IdentityKeyPair{PublicKey: alicePublic, PrivateKey: alicePrivate}

	bobSession, _ := protocol.InitializeRatchetSession(sharedSecret, alicePublic, false)
	bobSession.DHSelf = protocol.IdentityKeyPair{PublicKey: bobPublic, PrivateKey: bobPrivate}

	// Generate Solana keypairs
	_, alicesolanaPrivate, _ := ed25519.GenerateKey(nil)
	_, wrongPrivate, _ := ed25519.GenerateKey(nil)
	wrongPublic := wrongPrivate.Public().(ed25519.PublicKey)

	plaintext := []byte("Test message")
	encrypted, _ := EncryptMessage(aliceSession, plaintext, "alice-device", "bob-device", alicePublic, [32]byte{}, alicesolanaPrivate)

	// Save the original encrypted message for valid decryption test
	encryptedCopy := *encrypted

	// Tamper with the sender public key to simulate invalid signature
	encrypted.SenderPublicKey = wrongPublic

	// Try to decrypt with tampered message
	_, err := DecryptMessage(bobSession, encrypted)
	if err == nil {
		t.Error("Decryption should fail with wrong signature key")
	}

	// Decrypt with correct key should work (use untampered copy)
	decrypted, err := DecryptMessage(bobSession, &encryptedCopy)
	if err != nil {
		t.Fatalf("Decryption with correct key failed: %v", err)
	}

	if !bytes.Equal(plaintext, decrypted) {
		t.Error("Message mismatch")
	}
}

// TestBidirectionalMessaging tests Alice and Bob both sending messages
func TestBidirectionalMessaging(t *testing.T) {
	// Setup sessions
	sharedSecret := [32]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32}

	// Alice is the sender - InitializeRatchetSession will generate her DHSelf
	aliceSession, _ := protocol.InitializeRatchetSession(sharedSecret, [32]byte{}, true)
	aliceRatchetKey := aliceSession.DHSelf.PublicKey
	aliceIdentity := aliceSession.DHSelf // Use alice's DH key as identity

	// Bob is the receiver - needs to know Alice's ratchet key and generate his own DHSelf
	bobSession, _ := protocol.InitializeRatchetSession(sharedSecret, aliceRatchetKey, false)
	bobPrivate, bobPublic, _ := protocol.GenerateX25519KeyPair()
	bobIdentity := protocol.IdentityKeyPair{PublicKey: bobPublic, PrivateKey: bobPrivate}
	bobSession.DHSelf = bobIdentity

	// Initialize Bob's sending chain so he can respond
	bobSession.SendingChain = protocol.ChainState{
		ChainKey:      sharedSecret,
		MessageNumber: 0,
	}

	// Initialize Alice's receiving chain so she can receive responses
	aliceSession.DHRemote = bobPublic
	aliceSession.ReceivingChain = protocol.ChainState{
		ChainKey:      sharedSecret,
		MessageNumber: 0,
	}

	// Generate Solana keypairs
	_, alicesolanaPrivate, _ := ed25519.GenerateKey(nil)
	_, bobsolanaPrivate, _ := ed25519.GenerateKey(nil)

	// Alice -> Bob
	aliceMsg := []byte("Hi Bob")
	aliceEncrypted, _ := EncryptMessage(aliceSession, aliceMsg, "alice-device", "bob-device", aliceIdentity.PublicKey, [32]byte{}, alicesolanaPrivate)
	bobDecrypted, err := DecryptMessage(bobSession, aliceEncrypted)
	if err != nil {
		t.Fatalf("Bob failed to decrypt Alice's message: %v", err)
	}
	if !bytes.Equal(aliceMsg, bobDecrypted) {
		t.Error("Alice's message mismatch")
	}

	// Bob -> Alice
	bobMsg := []byte("Hi Alice")
	bobEncrypted, _ := EncryptMessage(bobSession, bobMsg, "bob-device", "alice-device", bobIdentity.PublicKey, [32]byte{}, bobsolanaPrivate)
	aliceDecrypted, err := DecryptMessage(aliceSession, bobEncrypted)
	if err != nil {
		t.Fatalf("Alice failed to decrypt Bob's message: %v", err)
	}
	if !bytes.Equal(bobMsg, aliceDecrypted) {
		t.Error("Bob's message mismatch")
	}

	// Alice -> Bob again
	aliceMsg2 := []byte("How are you?")
	aliceEncrypted2, _ := EncryptMessage(aliceSession, aliceMsg2, "alice-device", "bob-device", aliceIdentity.PublicKey, [32]byte{}, alicesolanaPrivate)
	bobDecrypted2, err := DecryptMessage(bobSession, aliceEncrypted2)
	if err != nil {
		t.Fatalf("Bob failed to decrypt Alice's second message: %v", err)
	}
	if !bytes.Equal(aliceMsg2, bobDecrypted2) {
		t.Error("Alice's second message mismatch")
	}

	// Bob -> Alice again
	bobMsg2 := []byte("I'm good!")
	bobEncrypted2, _ := EncryptMessage(bobSession, bobMsg2, "bob-device", "alice-device", bobIdentity.PublicKey, [32]byte{}, bobsolanaPrivate)
	aliceDecrypted2, err := DecryptMessage(aliceSession, bobEncrypted2)
	if err != nil {
		t.Fatalf("Alice failed to decrypt Bob's second message: %v", err)
	}
	if !bytes.Equal(bobMsg2, aliceDecrypted2) {
		t.Error("Bob's second message mismatch")
	}
}

// TestEmptyMessage tests encryption and decryption of empty messages
func TestEmptyMessage(t *testing.T) {
	// Setup sessions
	sharedSecret := [32]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32}

	alicePrivate, alicePublic, _ := protocol.GenerateX25519KeyPair()
	bobPrivate, bobPublic, _ := protocol.GenerateX25519KeyPair()

	aliceSession, _ := protocol.InitializeRatchetSession(sharedSecret, bobPublic, true)
	aliceSession.DHSelf = protocol.IdentityKeyPair{PublicKey: alicePublic, PrivateKey: alicePrivate}

	bobSession, _ := protocol.InitializeRatchetSession(sharedSecret, alicePublic, false)
	bobSession.DHSelf = protocol.IdentityKeyPair{PublicKey: bobPublic, PrivateKey: bobPrivate}

	// Generate Solana keypair
	_,alicesolanaPrivate, _ := ed25519.GenerateKey(nil)

	// Test empty message
	plaintext := []byte{}
	encrypted, err := EncryptMessage(aliceSession, plaintext, "alice-device", "bob-device", alicePublic, [32]byte{}, alicesolanaPrivate)
	if err != nil {
		t.Fatalf("Encryption of empty message failed: %v", err)
	}

	decrypted, err := DecryptMessage(bobSession, encrypted)
	if err != nil {
		t.Fatalf("Decryption of empty message failed: %v", err)
	}

	if !bytes.Equal(plaintext, decrypted) {
		t.Error("Empty message mismatch")
	}
}

// TestLargeMessage tests encryption and decryption of large messages
func TestLargeMessage(t *testing.T) {
	// Setup sessions
	sharedSecret := [32]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32}

	alicePrivate, alicePublic, _ := protocol.GenerateX25519KeyPair()
	bobPrivate, bobPublic, _ := protocol.GenerateX25519KeyPair()

	aliceSession, _ := protocol.InitializeRatchetSession(sharedSecret, bobPublic, true)
	aliceSession.DHSelf = protocol.IdentityKeyPair{PublicKey: alicePublic, PrivateKey: alicePrivate}

	bobSession, _ := protocol.InitializeRatchetSession(sharedSecret, alicePublic, false)
	bobSession.DHSelf = protocol.IdentityKeyPair{PublicKey: bobPublic, PrivateKey: bobPrivate}

	// Generate Solana keypair
	_,alicesolanaPrivate, _ := ed25519.GenerateKey(nil)

	// Create large message (1 MB)
	plaintext := make([]byte, 1024*1024)
	for i := range plaintext {
		plaintext[i] = byte(i % 256)
	}

	encrypted, err := EncryptMessage(aliceSession, plaintext, "alice-device", "bob-device", alicePublic, [32]byte{}, alicesolanaPrivate)
	if err != nil {
		t.Fatalf("Encryption of large message failed: %v", err)
	}

	decrypted, err := DecryptMessage(bobSession, encrypted)
	if err != nil {
		t.Fatalf("Decryption of large message failed: %v", err)
	}

	if !bytes.Equal(plaintext, decrypted) {
		t.Error("Large message mismatch")
	}
}

// TestBuildSignatureData tests signature data building
func TestBuildSignatureData(t *testing.T) {
	msg := &EncryptedMessage{
		Version:         1,
		SenderDeviceID:  "alice-device",
		ReceiverDevice:  "bob-device",
		Counter:         5,
		PreviousCounter: 3,
		RatchetKey:      [32]byte{1, 2, 3},
		EphemeralKey:    [32]byte{4, 5, 6},
		Ciphertext:      []byte("encrypted data"),
	}

	data := buildSignatureData(msg)

	// Verify data is not empty
	if len(data) == 0 {
		t.Error("Signature data should not be empty")
	}

	// Build data again and verify it's deterministic
	data2 := buildSignatureData(msg)
	if !bytes.Equal(data, data2) {
		t.Error("Signature data should be deterministic")
	}

	// Modify message and verify signature data changes
	msg.Counter = 6
	data3 := buildSignatureData(msg)
	if bytes.Equal(data, data3) {
		t.Error("Signature data should change when message changes")
	}
}

// TestBuildAssociatedData tests AAD building
func TestBuildAssociatedData(t *testing.T) {
	aad1 := buildAssociatedData("alice-device", "bob-device")
	aad2 := buildAssociatedData("alice-device", "bob-device")

	// Verify AAD is deterministic
	if !bytes.Equal(aad1, aad2) {
		t.Error("AAD should be deterministic")
	}

	// Verify AAD changes with different device IDs
	aad3 := buildAssociatedData("alice-device", "charlie-device")
	if bytes.Equal(aad1, aad3) {
		t.Error("AAD should differ for different device IDs")
	}

	// Verify AAD is not empty
	if len(aad1) == 0 {
		t.Error("AAD should not be empty")
	}
}
