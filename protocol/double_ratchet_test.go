package protocol

import (
	"bytes"
	"crypto/ed25519"
	"testing"
)

// TestInitializeRatchetSession tests ratchet session initialization
func TestInitializeRatchetSession(t *testing.T) {
	// Generate shared secret (simulating X3DH output)
	sharedSecret := [32]byte{}
	for i := range sharedSecret {
		sharedSecret[i] = byte(i)
	}

	// Test sender initialization
	senderSession, err := InitializeRatchetSession(sharedSecret, [32]byte{}, true)
	if err != nil {
		t.Fatalf("Failed to initialize sender session: %v", err)
	}

	if senderSession.RootKey != sharedSecret {
		t.Error("Sender root key should match shared secret")
	}

	if isZeroKey(senderSession.DHSelf.PublicKey) {
		t.Error("Sender should have generated DH key pair")
	}

	if senderSession.SendingChain.MessageNumber != 0 {
		t.Error("Sender message counter should start at 0")
	}

	// Test receiver initialization
	remoteDHPublicKey := senderSession.DHSelf.PublicKey
	receiverSession, err := InitializeRatchetSession(sharedSecret, remoteDHPublicKey, false)
	if err != nil {
		t.Fatalf("Failed to initialize receiver session: %v", err)
	}

	if receiverSession.RootKey != sharedSecret {
		t.Error("Receiver root key should match shared secret")
	}

	if receiverSession.DHRemote != remoteDHPublicKey {
		t.Error("Receiver should have remote DH key set")
	}
}

// TestRatchetEncryptDecrypt tests basic encryption and decryption
func TestRatchetEncryptDecrypt(t *testing.T) {
	// Setup X3DH exchange
	aliceIdentityPrivate, aliceIdentityPublic, _ := GenerateX25519KeyPair()
	aliceIdentity := IdentityKeyPair{PublicKey: aliceIdentityPublic, PrivateKey: aliceIdentityPrivate}

	_, bobPrivate, _ := ed25519.GenerateKey(nil)
	bobIdentityPrivate, bobIdentityPublic, _ := GenerateX25519KeyPair()
	bobIdentity := IdentityKeyPair{PublicKey: bobIdentityPublic, PrivateKey: bobIdentityPrivate}

	bobSignedPreKey, _ := GenerateSignedPreKey(1, bobPrivate)
	bobOneTimePreKeys, _ := GenerateOneTimePreKeys(1, 1)
	bobBundle, _ := GeneratePreKeyBundle("bob", "device1", bobIdentity, bobSignedPreKey, &bobOneTimePreKeys[0], bobPrivate)

	// X3DH exchange
	aliceSharedSecret, aliceEphemeral, _ := InitiateX3DH(aliceIdentity, bobBundle)
	bobSharedSecret, _ := RespondX3DH(bobIdentity, bobSignedPreKey, &bobOneTimePreKeys[0], aliceEphemeral, aliceIdentity.PublicKey)

	// Initialize ratchet sessions
	aliceSession, _ := InitializeRatchetSession(aliceSharedSecret, bobSignedPreKey.KeyPair.PublicKey, true)
	aliceSession.DHSelf.PublicKey = aliceEphemeral // Use ephemeral key from X3DH

	bobSession, _ := InitializeRatchetSession(bobSharedSecret, aliceEphemeral, false)

	// Test message encryption/decryption
	plaintext := []byte("Hello Bob!")
	aad := []byte("test-aad")

	// Alice encrypts
	encryptedMsg, err := RatchetEncrypt(aliceSession, plaintext, aad)
	if err != nil {
		t.Fatalf("Encryption failed: %v", err)
	}

	// Bob decrypts
	decrypted, err := RatchetDecrypt(bobSession, encryptedMsg, aad)
	if err != nil {
		t.Fatalf("Decryption failed: %v", err)
	}

	if !bytes.Equal(plaintext, decrypted) {
		t.Errorf("Decrypted text doesn't match. Expected: %s, Got: %s", plaintext, decrypted)
	}
}

// TestRatchetMultipleMessages tests multiple messages in sequence
func TestRatchetMultipleMessages(t *testing.T) {
	// Setup sessions
	sharedSecret := [32]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32}

	alicePrivate, alicePublic, _ := GenerateX25519KeyPair()
	bobPrivate, bobPublic, _ := GenerateX25519KeyPair()

	aliceSession, _ := InitializeRatchetSession(sharedSecret, bobPublic, true)
	aliceSession.DHSelf = IdentityKeyPair{PublicKey: alicePublic, PrivateKey: alicePrivate}

	bobSession, _ := InitializeRatchetSession(sharedSecret, alicePublic, false)
	bobSession.DHSelf = IdentityKeyPair{PublicKey: bobPublic, PrivateKey: bobPrivate}

	messages := []string{
		"First message",
		"Second message",
		"Third message",
		"Fourth message",
		"Fifth message",
	}

	aad := []byte("test")

	// Alice sends multiple messages
	for i, msg := range messages {
		plaintext := []byte(msg)

		// Alice encrypts
		encryptedMsg, err := RatchetEncrypt(aliceSession, plaintext, aad)
		if err != nil {
			t.Fatalf("Message %d: Encryption failed: %v", i, err)
		}

		// Bob decrypts
		decrypted, err := RatchetDecrypt(bobSession, encryptedMsg, aad)
		if err != nil {
			t.Fatalf("Message %d: Decryption failed: %v", i, err)
		}

		if !bytes.Equal(plaintext, decrypted) {
			t.Errorf("Message %d: Decrypted text doesn't match", i)
		}
	}

	// Verify counters
	if aliceSession.SendMessageNumber != uint32(len(messages)) {
		t.Errorf("Alice should have sent %d messages, got %d", len(messages), aliceSession.SendMessageNumber)
	}

	if bobSession.ReceiveMessageNumber != uint32(len(messages)) {
		t.Errorf("Bob should have received %d messages, got %d", len(messages), bobSession.ReceiveMessageNumber)
	}
}

// TestRatchetBidirectionalMessages tests back-and-forth communication
func TestRatchetBidirectionalMessages(t *testing.T) {
	// Setup sessions
	sharedSecret := [32]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32}

	// Alice is the sender - InitializeRatchetSession will generate her DHSelf
	aliceSession, _ := InitializeRatchetSession(sharedSecret, [32]byte{}, true)
	aliceRatchetKey := aliceSession.DHSelf.PublicKey

	// Bob is the receiver - needs to know Alice's ratchet key and generate his own DHSelf
	bobSession, _ := InitializeRatchetSession(sharedSecret, aliceRatchetKey, false)
	bobPrivate, bobPublic, _ := GenerateX25519KeyPair()
	bobSession.DHSelf = IdentityKeyPair{PublicKey: bobPublic, PrivateKey: bobPrivate}

	// Initialize Bob's sending chain so he can respond
	bobSession.SendingChain = ChainState{
		ChainKey:      sharedSecret,
		MessageNumber: 0,
	}

	// Initialize Alice's receiving chain so she can receive responses
	aliceSession.DHRemote = bobPublic
	aliceSession.ReceivingChain = ChainState{
		ChainKey:      sharedSecret,
		MessageNumber: 0,
	}

	aad := []byte("test")

	// Alice -> Bob
	msg1 := []byte("Hello Bob")
	encrypted1, _ := RatchetEncrypt(aliceSession, msg1, aad)
	decrypted1, err := RatchetDecrypt(bobSession, encrypted1, aad)
	if err != nil {
		t.Fatalf("Bob failed to decrypt Alice's message: %v", err)
	}
	if !bytes.Equal(msg1, decrypted1) {
		t.Error("Message 1 mismatch")
	}

	// Bob -> Alice
	msg2 := []byte("Hello Alice")
	encrypted2, _ := RatchetEncrypt(bobSession, msg2, aad)
	decrypted2, err := RatchetDecrypt(aliceSession, encrypted2, aad)
	if err != nil {
		t.Fatalf("Alice failed to decrypt Bob's message: %v", err)
	}
	if !bytes.Equal(msg2, decrypted2) {
		t.Error("Message 2 mismatch")
	}

	// Alice -> Bob again
	msg3 := []byte("How are you?")
	encrypted3, _ := RatchetEncrypt(aliceSession, msg3, aad)
	decrypted3, err := RatchetDecrypt(bobSession, encrypted3, aad)
	if err != nil {
		t.Fatalf("Bob failed to decrypt Alice's second message: %v", err)
	}
	if !bytes.Equal(msg3, decrypted3) {
		t.Error("Message 3 mismatch")
	}

	// Bob -> Alice again
	msg4 := []byte("I'm fine, thanks!")
	encrypted4, _ := RatchetEncrypt(bobSession, msg4, aad)
	decrypted4, err := RatchetDecrypt(aliceSession, encrypted4, aad)
	if err != nil {
		t.Fatalf("Alice failed to decrypt Bob's second message: %v", err)
	}
	if !bytes.Equal(msg4, decrypted4) {
		t.Error("Message 4 mismatch")
	}
}

// TestRatchetOutOfOrderMessages tests out-of-order message delivery
func TestRatchetOutOfOrderMessages(t *testing.T) {
	// Setup sessions
	sharedSecret := [32]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32}

	alicePrivate, alicePublic, _ := GenerateX25519KeyPair()
	bobPrivate, bobPublic, _ := GenerateX25519KeyPair()

	aliceSession, _ := InitializeRatchetSession(sharedSecret, bobPublic, true)
	aliceSession.DHSelf = IdentityKeyPair{PublicKey: alicePublic, PrivateKey: alicePrivate}

	bobSession, _ := InitializeRatchetSession(sharedSecret, alicePublic, false)
	bobSession.DHSelf = IdentityKeyPair{PublicKey: bobPublic, PrivateKey: bobPrivate}

	aad := []byte("test")

	// Alice encrypts 3 messages
	msg1 := []byte("Message 1")
	msg2 := []byte("Message 2")
	msg3 := []byte("Message 3")

	encrypted1, _ := RatchetEncrypt(aliceSession, msg1, aad)
	encrypted2, _ := RatchetEncrypt(aliceSession, msg2, aad)
	encrypted3, _ := RatchetEncrypt(aliceSession, msg3, aad)

	// Bob receives out of order: 3, 1, 2
	decrypted3, err := RatchetDecrypt(bobSession, encrypted3, aad)
	if err != nil {
		t.Fatalf("Failed to decrypt message 3 (received first): %v", err)
	}
	if !bytes.Equal(msg3, decrypted3) {
		t.Error("Message 3 mismatch")
	}

	decrypted1, err := RatchetDecrypt(bobSession, encrypted1, aad)
	if err != nil {
		t.Fatalf("Failed to decrypt message 1 (received second): %v", err)
	}
	if !bytes.Equal(msg1, decrypted1) {
		t.Error("Message 1 mismatch")
	}

	decrypted2, err := RatchetDecrypt(bobSession, encrypted2, aad)
	if err != nil {
		t.Fatalf("Failed to decrypt message 2 (received third): %v", err)
	}
	if !bytes.Equal(msg2, decrypted2) {
		t.Error("Message 2 mismatch")
	}
}

// TestRatchetSkippedMessages tests skipped message key caching
func TestRatchetSkippedMessages(t *testing.T) {
	// Setup sessions
	sharedSecret := [32]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32}

	alicePrivate, alicePublic, _ := GenerateX25519KeyPair()
	bobPrivate, bobPublic, _ := GenerateX25519KeyPair()

	aliceSession, _ := InitializeRatchetSession(sharedSecret, bobPublic, true)
	aliceSession.DHSelf = IdentityKeyPair{PublicKey: alicePublic, PrivateKey: alicePrivate}

	bobSession, _ := InitializeRatchetSession(sharedSecret, alicePublic, false)
	bobSession.DHSelf = IdentityKeyPair{PublicKey: bobPublic, PrivateKey: bobPrivate}

	aad := []byte("test")

	// Alice encrypts 5 messages
	var encrypted [5]*EncryptedMessage
	messages := [][]byte{
		[]byte("Message 0"),
		[]byte("Message 1"),
		[]byte("Message 2"),
		[]byte("Message 3"),
		[]byte("Message 4"),
	}

	for i := range messages {
		encrypted[i], _ = RatchetEncrypt(aliceSession, messages[i], aad)
	}

	// Bob only receives message 4 (skipping 0-3)
	decrypted4, err := RatchetDecrypt(bobSession, encrypted[4], aad)
	if err != nil {
		t.Fatalf("Failed to decrypt message 4: %v", err)
	}
	if !bytes.Equal(messages[4], decrypted4) {
		t.Error("Message 4 mismatch")
	}

	// Verify skipped keys were cached
	if len(bobSession.SkippedMessageKeys) != 4 {
		t.Errorf("Expected 4 skipped keys, got %d", len(bobSession.SkippedMessageKeys))
	}

	// Now decrypt the skipped messages
	for i := 0; i < 4; i++ {
		decrypted, err := RatchetDecrypt(bobSession, encrypted[i], aad)
		if err != nil {
			t.Fatalf("Failed to decrypt skipped message %d: %v", i, err)
		}
		if !bytes.Equal(messages[i], decrypted) {
			t.Errorf("Skipped message %d mismatch", i)
		}
	}

	// Skipped keys should be removed after use
	if len(bobSession.SkippedMessageKeys) != 0 {
		t.Errorf("Expected 0 skipped keys after decryption, got %d", len(bobSession.SkippedMessageKeys))
	}
}

// TestRatchetTooManySkippedMessages tests limit on skipped messages
func TestRatchetTooManySkippedMessages(t *testing.T) {
	// Setup sessions
	sharedSecret := [32]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32}

	alicePrivate, alicePublic, _ := GenerateX25519KeyPair()
	bobPrivate, bobPublic, _ := GenerateX25519KeyPair()

	aliceSession, _ := InitializeRatchetSession(sharedSecret, bobPublic, true)
	aliceSession.DHSelf = IdentityKeyPair{PublicKey: alicePublic, PrivateKey: alicePrivate}

	bobSession, _ := InitializeRatchetSession(sharedSecret, alicePublic, false)
	bobSession.DHSelf = IdentityKeyPair{PublicKey: bobPublic, PrivateKey: bobPrivate}

	aad := []byte("test")

	// Alice encrypts many messages
	for i := 0; i < MaxSkippedMessageKeys+10; i++ {
		_, _ = RatchetEncrypt(aliceSession, []byte("test"), aad)
	}

	// Encrypt one more message
	lastMsg := []byte("Last message")
	encrypted, _ := RatchetEncrypt(aliceSession, lastMsg, aad)

	// Bob tries to decrypt the last message (would skip too many)
	_, err := RatchetDecrypt(bobSession, encrypted, aad)
	if err != ErrTooManySkippedMessages {
		t.Errorf("Expected ErrTooManySkippedMessages, got: %v", err)
	}
}

// TestRatchetSerializationDeserialization tests session persistence
func TestRatchetSerializationDeserialization(t *testing.T) {
	// Setup session
	sharedSecret := [32]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32}

	alicePrivate, alicePublic, _ := GenerateX25519KeyPair()
	_, bobPublic, _ := GenerateX25519KeyPair()

	originalSession, _ := InitializeRatchetSession(sharedSecret, bobPublic, true)
	originalSession.DHSelf = IdentityKeyPair{PublicKey: alicePublic, PrivateKey: alicePrivate}

	// Send some messages to advance state
	aad := []byte("test")
	for i := 0; i < 5; i++ {
		RatchetEncrypt(originalSession, []byte("test message"), aad)
	}

	// Serialize session
	serialized := SerializeRatchetSession(originalSession)
	if len(serialized) == 0 {
		t.Fatal("Serialization produced empty data")
	}

	// Deserialize session
	deserializedSession, err := DeserializeRatchetSession(serialized)
	if err != nil {
		t.Fatalf("Deserialization failed: %v", err)
	}

	// Verify critical fields match
	if originalSession.RootKey != deserializedSession.RootKey {
		t.Error("Root key mismatch")
	}

	if originalSession.SendingChain.ChainKey != deserializedSession.SendingChain.ChainKey {
		t.Error("Sending chain key mismatch")
	}

	if originalSession.SendingChain.MessageNumber != deserializedSession.SendingChain.MessageNumber {
		t.Error("Sending chain message number mismatch")
	}

	if originalSession.DHSelf.PublicKey != deserializedSession.DHSelf.PublicKey {
		t.Error("DH self public key mismatch")
	}

	if originalSession.DHRemote != deserializedSession.DHRemote {
		t.Error("DH remote key mismatch")
	}

	// Test that deserialized session can continue encrypting
	msg := []byte("Test after deserialization")
	encrypted, err := RatchetEncrypt(deserializedSession, msg, aad)
	if err != nil {
		t.Fatalf("Failed to encrypt with deserialized session: %v", err)
	}

	if encrypted == nil {
		t.Error("Encryption produced nil result")
	}
}

// TestRatchetInvalidAAD tests decryption with wrong associated data
func TestRatchetInvalidAAD(t *testing.T) {
	// Setup sessions
	sharedSecret := [32]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32}

	alicePrivate, alicePublic, _ := GenerateX25519KeyPair()
	bobPrivate, bobPublic, _ := GenerateX25519KeyPair()

	aliceSession, _ := InitializeRatchetSession(sharedSecret, bobPublic, true)
	aliceSession.DHSelf = IdentityKeyPair{PublicKey: alicePublic, PrivateKey: alicePrivate}

	bobSession, _ := InitializeRatchetSession(sharedSecret, alicePublic, false)
	bobSession.DHSelf = IdentityKeyPair{PublicKey: bobPublic, PrivateKey: bobPrivate}

	// Alice encrypts with one AAD
	msg := []byte("Secret message")
	correctAAD := []byte("correct-aad")
	encrypted, _ := RatchetEncrypt(aliceSession, msg, correctAAD)

	// Bob tries to decrypt with wrong AAD
	wrongAAD := []byte("wrong-aad")
	_, err := RatchetDecrypt(bobSession, encrypted, wrongAAD)
	if err == nil {
		t.Error("Decryption should fail with wrong AAD")
	}

	// Bob decrypts with correct AAD
	decrypted, err := RatchetDecrypt(bobSession, encrypted, correctAAD)
	if err != nil {
		t.Fatalf("Decryption with correct AAD failed: %v", err)
	}

	if !bytes.Equal(msg, decrypted) {
		t.Error("Message mismatch")
	}
}
