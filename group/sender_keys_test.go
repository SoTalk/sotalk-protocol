package group

import (
	"bytes"
	"crypto/ed25519"
	"testing"

	"github.com/yourusername/sotalk-protocol/protocol"
)

// Test Solana public key for testing
var testSolanaPublic, _, _ = ed25519.GenerateKey(nil)

// TestCreateSenderKey tests sender key state creation
func TestCreateSenderKey(t *testing.T) {
	groupID := "test-group"
	senderID := "alice"

	state, err := CreateSenderKey(groupID, senderID, testSolanaPublic)
	if err != nil {
		t.Fatalf("Failed to create sender key: %v", err)
	}

	// Verify state
	if state.Iteration != 0 {
		t.Errorf("Initial iteration should be 0, got %d", state.Iteration)
	}

	if state.ChainID != groupID+":"+senderID+":chain" {
		t.Errorf("Invalid chain ID: %s", state.ChainID)
	}

	// Verify chain key is not zero
	zeroKey := [32]byte{}
	if state.ChainKey == zeroKey {
		t.Error("Chain key should not be zero")
	}

	// Verify signing key is valid
	if state.SigningKey.PublicKey == zeroKey {
		t.Error("Signing public key should not be zero")
	}

	if state.MessageKeys == nil {
		t.Error("Message keys map should be initialized")
	}
}

// TestEncryptDecryptGroupMessage tests basic group message encryption
func TestEncryptDecryptGroupMessage(t *testing.T) {
	groupID := "test-group"
	senderID := "alice"

	// Create sender key
	senderState, err := CreateSenderKey(groupID, senderID, testSolanaPublic)
	if err != nil {
		t.Fatalf("Failed to create sender key: %v", err)
	}

	// Generate Solana keypair for signing
	_, solanaPrivate, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("Failed to generate Solana keypair: %v", err)
	}

	// Encrypt message
	plaintext := []byte("Hello group!")
	encryptedMsg, err := EncryptGroupMessage(senderState, plaintext, groupID, senderID, solanaPrivate)
	if err != nil {
		t.Fatalf("Encryption failed: %v", err)
	}

	// Verify encrypted message structure
	if encryptedMsg.GroupID != groupID {
		t.Errorf("Expected group ID %s, got %s", groupID, encryptedMsg.GroupID)
	}

	if encryptedMsg.SenderID != senderID {
		t.Errorf("Expected sender ID %s, got %s", senderID, encryptedMsg.SenderID)
	}

	if encryptedMsg.Iteration != 0 {
		t.Errorf("Expected iteration 0, got %d", encryptedMsg.Iteration)
	}

	if len(encryptedMsg.Signature) != ed25519.SignatureSize {
		t.Errorf("Expected signature size %d, got %d", ed25519.SignatureSize, len(encryptedMsg.Signature))
	}

	// For testing, create a fresh sender state
	senderState2, _ := CreateSenderKey(groupID, senderID, testSolanaPublic)
	initialChainKey := senderState2.ChainKey // Save initial chain key

	encryptedMsg2, _ := EncryptGroupMessage(senderState2, plaintext, groupID, senderID, solanaPrivate)

	// Receiver should have same initial state (same chain key)
	receiverState2 := &SenderKeyState{
		ChainID:         senderState2.ChainID,
		Iteration:       0,
		ChainKey:        initialChainKey, // Use same initial chain key
		SigningKey:      senderState2.SigningKey,
		SolanaPublicKey: solanaPrivate.Public().(ed25519.PublicKey),
		MessageKeys:     make(map[uint32][32]byte),
	}

	// Decrypt message
	decrypted, err := DecryptGroupMessage(receiverState2, encryptedMsg2)
	if err != nil {
		t.Fatalf("Decryption failed: %v", err)
	}

	if !bytes.Equal(plaintext, decrypted) {
		t.Errorf("Decrypted text doesn't match. Expected: %s, Got: %s", plaintext, decrypted)
	}
}

// TestMultipleGroupMessages tests multiple sequential group messages
func TestMultipleGroupMessages(t *testing.T) {
	groupID := "test-group"
	senderID := "alice"

	// Create sender and receiver states with same initial chain key
	senderState, _ := CreateSenderKey(groupID, senderID, testSolanaPublic)

	// Save initial chain key
	initialChainKey := senderState.ChainKey

	// Generate Solana keypair
	_, solanaPrivate, _ := ed25519.GenerateKey(nil)

	// Create receiver with same initial state
	receiverState := &SenderKeyState{
		ChainID:     senderState.ChainID,
		Iteration:   0,
		ChainKey:    initialChainKey,
		SigningKey:  senderState.SigningKey,
		SolanaPublicKey: solanaPrivate.Public().(ed25519.PublicKey),
		MessageKeys: make(map[uint32][32]byte),
	}

	messages := []string{
		"First group message",
		"Second group message",
		"Third group message",
		"Fourth group message",
		"Fifth group message",
	}

	// Send and receive multiple messages
	for i, msg := range messages {
		plaintext := []byte(msg)

		// Encrypt
		encryptedMsg, err := EncryptGroupMessage(senderState, plaintext, groupID, senderID, solanaPrivate)
		if err != nil {
			t.Fatalf("Message %d: Encryption failed: %v", i, err)
		}

		// Verify iteration increments
		if encryptedMsg.Iteration != uint32(i) {
			t.Errorf("Message %d: Expected iteration %d, got %d", i, i, encryptedMsg.Iteration)
		}

		// Decrypt
		decrypted, err := DecryptGroupMessage(receiverState, encryptedMsg)
		if err != nil {
			t.Fatalf("Message %d: Decryption failed: %v", i, err)
		}

		if !bytes.Equal(plaintext, decrypted) {
			t.Errorf("Message %d: Decrypted text doesn't match", i)
		}
	}

	// Verify final iterations match
	if senderState.Iteration != uint32(len(messages)) {
		t.Errorf("Sender iteration should be %d, got %d", len(messages), senderState.Iteration)
	}

	if receiverState.Iteration != uint32(len(messages)) {
		t.Errorf("Receiver iteration should be %d, got %d", len(messages), receiverState.Iteration)
	}
}

// TestGroupMessageSignatureVerification tests signature verification
func TestGroupMessageSignatureVerification(t *testing.T) {
	groupID := "test-group"
	senderID := "alice"

	senderState, _ := CreateSenderKey(groupID, senderID, testSolanaPublic)

	// Generate Solana keypairs
	solanaPublic, solanaPrivate, _ := ed25519.GenerateKey(nil)
	_, wrongPrivate, _ := ed25519.GenerateKey(nil)
	wrongPublic := wrongPrivate.Public().(ed25519.PublicKey)

	plaintext := []byte("Test message")

	// Encrypt with correct key
	encryptedMsg, _ := EncryptGroupMessage(senderState, plaintext, groupID, senderID, solanaPrivate)

	// Verify with correct key
	if !VerifyGroupMessageSignature(encryptedMsg, solanaPublic) {
		t.Error("Signature verification should succeed with correct key")
	}

	// Verify with wrong key
	if VerifyGroupMessageSignature(encryptedMsg, wrongPublic) {
		t.Error("Signature verification should fail with wrong key")
	}

	// Test with no signature
	encryptedMsg.Signature = nil
	if VerifyGroupMessageSignature(encryptedMsg, solanaPublic) {
		t.Error("Signature verification should fail with missing signature")
	}
}

// TestGroupSession tests group session management
func TestGroupSession(t *testing.T) {
	groupID := "test-group"

	// Create group session
	session := CreateGroupSession(groupID)
	if session.GroupID != groupID {
		t.Errorf("Expected group ID %s, got %s", groupID, session.GroupID)
	}

	if session.SenderStates == nil {
		t.Error("Sender states should be initialized")
	}

	// Add sender states
	aliceState, _ := CreateSenderKey(groupID, "alice", testSolanaPublic)
	bobState, _ := CreateSenderKey(groupID, "bob", testSolanaPublic)

	AddSenderState(session, "alice", aliceState)
	AddSenderState(session, "bob", bobState)

	// Retrieve sender states
	retrievedAlice, err := GetSenderState(session, "alice")
	if err != nil {
		t.Fatalf("Failed to get Alice's sender state: %v", err)
	}

	if retrievedAlice.ChainID != aliceState.ChainID {
		t.Error("Retrieved Alice's state doesn't match")
	}

	retrievedBob, err := GetSenderState(session, "bob")
	if err != nil {
		t.Fatalf("Failed to get Bob's sender state: %v", err)
	}

	if retrievedBob.ChainID != bobState.ChainID {
		t.Error("Retrieved Bob's state doesn't match")
	}

	// Try to get non-existent sender
	_, err = GetSenderState(session, "charlie")
	if err != ErrSenderKeyNotFound {
		t.Errorf("Expected ErrSenderKeyNotFound, got: %v", err)
	}
}

// TestSenderKeyDistribution tests sender key distribution
func TestSenderKeyDistribution(t *testing.T) {
	groupID := "test-group"
	senderID := "alice"

	// Create sender key
	senderState, _ := CreateSenderKey(groupID, senderID, testSolanaPublic)

	// Generate Solana keypair
	solanaPublic, solanaPrivate, _ := ed25519.GenerateKey(nil)

	// Create 1-to-1 ratchet session for distribution
	sharedSecret := [32]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32}
	alicePrivate, alicePublic, _ := protocol.GenerateX25519KeyPair()
	bobPrivate, bobPublic, _ := protocol.GenerateX25519KeyPair()

	aliceSession, _ := protocol.InitializeRatchetSession(sharedSecret, bobPublic, true)
	aliceSession.DHSelf = protocol.IdentityKeyPair{PublicKey: alicePublic, PrivateKey: alicePrivate}

	bobSession, _ := protocol.InitializeRatchetSession(sharedSecret, alicePublic, false)
	bobSession.DHSelf = protocol.IdentityKeyPair{PublicKey: bobPublic, PrivateKey: bobPrivate}

	// Alice creates distribution message
	distMsg, err := CreateSenderKeyDistributionMessage(
		senderState,
		aliceSession,
		"alice-device",
		"bob-device",
		solanaPrivate,
	)
	if err != nil {
		t.Fatalf("Failed to create distribution message: %v", err)
	}

	// Verify distribution message
	if distMsg.SenderDeviceID != "alice-device" {
		t.Errorf("Expected sender device ID 'alice-device', got '%s'", distMsg.SenderDeviceID)
	}

	if distMsg.ReceiverDevice != "bob-device" {
		t.Errorf("Expected receiver device ID 'bob-device', got '%s'", distMsg.ReceiverDevice)
	}

	// Bob processes distribution message
	receivedState, err := ProcessSenderKeyDistribution(bobSession, distMsg, solanaPublic)
	if err != nil {
		t.Fatalf("Failed to process distribution message: %v", err)
	}

	// Verify received state matches original
	if receivedState.ChainID != senderState.ChainID {
		t.Error("Chain ID mismatch")
	}

	if receivedState.Iteration != senderState.Iteration {
		t.Error("Iteration mismatch")
	}

	if receivedState.ChainKey != senderState.ChainKey {
		t.Error("Chain key mismatch")
	}
}

// TestOutOfOrderGroupMessages tests out-of-order group message delivery
func TestOutOfOrderGroupMessages(t *testing.T) {
	groupID := "test-group"
	senderID := "alice"

	// Create sender state
	senderState, _ := CreateSenderKey(groupID, senderID, testSolanaPublic)
	initialChainKey := senderState.ChainKey

	// Generate Solana keypair
	_, solanaPrivate, _ := ed25519.GenerateKey(nil)

	// Encrypt 3 messages
	msg1 := []byte("Message 1")
	msg2 := []byte("Message 2")
	msg3 := []byte("Message 3")

	encrypted1, _ := EncryptGroupMessage(senderState, msg1, groupID, senderID, solanaPrivate)
	encrypted2, _ := EncryptGroupMessage(senderState, msg2, groupID, senderID, solanaPrivate)
	encrypted3, _ := EncryptGroupMessage(senderState, msg3, groupID, senderID, solanaPrivate)

	// Create receiver state
	receiverState := &SenderKeyState{
		ChainID:     groupID + ":" + senderID + ":chain",
		Iteration:   0,
		ChainKey:    initialChainKey,
		SigningKey:  senderState.SigningKey,
		SolanaPublicKey: solanaPrivate.Public().(ed25519.PublicKey),
		MessageKeys: make(map[uint32][32]byte),
	}

	// Receive out of order: 3, 1, 2
	decrypted3, err := DecryptGroupMessage(receiverState, encrypted3)
	if err != nil {
		t.Fatalf("Failed to decrypt message 3 (received first): %v", err)
	}
	if !bytes.Equal(msg3, decrypted3) {
		t.Error("Message 3 mismatch")
	}

	// Verify message keys were cached
	if len(receiverState.MessageKeys) != 2 {
		t.Errorf("Expected 2 cached keys, got %d", len(receiverState.MessageKeys))
	}

	decrypted1, err := DecryptGroupMessage(receiverState, encrypted1)
	if err != nil {
		t.Fatalf("Failed to decrypt message 1 (received second): %v", err)
	}
	if !bytes.Equal(msg1, decrypted1) {
		t.Error("Message 1 mismatch")
	}

	decrypted2, err := DecryptGroupMessage(receiverState, encrypted2)
	if err != nil {
		t.Fatalf("Failed to decrypt message 2 (received third): %v", err)
	}
	if !bytes.Equal(msg2, decrypted2) {
		t.Error("Message 2 mismatch")
	}
}

// TestSenderKeyStateSerialization tests serialization and deserialization
func TestSenderKeyStateSerialization(t *testing.T) {
	groupID := "test-group"
	senderID := "alice"

	// Create sender state
	originalState, _ := CreateSenderKey(groupID, senderID, testSolanaPublic)

	// Add some cached message keys
	originalState.MessageKeys[0] = [32]byte{1, 2, 3}
	originalState.MessageKeys[5] = [32]byte{4, 5, 6}
	originalState.MessageKeys[10] = [32]byte{7, 8, 9}
	originalState.Iteration = 15

	// Serialize
	serialized := serializeSenderKeyState(originalState)
	if len(serialized) == 0 {
		t.Fatal("Serialization produced empty data")
	}

	// Deserialize
	deserializedState, err := deserializeSenderKeyState(serialized)
	if err != nil {
		t.Fatalf("Deserialization failed: %v", err)
	}

	// Verify fields match
	if deserializedState.ChainID != originalState.ChainID {
		t.Error("Chain ID mismatch")
	}

	if deserializedState.Iteration != originalState.Iteration {
		t.Error("Iteration mismatch")
	}

	if deserializedState.ChainKey != originalState.ChainKey {
		t.Error("Chain key mismatch")
	}

	if deserializedState.SigningKey.PublicKey != originalState.SigningKey.PublicKey {
		t.Error("Signing public key mismatch")
	}

	if deserializedState.SigningKey.PrivateKey != originalState.SigningKey.PrivateKey {
		t.Error("Signing private key mismatch")
	}

	if len(deserializedState.MessageKeys) != len(originalState.MessageKeys) {
		t.Errorf("Message keys count mismatch: expected %d, got %d",
			len(originalState.MessageKeys), len(deserializedState.MessageKeys))
	}

	// Verify each cached message key
	for iter, key := range originalState.MessageKeys {
		deserializedKey, exists := deserializedState.MessageKeys[iter]
		if !exists {
			t.Errorf("Message key for iteration %d not found after deserialization", iter)
		}
		if deserializedKey != key {
			t.Errorf("Message key mismatch for iteration %d", iter)
		}
	}
}

// TestMultipleSendersInGroup tests multiple senders in the same group
func TestMultipleSendersInGroup(t *testing.T) {
	groupID := "multi-sender-group"

	// Create sender states for Alice and Bob
	aliceState, _ := CreateSenderKey(groupID, "alice", testSolanaPublic)
	bobState, _ := CreateSenderKey(groupID, "bob", testSolanaPublic)

	// Save initial chain keys for Charlie (receiver)
	aliceInitialChainKey := aliceState.ChainKey
	bobInitialChainKey := bobState.ChainKey

	// Generate Solana keypairs
	_, alicePrivate, _ := ed25519.GenerateKey(nil)
	_, bobPrivate, _ := ed25519.GenerateKey(nil)

	// Alice sends a message
	aliceMsg := []byte("Message from Alice")
	aliceEncrypted, _ := EncryptGroupMessage(aliceState, aliceMsg, groupID, "alice", alicePrivate)

	// Bob sends a message
	bobMsg := []byte("Message from Bob")
	bobEncrypted, _ := EncryptGroupMessage(bobState, bobMsg, groupID, "bob", bobPrivate)

	// Charlie (receiver) creates his own copies of the sender states with initial chain keys
	charlieAliceState := &SenderKeyState{
		ChainID:     aliceState.ChainID,
		Iteration:   0,
		ChainKey:    aliceInitialChainKey,
		SigningKey:  aliceState.SigningKey,
		SolanaPublicKey: alicePrivate.Public().(ed25519.PublicKey),
		MessageKeys: make(map[uint32][32]byte),
	}

	charlieBobState := &SenderKeyState{
		ChainID:     bobState.ChainID,
		Iteration:   0,
		ChainKey:    bobInitialChainKey,
		SigningKey:  bobState.SigningKey,
		SolanaPublicKey: bobPrivate.Public().(ed25519.PublicKey),
		MessageKeys: make(map[uint32][32]byte),
	}

	// Decrypt Alice's message
	decryptedAlice, err := DecryptGroupMessage(charlieAliceState, aliceEncrypted)
	if err != nil {
		t.Fatalf("Failed to decrypt Alice's message: %v", err)
	}
	if !bytes.Equal(aliceMsg, decryptedAlice) {
		t.Error("Alice's message mismatch")
	}

	// Decrypt Bob's message
	decryptedBob, err := DecryptGroupMessage(charlieBobState, bobEncrypted)
	if err != nil {
		t.Fatalf("Failed to decrypt Bob's message: %v", err)
	}
	if !bytes.Equal(bobMsg, decryptedBob) {
		t.Error("Bob's message mismatch")
	}
}

// TestSkippedMessageKeyCleanup tests that old cached keys are cleaned up
func TestSkippedMessageKeyCleanup(t *testing.T) {
	groupID := "test-group"
	senderID := "alice"

	senderState, _ := CreateSenderKey(groupID, senderID, testSolanaPublic)
	initialChainKey := senderState.ChainKey

	_, solanaPrivate, _ := ed25519.GenerateKey(nil)

	receiverState := &SenderKeyState{
		ChainID:         groupID + ":" + senderID + ":chain",
		Iteration:       0,
		ChainKey:        initialChainKey,
		SigningKey:      senderState.SigningKey,
		SolanaPublicKey: solanaPrivate.Public().(ed25519.PublicKey),
		MessageKeys:     make(map[uint32][32]byte),
	}

	// Encrypt 150 messages (more than the 100 key cleanup threshold)
	var lastEncrypted *GroupEncryptedMessage
	for i := 0; i < 150; i++ {
		msg := []byte("test")
		encrypted, _ := EncryptGroupMessage(senderState, msg, groupID, senderID, solanaPrivate)
		lastEncrypted = encrypted
	}

	// Receiver gets only the last message
	_, err := DecryptGroupMessage(receiverState, lastEncrypted)
	if err != nil {
		t.Fatalf("Failed to decrypt last message: %v", err)
	}

	// Verify old keys were cleaned up (should keep only recent 100)
	if len(receiverState.MessageKeys) > 100 {
		t.Errorf("Too many cached keys: expected <= 100, got %d", len(receiverState.MessageKeys))
	}
}
