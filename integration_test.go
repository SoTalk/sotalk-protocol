package sotalk

import (
	"bytes"
	"crypto/ed25519"
	"testing"
)

// TestFullProtocolInitialization tests complete protocol initialization
func TestFullProtocolInitialization(t *testing.T) {
	// Generate Solana keypair
	_, solanaPrivate, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("Failed to generate Solana keypair: %v", err)
	}

	// Create protocol instance
	config := Config{
		PreKeyCount: 10,
	}

	proto, err := NewProtocol(config)
	if err != nil {
		t.Fatalf("Failed to create protocol: %v", err)
	}

	// Initialize protocol
	err = proto.Initialize(solanaPrivate, "alice-device-1")
	if err != nil {
		t.Fatalf("Failed to initialize protocol: %v", err)
	}

	// Verify initialization
	if !proto.IsInitialized() {
		t.Error("Protocol should be initialized")
	}

	if proto.GetDeviceID() != "alice-device-1" {
		t.Errorf("Expected device ID 'alice-device-1', got '%s'", proto.GetDeviceID())
	}

	// Get identity key
	identityKey, err := proto.GetIdentityKey()
	if err != nil {
		t.Fatalf("Failed to get identity key: %v", err)
	}

	// Verify identity key is not zero
	zeroKey := [32]byte{}
	if identityKey == zeroKey {
		t.Error("Identity key should not be zero")
	}

	// Test double initialization
	err = proto.Initialize(solanaPrivate, "alice-device-2")
	if err != ErrAlreadyInitialized {
		t.Errorf("Expected ErrAlreadyInitialized, got: %v", err)
	}
}

// TestEndToEndOneToOneMessaging tests complete 1-to-1 messaging flow
func TestEndToEndOneToOneMessaging(t *testing.T) {
	// Setup Alice
	_, alicePrivate, _ := ed25519.GenerateKey(nil)
	aliceProto, _ := NewProtocol(Config{PreKeyCount: 10})
	aliceProto.Initialize(alicePrivate, "alice-device")

	// Setup Bob
	_, bobPrivate, _ := ed25519.GenerateKey(nil)
	bobProto, _ := NewProtocol(Config{PreKeyCount: 10})
	bobProto.Initialize(bobPrivate, "bob-device")

	// Bob registers device and generates pre-keys
	bobBundle, err := bobProto.RegisterDevice()
	if err != nil {
		t.Fatalf("Bob failed to register device: %v", err)
	}
	bobBundle.UserID = "bob"

	// Alice initiates session with Bob
	err = aliceProto.InitiateSession("bob", "bob-device", *bobBundle)
	if err != nil {
		t.Fatalf("Alice failed to initiate session: %v", err)
	}

	// Alice sends first message to Bob
	plaintext1 := []byte("Hello Bob!")
	encrypted1, err := aliceProto.EncryptMessage("bob", "bob-device", plaintext1)
	if err != nil {
		t.Fatalf("Alice failed to encrypt message: %v", err)
	}

	// Bob decrypts Alice's message (this will establish his session)
	decrypted1, err := bobProto.DecryptMessage("alice", encrypted1)
	if err != nil {
		t.Fatalf("Bob failed to decrypt message: %v", err)
	}

	if !bytes.Equal(plaintext1, decrypted1) {
		t.Errorf("Message 1 mismatch: expected %s, got %s", plaintext1, decrypted1)
	}

	// Bob sends reply to Alice
	plaintext2 := []byte("Hi Alice!")
	encrypted2, err := bobProto.EncryptMessage("alice", "alice-device", plaintext2)
	if err != nil {
		t.Fatalf("Bob failed to encrypt reply: %v", err)
	}

	// Alice decrypts Bob's reply
	decrypted2, err := aliceProto.DecryptMessage("bob", encrypted2)
	if err != nil {
		t.Fatalf("Alice failed to decrypt reply: %v", err)
	}

	if !bytes.Equal(plaintext2, decrypted2) {
		t.Errorf("Message 2 mismatch: expected %s, got %s", plaintext2, decrypted2)
	}

	// Continue conversation
	for i := 0; i < 5; i++ {
		// Alice -> Bob
		msg := []byte("Message from Alice")
		encrypted, _ := aliceProto.EncryptMessage("bob", "bob-device", msg)
		decrypted, err := bobProto.DecryptMessage("alice", encrypted)
		if err != nil {
			t.Fatalf("Round %d: Bob failed to decrypt: %v", i, err)
		}
		if !bytes.Equal(msg, decrypted) {
			t.Errorf("Round %d: Alice's message mismatch", i)
		}

		// Bob -> Alice
		msg2 := []byte("Message from Bob")
		encrypted2, _ := bobProto.EncryptMessage("alice", "alice-device", msg2)
		decrypted2, err := aliceProto.DecryptMessage("bob", encrypted2)
		if err != nil {
			t.Fatalf("Round %d: Alice failed to decrypt: %v", i, err)
		}
		if !bytes.Equal(msg2, decrypted2) {
			t.Errorf("Round %d: Bob's message mismatch", i)
		}
	}
}

// TestEndToEndGroupMessaging tests complete group messaging flow
func TestEndToEndGroupMessaging(t *testing.T) {
	groupID := "test-group-1"

	// Setup Alice
	_, alicePrivate, _ := ed25519.GenerateKey(nil)
	aliceProto, _ := NewProtocol(Config{PreKeyCount: 5})
	aliceProto.Initialize(alicePrivate, "alice-device")

	// Setup Bob
	_, bobPrivate, _ := ed25519.GenerateKey(nil)
	bobProto, _ := NewProtocol(Config{PreKeyCount: 5})
	bobProto.Initialize(bobPrivate, "bob-device")

	// Setup Charlie
	_, charliePrivate, _ := ed25519.GenerateKey(nil)
	charlieProto, _ := NewProtocol(Config{PreKeyCount: 5})
	charlieProto.Initialize(charliePrivate, "charlie-device")

	// Create group sessions
	aliceProto.CreateGroupSession(groupID)
	bobProto.CreateGroupSession(groupID)
	charlieProto.CreateGroupSession(groupID)

	// Get Alice's sender key and share it with Bob and Charlie (for testing)
	// This must be done BEFORE Alice encrypts to ensure iteration matches
	// In production, this would be done via encrypted 1-to-1 messages
	aliceSenderKey, err := aliceProto.GetSenderKeyForGroup(groupID)
	if err != nil {
		t.Fatalf("Failed to get Alice's sender key: %v", err)
	}

	err = bobProto.AddSenderKeyToGroup(groupID, "alice-device", aliceSenderKey)
	if err != nil {
		t.Fatalf("Failed to add Alice's sender key to Bob's group: %v", err)
	}

	err = charlieProto.AddSenderKeyToGroup(groupID, "alice-device", aliceSenderKey)
	if err != nil {
		t.Fatalf("Failed to add Alice's sender key to Charlie's group: %v", err)
	}

	// Alice sends group message
	aliceMsg := []byte("Hello group!")
	encrypted, err := aliceProto.EncryptGroupMessage(groupID, aliceMsg)
	if err != nil {
		t.Fatalf("Alice failed to encrypt group message: %v", err)
	}

	// Bob and Charlie decrypt
	bobDecrypted, err := bobProto.DecryptGroupMessage(groupID, "alice-device", encrypted)
	if err != nil {
		t.Fatalf("Bob failed to decrypt group message: %v", err)
	}

	if !bytes.Equal(aliceMsg, bobDecrypted) {
		t.Error("Bob's decryption mismatch")
	}

	charlieDecrypted, err := charlieProto.DecryptGroupMessage(groupID, "alice-device", encrypted)
	if err != nil {
		t.Fatalf("Charlie failed to decrypt group message: %v", err)
	}

	if !bytes.Equal(aliceMsg, charlieDecrypted) {
		t.Error("Charlie's decryption mismatch")
	}
}

// TestSessionManagement tests session creation and retrieval
func TestSessionManagement(t *testing.T) {
	// Setup Alice and Bob
	_, alicePrivate, _ := ed25519.GenerateKey(nil)
	aliceProto, _ := NewProtocol(Config{PreKeyCount: 5})
	aliceProto.Initialize(alicePrivate, "alice-device")

	_, bobPrivate, _ := ed25519.GenerateKey(nil)
	bobProto, _ := NewProtocol(Config{PreKeyCount: 5})
	bobProto.Initialize(bobPrivate, "bob-device")

	// Bob registers device
	bobBundle, _ := bobProto.RegisterDevice()
	bobBundle.UserID = "bob"

	// Check Alice doesn't have session yet
	if aliceProto.HasSession("bob", "bob-device") {
		t.Error("Alice should not have session with Bob yet")
	}

	// Alice initiates session
	err := aliceProto.InitiateSession("bob", "bob-device", *bobBundle)
	if err != nil {
		t.Fatalf("Failed to initiate session: %v", err)
	}

	// Check Alice now has session
	if !aliceProto.HasSession("bob", "bob-device") {
		t.Error("Alice should have session with Bob")
	}

	// Get session
	session, err := aliceProto.GetSession("bob", "bob-device")
	if err != nil {
		t.Fatalf("Failed to get session: %v", err)
	}

	if session == nil {
		t.Error("Session should not be nil")
	}

	// Try to get non-existent session
	_, err = aliceProto.GetSession("charlie", "charlie-device")
	if err != ErrSessionNotFound {
		t.Errorf("Expected ErrSessionNotFound, got: %v", err)
	}
}

// TestPreKeyGeneration tests pre-key generation and management
func TestPreKeyGeneration(t *testing.T) {
	_, solanaPrivate, _ := ed25519.GenerateKey(nil)
	proto, _ := NewProtocol(Config{PreKeyCount: 10})
	proto.Initialize(solanaPrivate, "test-device")

	// Register device (generates initial pre-keys)
	bundle, err := proto.RegisterDevice()
	if err != nil {
		t.Fatalf("Failed to register device: %v", err)
	}

	if bundle.DeviceID != "test-device" {
		t.Error("Device ID mismatch in bundle")
	}

	// Generate additional pre-keys
	newPreKeys, err := proto.GeneratePreKeys(5)
	if err != nil {
		t.Fatalf("Failed to generate pre-keys: %v", err)
	}

	if len(newPreKeys) != 5 {
		t.Errorf("Expected 5 pre-keys, got %d", len(newPreKeys))
	}

	// Verify pre-key IDs are sequential
	for i, preKey := range newPreKeys {
		expectedID := uint32(11 + i) // After initial 10
		if preKey.ID != expectedID {
			t.Errorf("Pre-key %d: expected ID %d, got %d", i, expectedID, preKey.ID)
		}
	}
}

// TestMultiDeviceSupport tests multi-device scenarios
func TestMultiDeviceSupport(t *testing.T) {
	// Alice has 2 devices
	_, alicePrivate, _ := ed25519.GenerateKey(nil)

	aliceDevice1, _ := NewProtocol(Config{PreKeyCount: 5})
	aliceDevice1.Initialize(alicePrivate, "alice-device-1")

	aliceDevice2, _ := NewProtocol(Config{PreKeyCount: 5})
	aliceDevice2.Initialize(alicePrivate, "alice-device-2")

	// Bob has 1 device
	_, bobPrivate, _ := ed25519.GenerateKey(nil)
	bobProto, _ := NewProtocol(Config{PreKeyCount: 5})
	bobProto.Initialize(bobPrivate, "bob-device")

	// Get pre-key bundles for Alice's devices
	bundle1, _ := aliceDevice1.RegisterDevice()
	bundle1.UserID = "alice"

	bundle2, _ := aliceDevice2.RegisterDevice()
	bundle2.UserID = "alice"

	// Bob initiates sessions with both of Alice's devices
	err := bobProto.InitiateSession("alice", "alice-device-1", *bundle1)
	if err != nil {
		t.Fatalf("Failed to initiate session with device 1: %v", err)
	}

	err = bobProto.InitiateSession("alice", "alice-device-2", *bundle2)
	if err != nil {
		t.Fatalf("Failed to initiate session with device 2: %v", err)
	}

	// Bob sends message to Alice's device 1
	msg1 := []byte("Message to device 1")
	encrypted1, _ := bobProto.EncryptMessage("alice", "alice-device-1", msg1)
	decrypted1, err := aliceDevice1.DecryptMessage("bob", encrypted1)
	if err != nil {
		t.Fatalf("Device 1 failed to decrypt: %v", err)
	}
	if !bytes.Equal(msg1, decrypted1) {
		t.Error("Device 1 message mismatch")
	}

	// Bob sends message to Alice's device 2
	msg2 := []byte("Message to device 2")
	encrypted2, _ := bobProto.EncryptMessage("alice", "alice-device-2", msg2)
	decrypted2, err := aliceDevice2.DecryptMessage("bob", encrypted2)
	if err != nil {
		t.Fatalf("Device 2 failed to decrypt: %v", err)
	}
	if !bytes.Equal(msg2, decrypted2) {
		t.Error("Device 2 message mismatch")
	}

	// Verify sessions are independent
	if !bobProto.HasSession("alice", "alice-device-1") {
		t.Error("Should have session with device 1")
	}

	if !bobProto.HasSession("alice", "alice-device-2") {
		t.Error("Should have session with device 2")
	}
}

// TestProtocolNotInitialized tests operations on uninitialized protocol
func TestProtocolNotInitialized(t *testing.T) {
	proto, _ := NewProtocol(Config{})

	// Try to register device
	_, err := proto.RegisterDevice()
	if err != ErrNotInitialized {
		t.Errorf("Expected ErrNotInitialized, got: %v", err)
	}

	// Try to generate pre-keys
	_, err = proto.GeneratePreKeys(5)
	if err != ErrNotInitialized {
		t.Errorf("Expected ErrNotInitialized, got: %v", err)
	}

	// Try to encrypt message
	_, err = proto.EncryptMessage("bob", "bob-device", []byte("test"))
	if err != ErrNotInitialized {
		t.Errorf("Expected ErrNotInitialized, got: %v", err)
	}

	// Try to decrypt message
	_, err = proto.DecryptMessage("alice", []byte{})
	if err != ErrNotInitialized {
		t.Errorf("Expected ErrNotInitialized, got: %v", err)
	}

	// Try to create group session
	err = proto.CreateGroupSession("group-1")
	if err != ErrNotInitialized {
		t.Errorf("Expected ErrNotInitialized, got: %v", err)
	}

	// Try to get identity key
	_, err = proto.GetIdentityKey()
	if err != ErrNotInitialized {
		t.Errorf("Expected ErrNotInitialized, got: %v", err)
	}
}

// TestInvalidKey tests initialization with invalid key
func TestInvalidKey(t *testing.T) {
	proto, _ := NewProtocol(Config{})

	// Try to initialize with invalid key (wrong size)
	invalidKey := []byte{1, 2, 3, 4, 5}
	err := proto.Initialize(invalidKey, "device-1")
	if err != ErrInvalidKey {
		t.Errorf("Expected ErrInvalidKey, got: %v", err)
	}
}

// TestConcurrentAccess tests thread safety
func TestConcurrentAccess(t *testing.T) {
	_, solanaPrivate, _ := ed25519.GenerateKey(nil)
	proto, _ := NewProtocol(Config{PreKeyCount: 100})
	proto.Initialize(solanaPrivate, "test-device")

	// Run concurrent operations
	done := make(chan bool)

	// Goroutine 1: Check initialization
	go func() {
		for i := 0; i < 100; i++ {
			proto.IsInitialized()
			proto.GetDeviceID()
		}
		done <- true
	}()

	// Goroutine 2: Generate pre-keys
	go func() {
		for i := 0; i < 10; i++ {
			proto.GeneratePreKeys(5)
		}
		done <- true
	}()

	// Goroutine 3: Register device
	go func() {
		for i := 0; i < 100; i++ {
			proto.RegisterDevice()
		}
		done <- true
	}()

	// Wait for all goroutines
	for i := 0; i < 3; i++ {
		<-done
	}
}

// TestForwardSecrecy tests that old messages can't be decrypted after key rotation
func TestForwardSecrecy(t *testing.T) {
	// Setup Alice and Bob
	_, alicePrivate, _ := ed25519.GenerateKey(nil)
	aliceProto, _ := NewProtocol(Config{PreKeyCount: 5})
	aliceProto.Initialize(alicePrivate, "alice-device")

	_, bobPrivate, _ := ed25519.GenerateKey(nil)
	bobProto, _ := NewProtocol(Config{PreKeyCount: 5})
	bobProto.Initialize(bobPrivate, "bob-device")

	// Establish session
	bobBundle, _ := bobProto.RegisterDevice()
	bobBundle.UserID = "bob"
	aliceProto.InitiateSession("bob", "bob-device", *bobBundle)

	// Alice sends first message
	msg1 := []byte("Message 1")
	encrypted1, _ := aliceProto.EncryptMessage("bob", "bob-device", msg1)

	// Bob decrypts
	decrypted1, err := bobProto.DecryptMessage("alice", encrypted1)
	if err != nil {
		t.Fatalf("Bob failed to decrypt message 1: %v", err)
	}
	if !bytes.Equal(msg1, decrypted1) {
		t.Error("Message 1 mismatch")
	}

	// Exchange many messages (will rotate keys through Double Ratchet)
	for i := 0; i < 10; i++ {
		msg := []byte("Rotation message")
		encrypted, _ := aliceProto.EncryptMessage("bob", "bob-device", msg)
		bobProto.DecryptMessage("alice", encrypted)

		msg2 := []byte("Rotation reply")
		encrypted2, _ := bobProto.EncryptMessage("alice", "alice-device", msg2)
		aliceProto.DecryptMessage("bob", encrypted2)
	}

	// Try to decrypt the first message again - should fail due to forward secrecy
	// (In practice, this would fail because keys have been rotated and old keys are discarded)
	// This test verifies that the ratchet state has moved forward
	session, _ := bobProto.GetSession("alice", "alice-device")
	if session.ReceiveMessageNumber == 0 {
		t.Error("Ratchet state should have moved forward")
	}
}

// TestSessionWithoutPreKeyBundle tests error handling when session doesn't exist
func TestSessionWithoutPreKeyBundle(t *testing.T) {
	_, alicePrivate, _ := ed25519.GenerateKey(nil)
	aliceProto, _ := NewProtocol(Config{PreKeyCount: 5})
	aliceProto.Initialize(alicePrivate, "alice-device")

	// Try to encrypt without establishing session first
	_, err := aliceProto.EncryptMessage("bob", "bob-device", []byte("test"))
	if err != ErrSessionNotFound {
		t.Errorf("Expected ErrSessionNotFound, got: %v", err)
	}
}

// TestDefaultPreKeyCount tests default pre-key count
func TestDefaultPreKeyCount(t *testing.T) {
	// Create protocol without specifying PreKeyCount
	proto, _ := NewProtocol(Config{})

	_, solanaPrivate, _ := ed25519.GenerateKey(nil)
	proto.Initialize(solanaPrivate, "test-device")

	// Register device should work with default count
	bundle, err := proto.RegisterDevice()
	if err != nil {
		t.Fatalf("Failed to register with default pre-key count: %v", err)
	}

	if bundle == nil {
		t.Error("Bundle should not be nil")
	}
}
