package message

import (
	"bytes"
	"testing"

	"github.com/yourusername/sotalk-protocol/protocol"
)

// TestSerializeDeserializeEncryptedMessage tests message serialization
func TestSerializeDeserializeEncryptedMessage(t *testing.T) {
	// Create sample message
	originalMsg := &EncryptedMessage{
		Version:         1,
		SenderDeviceID:  "alice-device-1",
		ReceiverDevice:  "bob-device-1",
		Counter:         42,
		PreviousCounter: 41,
		RatchetKey:      [32]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32},
		EphemeralKey:    [32]byte{32, 31, 30, 29, 28, 27, 26, 25, 24, 23, 22, 21, 20, 19, 18, 17, 16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1},
		Ciphertext:      []byte("This is encrypted content"),
		Signature:       make([]byte, 64),
	}

	// Fill signature with test data
	for i := range originalMsg.Signature {
		originalMsg.Signature[i] = byte(i)
	}

	// Serialize
	serialized, err := SerializeEncryptedMessage(originalMsg)
	if err != nil {
		t.Fatalf("Serialization failed: %v", err)
	}

	if len(serialized) == 0 {
		t.Fatal("Serialization produced empty data")
	}

	// Deserialize
	deserializedMsg, err := DeserializeEncryptedMessage(serialized)
	if err != nil {
		t.Fatalf("Deserialization failed: %v", err)
	}

	// Verify all fields match
	if deserializedMsg.Version != originalMsg.Version {
		t.Errorf("Version mismatch: expected %d, got %d", originalMsg.Version, deserializedMsg.Version)
	}

	if deserializedMsg.SenderDeviceID != originalMsg.SenderDeviceID {
		t.Errorf("SenderDeviceID mismatch: expected %s, got %s", originalMsg.SenderDeviceID, deserializedMsg.SenderDeviceID)
	}

	if deserializedMsg.ReceiverDevice != originalMsg.ReceiverDevice {
		t.Errorf("ReceiverDevice mismatch: expected %s, got %s", originalMsg.ReceiverDevice, deserializedMsg.ReceiverDevice)
	}

	if deserializedMsg.Counter != originalMsg.Counter {
		t.Errorf("Counter mismatch: expected %d, got %d", originalMsg.Counter, deserializedMsg.Counter)
	}

	if deserializedMsg.PreviousCounter != originalMsg.PreviousCounter {
		t.Errorf("PreviousCounter mismatch: expected %d, got %d", originalMsg.PreviousCounter, deserializedMsg.PreviousCounter)
	}

	if deserializedMsg.RatchetKey != originalMsg.RatchetKey {
		t.Error("RatchetKey mismatch")
	}

	if deserializedMsg.EphemeralKey != originalMsg.EphemeralKey {
		t.Error("EphemeralKey mismatch")
	}

	if !bytes.Equal(deserializedMsg.Ciphertext, originalMsg.Ciphertext) {
		t.Error("Ciphertext mismatch")
	}

	if !bytes.Equal(deserializedMsg.Signature, originalMsg.Signature) {
		t.Error("Signature mismatch")
	}
}

// TestSerializeDeserializeGroupEncryptedMessage tests group message serialization
func TestSerializeDeserializeGroupEncryptedMessage(t *testing.T) {
	// Create sample group message
	originalMsg := &GroupEncryptedMessage{
		GroupID:    "group-123",
		SenderID:   "alice",
		ChainID:    "group-123:alice:chain",
		Iteration:  10,
		Ciphertext: []byte("Encrypted group message content"),
		Signature:  make([]byte, 64),
	}

	// Fill signature with test data
	for i := range originalMsg.Signature {
		originalMsg.Signature[i] = byte(i)
	}

	// Serialize
	serialized, err := SerializeGroupEncryptedMessage(originalMsg)
	if err != nil {
		t.Fatalf("Serialization failed: %v", err)
	}

	if len(serialized) == 0 {
		t.Fatal("Serialization produced empty data")
	}

	// Deserialize
	deserializedMsg, err := DeserializeGroupEncryptedMessage(serialized)
	if err != nil {
		t.Fatalf("Deserialization failed: %v", err)
	}

	// Verify all fields match
	if deserializedMsg.GroupID != originalMsg.GroupID {
		t.Errorf("GroupID mismatch: expected %s, got %s", originalMsg.GroupID, deserializedMsg.GroupID)
	}

	if deserializedMsg.SenderID != originalMsg.SenderID {
		t.Errorf("SenderID mismatch: expected %s, got %s", originalMsg.SenderID, deserializedMsg.SenderID)
	}

	if deserializedMsg.ChainID != originalMsg.ChainID {
		t.Errorf("ChainID mismatch: expected %s, got %s", originalMsg.ChainID, deserializedMsg.ChainID)
	}

	if deserializedMsg.Iteration != originalMsg.Iteration {
		t.Errorf("Iteration mismatch: expected %d, got %d", originalMsg.Iteration, deserializedMsg.Iteration)
	}

	if !bytes.Equal(deserializedMsg.Ciphertext, originalMsg.Ciphertext) {
		t.Error("Ciphertext mismatch")
	}

	if !bytes.Equal(deserializedMsg.Signature, originalMsg.Signature) {
		t.Error("Signature mismatch")
	}
}

// TestDeserializeInvalidData tests deserialization error handling
func TestDeserializeInvalidData(t *testing.T) {
	// Test with empty data
	_, err := DeserializeEncryptedMessage([]byte{})
	if err == nil {
		t.Error("Should fail to deserialize empty data")
	}

	// Test with truncated data
	truncated := []byte{1, 2, 3, 4, 5}
	_, err = DeserializeEncryptedMessage(truncated)
	if err == nil {
		t.Error("Should fail to deserialize truncated data")
	}

	// Test with unsupported version
	invalidVersion := make([]byte, MinMessageSize+10)
	invalidVersion[0] = 99 // Unsupported version
	_, err = DeserializeEncryptedMessage(invalidVersion)
	if err != ErrUnsupportedVersion {
		t.Errorf("Expected ErrUnsupportedVersion, got: %v", err)
	}
}

// TestSerializeEmptyDeviceIDs tests serialization with empty device IDs
func TestSerializeEmptyDeviceIDs(t *testing.T) {
	msg := &EncryptedMessage{
		Version:         1,
		SenderDeviceID:  "",
		ReceiverDevice:  "",
		Counter:         0,
		PreviousCounter: 0,
		RatchetKey:      [32]byte{},
		EphemeralKey:    [32]byte{},
		Ciphertext:      []byte("test"),
		Signature:       []byte{},
	}

	serialized, err := SerializeEncryptedMessage(msg)
	if err != nil {
		t.Fatalf("Serialization failed: %v", err)
	}

	deserialized, err := DeserializeEncryptedMessage(serialized)
	if err != nil {
		t.Fatalf("Deserialization failed: %v", err)
	}

	if deserialized.SenderDeviceID != "" {
		t.Error("SenderDeviceID should be empty")
	}

	if deserialized.ReceiverDevice != "" {
		t.Error("ReceiverDevice should be empty")
	}
}

// TestSerializeLargeMessage tests serialization of large messages
func TestSerializeLargeMessage(t *testing.T) {
	// Create message with large ciphertext (10 MB)
	largeCiphertext := make([]byte, 10*1024*1024)
	for i := range largeCiphertext {
		largeCiphertext[i] = byte(i % 256)
	}

	msg := &EncryptedMessage{
		Version:         1,
		SenderDeviceID:  "alice-device",
		ReceiverDevice:  "bob-device",
		Counter:         1,
		PreviousCounter: 0,
		RatchetKey:      [32]byte{1},
		EphemeralKey:    [32]byte{2},
		Ciphertext:      largeCiphertext,
		Signature:       make([]byte, 64),
	}

	// Serialize
	serialized, err := SerializeEncryptedMessage(msg)
	if err != nil {
		t.Fatalf("Serialization of large message failed: %v", err)
	}

	// Deserialize
	deserialized, err := DeserializeEncryptedMessage(serialized)
	if err != nil {
		t.Fatalf("Deserialization of large message failed: %v", err)
	}

	// Verify ciphertext matches
	if !bytes.Equal(deserialized.Ciphertext, largeCiphertext) {
		t.Error("Large ciphertext mismatch")
	}
}

// TestSerializationDeterminism tests that serialization is deterministic
func TestSerializationDeterminism(t *testing.T) {
	msg := &EncryptedMessage{
		Version:         1,
		SenderDeviceID:  "alice-device",
		ReceiverDevice:  "bob-device",
		Counter:         42,
		PreviousCounter: 41,
		RatchetKey:      [32]byte{1, 2, 3},
		EphemeralKey:    [32]byte{4, 5, 6},
		Ciphertext:      []byte("test"),
		Signature:       []byte{7, 8, 9},
	}

	// Serialize twice
	serialized1, _ := SerializeEncryptedMessage(msg)
	serialized2, _ := SerializeEncryptedMessage(msg)

	// Should be identical
	if !bytes.Equal(serialized1, serialized2) {
		t.Error("Serialization should be deterministic")
	}
}

// TestCalculateMessageSize tests message size calculation
func TestCalculateMessageSize(t *testing.T) {
	senderIDLen := 12      // "alice-device" (12 chars)
	receiverIDLen := 10    // "bob-device" (10 chars)
	ciphertextLen := 100
	signatureLen := 64

	calculatedSize := CalculateMessageSize(senderIDLen, receiverIDLen, ciphertextLen, signatureLen)

	// Create actual message
	msg := &EncryptedMessage{
		Version:         1,
		SenderDeviceID:  "alice-device",
		ReceiverDevice:  "bob-device",
		Counter:         1,
		PreviousCounter: 0,
		RatchetKey:      [32]byte{},
		EphemeralKey:    [32]byte{},
		Ciphertext:      make([]byte, ciphertextLen),
		Signature:       make([]byte, signatureLen),
	}

	serialized, _ := SerializeEncryptedMessage(msg)
	actualSize := len(serialized)

	if calculatedSize != actualSize {
		t.Errorf("Size mismatch: calculated %d, actual %d", calculatedSize, actualSize)
	}
}

// TestRoundTripIntegration tests full encryption + serialization + deserialization + decryption
func TestRoundTripIntegration(t *testing.T) {
	// Setup sessions
	sharedSecret := [32]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32}
	alicePrivate, alicePublic, _ := protocol.GenerateX25519KeyPair()
	bobPrivate, bobPublic, _ := protocol.GenerateX25519KeyPair()

	aliceSession, _ := protocol.InitializeRatchetSession(sharedSecret, bobPublic, true)
	aliceSession.DHSelf = protocol.IdentityKeyPair{PublicKey: alicePublic, PrivateKey: alicePrivate}

	bobSession, _ := protocol.InitializeRatchetSession(sharedSecret, alicePublic, false)
	bobSession.DHSelf = protocol.IdentityKeyPair{PublicKey: bobPublic, PrivateKey: bobPrivate}

	// Encrypt message
	plaintext := []byte("Round trip test message")
	encrypted, _ := protocol.RatchetEncrypt(aliceSession, plaintext, []byte("aad"))

	// Convert protocol message to local type for serialization
	localMsg := &EncryptedMessage{
		Version:         encrypted.Version,
		SenderDeviceID:  encrypted.SenderDeviceID,
		ReceiverDevice:  encrypted.ReceiverDevice,
		EphemeralKey:    encrypted.EphemeralKey,
		Counter:         encrypted.Counter,
		PreviousCounter: encrypted.PreviousCounter,
		Ciphertext:      encrypted.Ciphertext,
		RatchetKey:      encrypted.RatchetKey,
		Signature:       encrypted.Signature,
	}

	// Serialize
	serialized, err := SerializeEncryptedMessage(localMsg)
	if err != nil {
		t.Fatalf("Serialization failed: %v", err)
	}

	// Deserialize
	deserialized, err := DeserializeEncryptedMessage(serialized)
	if err != nil {
		t.Fatalf("Deserialization failed: %v", err)
	}

	// Convert back to protocol message
	protocolMsg := &protocol.EncryptedMessage{
		Version:         deserialized.Version,
		SenderDeviceID:  deserialized.SenderDeviceID,
		ReceiverDevice:  deserialized.ReceiverDevice,
		EphemeralKey:    deserialized.EphemeralKey,
		Counter:         deserialized.Counter,
		PreviousCounter: deserialized.PreviousCounter,
		Ciphertext:      deserialized.Ciphertext,
		RatchetKey:      deserialized.RatchetKey,
		Signature:       deserialized.Signature,
	}

	// Decrypt
	decrypted, err := protocol.RatchetDecrypt(bobSession, protocolMsg, []byte("aad"))
	if err != nil {
		t.Fatalf("Decryption failed: %v", err)
	}

	// Verify
	if !bytes.Equal(plaintext, decrypted) {
		t.Errorf("Round trip failed: expected %s, got %s", plaintext, decrypted)
	}
}

// TestGroupMessageRoundTrip tests group message serialization round trip
func TestGroupMessageRoundTrip(t *testing.T) {
	groupMsg := &GroupEncryptedMessage{
		GroupID:    "test-group",
		SenderID:   "alice",
		ChainID:    "test-group:alice:chain",
		Iteration:  5,
		Ciphertext: []byte("test ciphertext"),
		Signature:  make([]byte, 64),
	}

	// Serialize
	serialized, err := SerializeGroupEncryptedMessage(groupMsg)
	if err != nil {
		t.Fatalf("Serialization failed: %v", err)
	}

	// Deserialize
	deserialized, err := DeserializeGroupEncryptedMessage(serialized)
	if err != nil {
		t.Fatalf("Deserialization failed: %v", err)
	}

	// Verify
	if deserialized.GroupID != groupMsg.GroupID ||
		deserialized.SenderID != groupMsg.SenderID ||
		deserialized.ChainID != groupMsg.ChainID ||
		deserialized.Iteration != groupMsg.Iteration {
		t.Error("Group message round trip failed")
	}
}
