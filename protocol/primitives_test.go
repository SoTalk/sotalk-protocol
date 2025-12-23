package protocol

import (
	"bytes"
	"crypto/ed25519"
	"testing"
)

func TestGenerateX25519KeyPair(t *testing.T) {
	priv, pub, err := GenerateX25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateX25519KeyPair failed: %v", err)
	}

	// Check key sizes
	if len(priv) != 32 {
		t.Errorf("Private key size = %d, want 32", len(priv))
	}
	if len(pub) != 32 {
		t.Errorf("Public key size = %d, want 32", len(pub))
	}

	// Check key is not all zeros
	if isZeroKey(priv) {
		t.Error("Private key is all zeros")
	}
	if isZeroKey(pub) {
		t.Error("Public key is all zeros")
	}
}

func TestDH(t *testing.T) {
	// Generate two key pairs
	priv1, pub1, err := GenerateX25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateX25519KeyPair failed: %v", err)
	}

	priv2, pub2, err := GenerateX25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateX25519KeyPair failed: %v", err)
	}

	// Compute shared secrets
	secret1, err := DH(priv1, pub2)
	if err != nil {
		t.Fatalf("DH failed: %v", err)
	}

	secret2, err := DH(priv2, pub1)
	if err != nil {
		t.Fatalf("DH failed: %v", err)
	}

	// Shared secrets should match
	if !bytes.Equal(secret1[:], secret2[:]) {
		t.Error("Shared secrets don't match")
	}

	// Shared secret should not be all zeros
	if isZeroKey(secret1) {
		t.Error("Shared secret is all zeros")
	}
}

func TestEd25519ToX25519Conversion(t *testing.T) {
	// Generate Ed25519 keypair
	publicKey, privateKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}

	// Convert to X25519
	x25519Pub, err := Ed25519PublicKeyToX25519(publicKey)
	if err != nil {
		t.Fatalf("Ed25519PublicKeyToX25519 failed: %v", err)
	}

	x25519Priv, err := Ed25519PrivateKeyToX25519(privateKey)
	if err != nil {
		t.Fatalf("Ed25519PrivateKeyToX25519 failed: %v", err)
	}

	// Keys should not be all zeros
	if isZeroKey(x25519Pub) {
		t.Error("Converted public key is all zeros")
	}
	if isZeroKey(x25519Priv) {
		t.Error("Converted private key is all zeros")
	}

	// Keys should have correct clamping
	if x25519Priv[0]&7 != 0 {
		t.Error("Private key not properly clamped (low bits)")
	}
	if x25519Priv[31]&128 != 0 {
		t.Error("Private key not properly clamped (high bit)")
	}
	if x25519Priv[31]&64 == 0 {
		t.Error("Private key not properly clamped (second high bit)")
	}
}

func TestKDF(t *testing.T) {
	input := []byte("test input key material")

	// Derive key
	output, err := KDF(input)
	if err != nil {
		t.Fatalf("KDF failed: %v", err)
	}

	// Check size
	if len(output) != 32 {
		t.Errorf("Output size = %d, want 32", len(output))
	}

	// Output should not be all zeros
	if isZeroKey(output) {
		t.Error("KDF output is all zeros")
	}

	// Same input should produce same output
	output2, err := KDF(input)
	if err != nil {
		t.Fatalf("KDF failed: %v", err)
	}
	if !bytes.Equal(output[:], output2[:]) {
		t.Error("KDF not deterministic")
	}

	// Different input should produce different output
	output3, err := KDF([]byte("different input"))
	if err != nil {
		t.Fatalf("KDF failed: %v", err)
	}
	if bytes.Equal(output[:], output3[:]) {
		t.Error("KDF produced same output for different inputs")
	}
}

func TestDeriveKeys(t *testing.T) {
	ikm := []byte("input key material")
	salt := []byte("salt")
	info := "application context"

	// Derive 64 bytes
	output, err := DeriveKeys(ikm, salt, info, 64)
	if err != nil {
		t.Fatalf("DeriveKeys failed: %v", err)
	}

	if len(output) != 64 {
		t.Errorf("Output size = %d, want 64", len(output))
	}

	// Test with nil salt
	output2, err := DeriveKeys(ikm, nil, info, 64)
	if err != nil {
		t.Fatalf("DeriveKeys with nil salt failed: %v", err)
	}

	// Should produce different output with nil salt
	if bytes.Equal(output, output2) {
		t.Error("Salt had no effect on output")
	}

	// Test empty IKM
	_, err = DeriveKeys([]byte{}, salt, info, 32)
	if err == nil {
		t.Error("DeriveKeys should fail with empty IKM")
	}
}

func TestEncryptDecrypt(t *testing.T) {
	// Generate key
	key, err := RandomBytes(32)
	if err != nil {
		t.Fatalf("RandomBytes failed: %v", err)
	}
	var key32 [32]byte
	copy(key32[:], key)

	plaintext := []byte("Hello, SoTalk Protocol!")
	aad := []byte("additional data")

	// Encrypt
	ciphertext, err := Encrypt(key32, plaintext, aad)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}

	// Ciphertext should be longer than plaintext (nonce + ciphertext + tag)
	if len(ciphertext) <= len(plaintext) {
		t.Error("Ciphertext should be longer than plaintext")
	}

	// Decrypt
	decrypted, err := Decrypt(key32, ciphertext, aad)
	if err != nil {
		t.Fatalf("Decrypt failed: %v", err)
	}

	// Check decrypted matches plaintext
	if !bytes.Equal(decrypted, plaintext) {
		t.Error("Decrypted plaintext doesn't match original")
	}

	// Decryption with wrong AAD should fail
	_, err = Decrypt(key32, ciphertext, []byte("wrong aad"))
	if err == nil {
		t.Error("Decrypt should fail with wrong AAD")
	}

	// Decryption with wrong key should fail
	wrongKey := [32]byte{}
	copy(wrongKey[:], []byte("wrong key 32 bytes long!!!!!!!!"))
	_, err = Decrypt(wrongKey, ciphertext, aad)
	if err == nil {
		t.Error("Decrypt should fail with wrong key")
	}

	// Decryption with corrupted ciphertext should fail
	corruptedCiphertext := make([]byte, len(ciphertext))
	copy(corruptedCiphertext, ciphertext)
	corruptedCiphertext[len(corruptedCiphertext)-1] ^= 1
	_, err = Decrypt(key32, corruptedCiphertext, aad)
	if err == nil {
		t.Error("Decrypt should fail with corrupted ciphertext")
	}
}

func TestEncryptDecryptEmptyPlaintext(t *testing.T) {
	key, _ := RandomBytes(32)
	var key32 [32]byte
	copy(key32[:], key)

	plaintext := []byte{}
	aad := []byte("aad")

	ciphertext, err := Encrypt(key32, plaintext, aad)
	if err != nil {
		t.Fatalf("Encrypt empty plaintext failed: %v", err)
	}

	decrypted, err := Decrypt(key32, ciphertext, aad)
	if err != nil {
		t.Fatalf("Decrypt empty plaintext failed: %v", err)
	}

	if !bytes.Equal(decrypted, plaintext) {
		t.Error("Decrypted empty plaintext doesn't match")
	}
}

func TestConstantTimeCompare(t *testing.T) {
	a := []byte("test")
	b := []byte("test")
	c := []byte("different")

	if !ConstantTimeCompare(a, b) {
		t.Error("Equal slices should compare equal")
	}

	if ConstantTimeCompare(a, c) {
		t.Error("Different slices should compare not equal")
	}

	if ConstantTimeCompare(a, []byte("test2")) {
		t.Error("Different length slices should compare not equal")
	}
}

func TestZeroBytes(t *testing.T) {
	data := []byte{1, 2, 3, 4, 5}
	ZeroBytes(data)

	for i, b := range data {
		if b != 0 {
			t.Errorf("Byte %d not zeroed: %d", i, b)
		}
	}
}

func TestZeroKey(t *testing.T) {
	key := [32]byte{1, 2, 3, 4, 5}
	ZeroKey(&key)

	for i, b := range key {
		if b != 0 {
			t.Errorf("Key byte %d not zeroed: %d", i, b)
		}
	}
}

func TestRandomBytes(t *testing.T) {
	// Generate random bytes
	b1, err := RandomBytes(32)
	if err != nil {
		t.Fatalf("RandomBytes failed: %v", err)
	}

	b2, err := RandomBytes(32)
	if err != nil {
		t.Fatalf("RandomBytes failed: %v", err)
	}

	// Should generate correct length
	if len(b1) != 32 {
		t.Errorf("RandomBytes length = %d, want 32", len(b1))
	}

	// Should generate different values
	if bytes.Equal(b1, b2) {
		t.Error("RandomBytes generated same values twice")
	}

	// Should not be all zeros
	allZeros := true
	for _, b := range b1 {
		if b != 0 {
			allZeros = false
			break
		}
	}
	if allZeros {
		t.Error("RandomBytes generated all zeros")
	}
}

func TestConcatKDF(t *testing.T) {
	input1 := []byte("first")
	input2 := []byte("second")

	output1 := ConcatKDF(input1, input2)
	output2 := ConcatKDF(input1, input2)

	// Should be deterministic
	if !bytes.Equal(output1[:], output2[:]) {
		t.Error("ConcatKDF not deterministic")
	}

	// Different inputs should produce different outputs
	output3 := ConcatKDF(input2, input1)
	if bytes.Equal(output1[:], output3[:]) {
		t.Error("ConcatKDF produced same output for different input order")
	}
}

// Benchmarks
func BenchmarkDH(b *testing.B) {
	priv1, pub1, _ := GenerateX25519KeyPair()
	priv2, pub2, _ := GenerateX25519KeyPair()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		DH(priv1, pub2)
		DH(priv2, pub1)
	}
}

func BenchmarkEncrypt(b *testing.B) {
	key := [32]byte{}
	plaintext := make([]byte, 1024)
	aad := []byte("aad")

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Encrypt(key, plaintext, aad)
	}
}

func BenchmarkDecrypt(b *testing.B) {
	key := [32]byte{}
	plaintext := make([]byte, 1024)
	aad := []byte("aad")
	ciphertext, _ := Encrypt(key, plaintext, aad)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Decrypt(key, ciphertext, aad)
	}
}

func BenchmarkKDF(b *testing.B) {
	input := []byte("input key material")

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		KDF(input)
	}
}
