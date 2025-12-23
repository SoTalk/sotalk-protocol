package main

import (
	"crypto/ed25519"
	"fmt"
	"log"

	sotalk "github.com/yourusername/sotalk-protocol"
)

func main() {
	fmt.Println("=== SoTalk Protocol Example ===")

	// 1. Generate Solana keypairs for Alice and Bob
	alicePublic, alicePrivate, _ := ed25519.GenerateKey(nil)
	bobPublic, bobPrivate, _ := ed25519.GenerateKey(nil)

	fmt.Printf("Alice Solana Public Key: %x\n", alicePublic[:8])
	fmt.Printf("Bob Solana Public Key: %x\n", bobPublic[:8])
	fmt.Println()

	// 2. Initialize protocols for Alice and Bob
	aliceProtocol, err := sotalk.NewProtocol(sotalk.Config{
		DeviceID:    "alice-device-1",
		PreKeyCount: 10,
	})
	if err != nil {
		log.Fatal(err)
	}

	bobProtocol, err := sotalk.NewProtocol(sotalk.Config{
		DeviceID:    "bob-device-1",
		PreKeyCount: 10,
	})
	if err != nil {
		log.Fatal(err)
	}

	// 3. Initialize with Solana keys
	if err := aliceProtocol.Initialize(alicePrivate, "alice-device-1"); err != nil {
		log.Fatal(err)
	}

	if err := bobProtocol.Initialize(bobPrivate, "bob-device-1"); err != nil {
		log.Fatal(err)
	}

	fmt.Println("✓ Protocols initialized")

	// 4. Register devices and get pre-key bundles
	aliceBundle, err := aliceProtocol.RegisterDevice()
	if err != nil {
		log.Fatal(err)
	}
	aliceBundle.UserID = "alice"

	bobBundle, err := bobProtocol.RegisterDevice()
	if err != nil {
		log.Fatal(err)
	}
	bobBundle.UserID = "bob"

	fmt.Println("✓ Devices registered")
	fmt.Println()

	// 5. Alice initiates session with Bob
	if err := aliceProtocol.InitiateSession("bob", "bob-device-1", *bobBundle); err != nil {
		log.Fatal(err)
	}

	fmt.Println("✓ Alice initiated session with Bob")

	// 6. Alice encrypts message to Bob
	plaintext1 := []byte("Hello Bob! This is a secure message from Alice.")
	encrypted1, err := aliceProtocol.EncryptMessage("bob", "bob-device-1", plaintext1)
	if err != nil {
		log.Fatal(err)
	}

	fmt.Printf("✓ Alice encrypted message (%d bytes)\n", len(encrypted1))

	// 7. Bob decrypts message from Alice
	decrypted1, err := bobProtocol.DecryptMessage("alice", encrypted1)
	if err != nil {
		log.Fatal(err)
	}

	fmt.Printf("✓ Bob decrypted: \"%s\"\n", string(decrypted1))
	fmt.Println()

	// 8. Bob initiates session with Alice and replies
	if err := bobProtocol.InitiateSession("alice", "alice-device-1", *aliceBundle); err != nil {
		log.Fatal(err)
	}

	plaintext2 := []byte("Hi Alice! Got your message securely!")
	encrypted2, err := bobProtocol.EncryptMessage("alice", "alice-device-1", plaintext2)
	if err != nil {
		log.Fatal(err)
	}

	fmt.Printf("✓ Bob encrypted reply (%d bytes)\n", len(encrypted2))

	// 9. Alice decrypts Bob's reply
	decrypted2, err := aliceProtocol.DecryptMessage("bob", encrypted2)
	if err != nil {
		log.Fatal(err)
	}

	fmt.Printf("✓ Alice decrypted: \"%s\"\n", string(decrypted2))
	fmt.Println()

	// 10. Test multiple messages (Double Ratchet in action)
	fmt.Println("=== Testing Double Ratchet ===")

	messages := []string{
		"Message 1: Testing forward secrecy",
		"Message 2: Each message uses different keys",
		"Message 3: Previous keys are deleted",
		"Message 4: This provides forward secrecy!",
	}

	for i, msg := range messages {
		encrypted, err := aliceProtocol.EncryptMessage("bob", "bob-device-1", []byte(msg))
		if err != nil {
			log.Fatal(err)
		}

		decrypted, err := bobProtocol.DecryptMessage("alice", encrypted)
		if err != nil {
			log.Fatal(err)
		}

		fmt.Printf("  %d. %s ✓\n", i+1, string(decrypted))
	}

	fmt.Println()

	// 11. Group messaging example
	fmt.Println("=== Testing Group Messaging ===")

	// Create Charlie
	charliePublic, charliePrivate, _ := ed25519.GenerateKey(nil)
	fmt.Printf("Charlie Solana Public Key: %x\n", charliePublic[:8])

	charlieProtocol, err := sotalk.NewProtocol(sotalk.Config{
		DeviceID: "charlie-device-1",
	})
	if err != nil {
		log.Fatal(err)
	}

	if err := charlieProtocol.Initialize(charliePrivate, "charlie-device-1"); err != nil {
		log.Fatal(err)
	}

	charlieBundle, err := charlieProtocol.RegisterDevice()
	if err != nil {
		log.Fatal(err)
	}
	charlieBundle.UserID = "charlie"

	// Alice creates group and adds members
	groupID := "group-123"
	if err := aliceProtocol.CreateGroupSession(groupID); err != nil {
		log.Fatal(err)
	}

	fmt.Printf("✓ Alice created group: %s\n", groupID)

	// Bob and Charlie join group (they need to establish 1-to-1 sessions with Alice first)
	if err := bobProtocol.CreateGroupSession(groupID); err != nil {
		log.Fatal(err)
	}

	if err := charlieProtocol.InitiateSession("alice", "alice-device-1", *aliceBundle); err != nil {
		log.Fatal(err)
	}

	if err := charlieProtocol.CreateGroupSession(groupID); err != nil {
		log.Fatal(err)
	}

	// Alice distributes her sender key to Bob
	distKeyBob, err := aliceProtocol.DistributeSenderKey(groupID, "bob", "bob-device-1")
	if err != nil {
		log.Fatal(err)
	}

	if err := bobProtocol.ProcessSenderKeyDistribution("alice", distKeyBob); err != nil {
		log.Fatal(err)
	}

	// Alice distributes her sender key to Charlie
	distKeyCharlie, err := aliceProtocol.DistributeSenderKey(groupID, "charlie", "charlie-device-1")
	if err != nil {
		log.Fatal(err)
	}

	if err := charlieProtocol.ProcessSenderKeyDistribution("alice", distKeyCharlie); err != nil {
		log.Fatal(err)
	}

	fmt.Println("✓ Sender keys distributed")

	// Alice sends group message
	groupMsg := []byte("Hello everyone! This is a group message from Alice.")
	encryptedGroup, err := aliceProtocol.EncryptGroupMessage(groupID, groupMsg)
	if err != nil {
		log.Fatal(err)
	}

	fmt.Printf("✓ Alice sent group message (%d bytes)\n", len(encryptedGroup))

	// Bob decrypts
	decryptedBob, err := bobProtocol.DecryptGroupMessage(groupID, "alice-device-1", encryptedGroup)
	if err != nil {
		log.Fatal(err)
	}

	fmt.Printf("✓ Bob received: \"%s\"\n", string(decryptedBob))

	// Charlie decrypts
	decryptedCharlie, err := charlieProtocol.DecryptGroupMessage(groupID, "alice-device-1", encryptedGroup)
	if err != nil {
		log.Fatal(err)
	}

	fmt.Printf("✓ Charlie received: \"%s\"\n", string(decryptedCharlie))

	fmt.Println()
	fmt.Println("=== All tests passed! ===")
}
