# SoTalk Protocol

**End-to-End Encryption Protocol for Solana-Based Messaging**

SoTalk Protocol is a custom cryptographic protocol designed for secure messaging on the Solana blockchain. It combines proven cryptographic techniques with Solana's native Ed25519 signatures to provide maximum security and authenticity.

## Features

- 🔐 **Double Ratchet Algorithm** - Forward secrecy and break-in recovery (Signal Protocol compatible)
- 🔑 **X3DH Key Exchange** - Extended Triple Diffie-Hellman using Solana keypairs
- 👥 **Sender-Keys Protocol** - Efficient group encryption (N members = 1 encryption)
- 📱 **Multi-Device Support** - Seamless synchronization across devices
- ☁️ **Client-Side Encryption** - Keys never leave user devices
- ✍️ **Solana Signatures** - Every message cryptographically signed and verifiable
- 🔄 **Out-of-Order Handling** - Robust message delivery with skipped key caching
- 🛡️ **Replay Protection** - Message counters prevent replay attacks

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    SoTalk Protocol Stack                     │
├─────────────────────────────────────────────────────────────┤
│  Layer 4: Application (Message Encryption/Decryption)       │
├─────────────────────────────────────────────────────────────┤
│  Layer 3: Sender-Keys (Group Chat Encryption)               │
├─────────────────────────────────────────────────────────────┤
│  Layer 2: Double Ratchet (Session Management)               │
├─────────────────────────────────────────────────────────────┤
│  Layer 1: X3DH (Key Exchange using Solana keys)             │
├─────────────────────────────────────────────────────────────┤
│  Layer 0: Cryptographic Primitives (Ed25519, X25519, AES)   │
└─────────────────────────────────────────────────────────────┘
```

## Installation

```bash
go get github.com/yourusername/sotalk-protocol
```

## Quick Start

```go
package main

import (
    "fmt"
    sotalk "github.com/yourusername/sotalk-protocol"
)

func main() {
    // Initialize protocol with Solana private key
    protocol, err := sotalk.NewProtocol(sotalk.Config{
        DeviceID: "my-device-1",
    })
    if err != nil {
        panic(err)
    }

    // Initialize with Solana keypair (Ed25519)
    solanaPrivateKey := []byte{/* your 64-byte Solana private key */}
    err = protocol.Initialize(solanaPrivateKey, "device-id")
    if err != nil {
        panic(err)
    }

    // Register device and generate pre-keys
    preKeyBundle, err := protocol.RegisterDevice()
    if err != nil {
        panic(err)
    }

    fmt.Printf("Device registered with %d pre-keys\n", len(preKeyBundle.OneTimePreKeys))

    // Encrypt a message
    plaintext := []byte("Hello, Solana!")
    encrypted, err := protocol.EncryptMessage("recipient-user-id", plaintext)
    if err != nil {
        panic(err)
    }

    // Decrypt a message
    decrypted, err := protocol.DecryptMessage("sender-user-id", encrypted)
    if err != nil {
        panic(err)
    }

    fmt.Printf("Decrypted: %s\n", string(decrypted))
}
```

## Cryptographic Primitives

### Key Conversion
- **Ed25519 → X25519**: Convert Solana signing keys to encryption keys
- Preserves the security properties of Ed25519 while enabling ECDH

### Key Derivation
- **HKDF-SHA256**: RFC 5869 compliant key derivation
- Separate chains for sending and receiving
- Automatic key rotation with each message

### Encryption
- **AES-256-GCM**: Authenticated encryption with associated data
- 96-bit nonces (never reused)
- 128-bit authentication tags

### Key Exchange
- **X25519**: Elliptic curve Diffie-Hellman
- Ephemeral keys for forward secrecy
- One-time pre-keys for break-in recovery

## Protocol Components

### 1. X3DH (Extended Triple Diffie-Hellman)

Establishes initial shared secret between two parties:

```
DH1 = DH(IK_A, SPK_B)      # Identity to Signed Pre-Key
DH2 = DH(EK_A, IK_B)       # Ephemeral to Identity
DH3 = DH(EK_A, SPK_B)      # Ephemeral to Signed Pre-Key
DH4 = DH(EK_A, OPK_B)      # Ephemeral to One-Time Pre-Key

SK = KDF(DH1 || DH2 || DH3 || DH4)
```

### 2. Double Ratchet

Provides forward secrecy and break-in recovery:

- **Symmetric-key ratchet**: HKDF-based key derivation chain
- **DH ratchet**: X25519 key exchange with each message round-trip
- **Out-of-order handling**: Cached skipped message keys

### 3. Sender-Keys Protocol

Efficient group encryption:

- **One encryption per message**: Regardless of group size
- **Sender chain**: Each member maintains their own chain
- **Distribution**: Sender keys distributed via 1-to-1 encrypted messages

## Security Properties

- ✅ **Forward Secrecy**: Compromised keys don't reveal past messages
- ✅ **Break-in Recovery**: New DH exchange restores security after compromise
- ✅ **Message Authentication**: Solana signatures verify sender identity
- ✅ **Replay Protection**: Message counters prevent replay attacks
- ✅ **Out-of-Order Delivery**: Messages can arrive in any order
- ✅ **Deniability**: No long-term proof of message authorship (cryptographic)
- ✅ **Confidentiality**: Only intended recipients can decrypt

## API Documentation

See [API Documentation](docs/API.md) for detailed API reference.

## Protocol Specification

See [Protocol Specification](docs/PROTOCOL.md) for detailed protocol specification.

## Testing

```bash
# Run all tests
go test ./...

# Run with coverage
go test -cover ./...

# Run benchmarks
go test -bench=. ./...
```

## Examples

See [examples/](examples/) directory for:
- Basic 1-to-1 messaging
- Group messaging
- Multi-device synchronization
- Key backup and recovery

## Contributing

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) first.

## Security

This is cryptographic software. While we follow best practices and established protocols, use at your own risk in production environments.

For security concerns, please email: security@yourdomain.com

## License

MIT License - See [LICENSE](LICENSE) for details.

## Acknowledgments

- **Signal Protocol**: Inspiration for Double Ratchet and X3DH
- **Solana**: For the Ed25519 cryptographic foundation
- **libsignal**: Protocol design reference

## Roadmap

- [x] Core cryptographic primitives
- [x] X3DH key exchange
- [x] Double Ratchet algorithm
- [x] Sender-Keys for groups
- [x] Multi-device support
- [ ] Post-quantum cryptography (future)
- [ ] Formal verification (future)
- [ ] Hardware security module support (future)

---

Built with 🔐 for the Solana ecosystem
