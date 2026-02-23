# End-to-End Encrypted Chat

A ZeroCourse project for Course 12.2: Cryptography (Week 5-7).

## What You'll Build

Implement a cryptographic messaging system with Diffie-Hellman key exchange, AES-256-GCM encryption, and HMAC-SHA256 message signing. Two parties can establish a shared secret over an insecure channel, then exchange encrypted, authenticated messages.

| Class | Description |
|-------|-------------|
| `DiffieHellman` | Key exchange using modular exponentiation (from scratch) |
| `AESCipher` | AES-256-GCM encryption/decryption via OpenSSL |
| `MessageSigner` | HMAC-SHA256 message signing and verification |
| `SecureChannel` | Orchestrates DH + AES + HMAC for end-to-end encrypted messaging |

## Getting Started

1. Install dependencies:
   ```bash
   bundle install
   ```

2. Run the tests (they will all fail initially):
   ```bash
   bundle exec rspec
   ```

3. Open `lib/encrypted_chat.rb` and implement each class.

4. Run the tests again to check your progress.

## Tips

- Start with `DiffieHellman.mod_exp` — it's the foundation for everything else. Use the square-and-multiply algorithm.
- `DiffieHellman#initialize` needs `mod_exp` to compute the public key: `generator^private_key mod prime`.
- `AESCipher` uses Ruby's `OpenSSL::Cipher` — look up `aes-256-gcm` mode. Remember to Base64-encode outputs.
- `MessageSigner` uses `OpenSSL::HMAC` — one line each for sign and verify.
- For `MessageSigner.verify`, use `OpenSSL.secure_compare` (constant-time comparison) to prevent timing attacks.
- `SecureChannel` ties everything together — implement it last.
- The `establish_keys` method derives TWO keys from the shared secret (one for encryption, one for signing).

## Running Tests

```bash
bundle exec rspec                          # Run all tests
bundle exec rspec --format doc             # Verbose output
bundle exec rspec spec/ -e "DiffieHellman" # Run only DH tests
```
