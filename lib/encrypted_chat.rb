# frozen_string_literal: true

require "openssl"
require "json"
require "securerandom"
require "base64"

# End-to-End Encrypted Chat
#
# Implement the classes below to build a cryptographic messaging system.
# DiffieHellman handles key exchange, AESCipher handles encryption,
# MessageSigner handles authentication, and SecureChannel ties them together.
#
# Hint: Start with DiffieHellman (mod_exp first), then AESCipher,
# then MessageSigner, and finally SecureChannel.

# Implements Diffie-Hellman key exchange from scratch.
# Uses modular exponentiation to derive a shared secret between two parties
# without transmitting the secret itself.
class DiffieHellman
  attr_reader :prime, :generator, :private_key, :public_key

  # Well-known 256-bit prime for testing (RFC 5114 inspired, but smaller for speed).
  # In production you'd use a 2048+ bit prime.
  DEFAULT_PRIME = 0xFFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74
  DEFAULT_GENERATOR = 2

  # Initialize with a prime and generator.
  # Generates a random private key and computes the public key.
  #
  # @param prime [Integer] a large prime number (default: DEFAULT_PRIME)
  # @param generator [Integer] a primitive root mod prime (default: 2)
  #
  # @example
  #   alice = DiffieHellman.new
  #   alice.public_key  #=> a large integer
  #   alice.private_key  #=> a large integer (kept secret)
  def initialize(prime: DEFAULT_PRIME, generator: DEFAULT_GENERATOR)
    raise NotImplementedError, "Implement DiffieHellman#initialize"
  end

  # Compute (base^exp) mod mod using fast modular exponentiation.
  # This is the core math operation for DH key exchange.
  # Must use the square-and-multiply algorithm (not Ruby's built-in ** then %).
  #
  # @param base [Integer]
  # @param exp [Integer]
  # @param mod [Integer]
  # @return [Integer]
  #
  # @example
  #   DiffieHellman.mod_exp(4, 13, 497)  #=> 445
  #   DiffieHellman.mod_exp(2, 10, 1000)  #=> 24
  def self.mod_exp(base, exp, mod)
    raise NotImplementedError, "Implement DiffieHellman.mod_exp"
  end

  # Compute the shared secret using the other party's public key.
  # shared_secret = (other_public_key ^ private_key) mod prime
  #
  # @param other_public_key [Integer] the other party's public key
  # @return [Integer] the shared secret
  #
  # @example
  #   alice = DiffieHellman.new
  #   bob = DiffieHellman.new
  #   alice.compute_shared_secret(bob.public_key) == bob.compute_shared_secret(alice.public_key)
  #   #=> true (both derive the same shared secret)
  def compute_shared_secret(other_public_key)
    raise NotImplementedError, "Implement DiffieHellman#compute_shared_secret"
  end

  # Derive a fixed-length encryption key from the shared secret using SHA-256.
  # This converts the arbitrary-length DH shared secret into a 32-byte key
  # suitable for AES-256.
  #
  # @param other_public_key [Integer] the other party's public key
  # @return [String] 32-byte binary string (SHA-256 digest of the shared secret)
  #
  # @example
  #   key = alice.derive_key(bob.public_key)
  #   key.bytesize  #=> 32
  def derive_key(other_public_key)
    raise NotImplementedError, "Implement DiffieHellman#derive_key"
  end
end

# Encrypts and decrypts messages using AES-256-GCM (authenticated encryption).
# GCM mode provides both confidentiality and integrity — if the ciphertext
# is tampered with, decryption will fail.
class AESCipher
  # Encrypt a plaintext message with AES-256-GCM.
  # Generates a random 12-byte IV (nonce) for each encryption.
  #
  # @param plaintext [String] the message to encrypt
  # @param key [String] 32-byte encryption key
  # @return [Hash] { iv:, ciphertext:, auth_tag: } all Base64-encoded strings
  #
  # @example
  #   result = AESCipher.encrypt("Hello!", key)
  #   result[:iv]         #=> Base64-encoded 12-byte IV
  #   result[:ciphertext] #=> Base64-encoded encrypted data
  #   result[:auth_tag]   #=> Base64-encoded 16-byte GCM auth tag
  def self.encrypt(plaintext, key)
    raise NotImplementedError, "Implement AESCipher.encrypt"
  end

  # Decrypt a ciphertext message with AES-256-GCM.
  # Verifies the auth tag — raises OpenSSL::Cipher::CipherError if tampered.
  #
  # @param ciphertext [String] Base64-encoded ciphertext
  # @param key [String] 32-byte encryption key
  # @param iv [String] Base64-encoded IV used during encryption
  # @param auth_tag [String] Base64-encoded GCM authentication tag
  # @return [String] the decrypted plaintext
  # @raise [OpenSSL::Cipher::CipherError] if the auth tag doesn't match (tampering detected)
  #
  # @example
  #   result = AESCipher.encrypt("Hello!", key)
  #   AESCipher.decrypt(result[:ciphertext], key, result[:iv], result[:auth_tag])
  #   #=> "Hello!"
  def self.decrypt(ciphertext, key, iv, auth_tag)
    raise NotImplementedError, "Implement AESCipher.decrypt"
  end
end

# Signs and verifies messages using HMAC-SHA256.
# HMAC ensures message integrity and authenticity — the receiver can verify
# that the message wasn't modified and came from someone with the shared key.
class MessageSigner
  # Generate an HMAC-SHA256 signature for a message.
  #
  # @param message [String] the message to sign
  # @param key [String] the shared secret key
  # @return [String] hex-encoded HMAC signature
  #
  # @example
  #   sig = MessageSigner.sign("Hello!", key)
  #   sig  #=> "a1b2c3..." (64-character hex string)
  def self.sign(message, key)
    raise NotImplementedError, "Implement MessageSigner.sign"
  end

  # Verify an HMAC-SHA256 signature for a message.
  # Uses constant-time comparison to prevent timing attacks.
  #
  # @param message [String] the message to verify
  # @param signature [String] hex-encoded HMAC signature to check
  # @param key [String] the shared secret key
  # @return [Boolean] true if the signature is valid
  #
  # @example
  #   sig = MessageSigner.sign("Hello!", key)
  #   MessageSigner.verify("Hello!", sig, key)   #=> true
  #   MessageSigner.verify("Tampered", sig, key)  #=> false
  def self.verify(message, signature, key)
    raise NotImplementedError, "Implement MessageSigner.verify"
  end
end

# Orchestrates DH key exchange, AES encryption, and HMAC signing
# into a complete end-to-end encrypted messaging channel.
class SecureChannel
  attr_reader :dh, :encryption_key, :signing_key

  # Initialize a secure channel with a DiffieHellman instance.
  # Keys are not yet established — call establish_keys first.
  #
  # @param dh [DiffieHellman] this party's DH instance (optional, creates new if nil)
  #
  # @example
  #   channel = SecureChannel.new
  #   channel.dh.public_key  #=> integer to send to the other party
  def initialize(dh: nil)
    raise NotImplementedError, "Implement SecureChannel#initialize"
  end

  # Establish encryption and signing keys from the other party's public key.
  # Derives two separate keys using HKDF-like approach:
  #   encryption_key = SHA-256("encrypt" + shared_secret_bytes)
  #   signing_key    = SHA-256("sign" + shared_secret_bytes)
  #
  # @param other_public_key [Integer] the other party's DH public key
  # @return [void]
  #
  # @example
  #   alice_channel = SecureChannel.new
  #   bob_channel = SecureChannel.new
  #   alice_channel.establish_keys(bob_channel.dh.public_key)
  #   bob_channel.establish_keys(alice_channel.dh.public_key)
  #   # Now both channels have the same encryption_key and signing_key
  def establish_keys(other_public_key)
    raise NotImplementedError, "Implement SecureChannel#establish_keys"
  end

  # Encrypt and sign a message for secure transmission.
  # Returns a JSON string containing the encrypted payload and HMAC signature.
  #
  # The signature covers the full encrypted payload (iv + ciphertext + auth_tag)
  # to prevent any tampering with the transmission.
  #
  # @param plaintext [String] the message to send
  # @return [String] JSON string with keys: iv, ciphertext, auth_tag, signature
  # @raise [RuntimeError] if keys haven't been established yet
  #
  # @example
  #   envelope = alice_channel.seal("Hello Bob!")
  #   parsed = JSON.parse(envelope)
  #   parsed.keys  #=> ["iv", "ciphertext", "auth_tag", "signature"]
  def seal(plaintext)
    raise NotImplementedError, "Implement SecureChannel#seal"
  end

  # Verify and decrypt a received message.
  # First verifies the HMAC signature, then decrypts the payload.
  #
  # @param envelope_json [String] JSON string from seal()
  # @return [String] the decrypted plaintext
  # @raise [RuntimeError] if keys haven't been established yet
  # @raise [RuntimeError] if HMAC signature verification fails
  # @raise [OpenSSL::Cipher::CipherError] if AES-GCM auth tag fails
  #
  # @example
  #   envelope = alice_channel.seal("Hello Bob!")
  #   bob_channel.open(envelope)  #=> "Hello Bob!"
  def open(envelope_json)
    raise NotImplementedError, "Implement SecureChannel#open"
  end
end
