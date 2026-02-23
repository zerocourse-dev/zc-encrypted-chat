# frozen_string_literal: true

require "spec_helper"

RSpec.describe DiffieHellman do
  describe ".mod_exp" do
    it "computes small modular exponentiation correctly" do
      expect(DiffieHellman.mod_exp(4, 13, 497)).to eq(445)
    end

    it "computes 2^10 mod 1000" do
      expect(DiffieHellman.mod_exp(2, 10, 1000)).to eq(24)
    end

    it "handles exponent of 0" do
      expect(DiffieHellman.mod_exp(5, 0, 7)).to eq(1)
    end

    it "handles exponent of 1" do
      expect(DiffieHellman.mod_exp(5, 1, 7)).to eq(5)
    end

    it "handles large numbers efficiently" do
      # This should complete in under 1 second with square-and-multiply
      result = DiffieHellman.mod_exp(2, 2**20, DiffieHellman::DEFAULT_PRIME)
      expect(result).to be_a(Integer)
      expect(result).to be > 0
      expect(result).to be < DiffieHellman::DEFAULT_PRIME
    end
  end

  describe "#initialize" do
    it "generates a private key and public key" do
      dh = DiffieHellman.new
      expect(dh.private_key).to be_a(Integer)
      expect(dh.public_key).to be_a(Integer)
      expect(dh.private_key).to be > 1
      expect(dh.public_key).to be > 1
    end

    it "stores prime and generator" do
      dh = DiffieHellman.new
      expect(dh.prime).to eq(DiffieHellman::DEFAULT_PRIME)
      expect(dh.generator).to eq(2)
    end

    it "accepts custom prime and generator" do
      dh = DiffieHellman.new(prime: 23, generator: 5)
      expect(dh.prime).to eq(23)
      expect(dh.generator).to eq(5)
      expect(dh.public_key).to be < 23
    end

    it "generates different keys each time" do
      dh1 = DiffieHellman.new
      dh2 = DiffieHellman.new
      # Probabilistically, two random keys should differ
      expect(dh1.private_key).not_to eq(dh2.private_key)
    end
  end

  describe "#compute_shared_secret" do
    it "both parties derive the same shared secret" do
      alice = DiffieHellman.new
      bob = DiffieHellman.new(prime: alice.prime, generator: alice.generator)

      alice_secret = alice.compute_shared_secret(bob.public_key)
      bob_secret = bob.compute_shared_secret(alice.public_key)

      expect(alice_secret).to eq(bob_secret)
    end

    it "returns an integer" do
      alice = DiffieHellman.new
      bob = DiffieHellman.new(prime: alice.prime, generator: alice.generator)

      secret = alice.compute_shared_secret(bob.public_key)
      expect(secret).to be_a(Integer)
      expect(secret).to be > 0
    end

    it "works with small primes" do
      alice = DiffieHellman.new(prime: 23, generator: 5)
      bob = DiffieHellman.new(prime: 23, generator: 5)

      expect(alice.compute_shared_secret(bob.public_key))
        .to eq(bob.compute_shared_secret(alice.public_key))
    end
  end

  describe "#derive_key" do
    it "returns a 32-byte binary string" do
      alice = DiffieHellman.new
      bob = DiffieHellman.new(prime: alice.prime, generator: alice.generator)

      key = alice.derive_key(bob.public_key)
      expect(key.bytesize).to eq(32)
    end

    it "both parties derive the same key" do
      alice = DiffieHellman.new
      bob = DiffieHellman.new(prime: alice.prime, generator: alice.generator)

      alice_key = alice.derive_key(bob.public_key)
      bob_key = bob.derive_key(alice.public_key)

      expect(alice_key).to eq(bob_key)
    end

    it "different key pairs produce different derived keys" do
      alice = DiffieHellman.new
      bob = DiffieHellman.new(prime: alice.prime, generator: alice.generator)
      charlie = DiffieHellman.new(prime: alice.prime, generator: alice.generator)

      key_ab = alice.derive_key(bob.public_key)
      key_ac = alice.derive_key(charlie.public_key)

      expect(key_ab).not_to eq(key_ac)
    end
  end
end

RSpec.describe AESCipher do
  let(:key) { OpenSSL::Digest::SHA256.digest("test-key-material") }

  describe ".encrypt" do
    it "returns a hash with iv, ciphertext, and auth_tag" do
      result = AESCipher.encrypt("Hello!", key)
      expect(result).to be_a(Hash)
      expect(result).to have_key(:iv)
      expect(result).to have_key(:ciphertext)
      expect(result).to have_key(:auth_tag)
    end

    it "returns Base64-encoded strings" do
      result = AESCipher.encrypt("Hello!", key)
      # Base64 decode should succeed without error
      expect { Base64.decode64(result[:iv]) }.not_to raise_error
      expect { Base64.decode64(result[:ciphertext]) }.not_to raise_error
      expect { Base64.decode64(result[:auth_tag]) }.not_to raise_error
    end

    it "produces different ciphertext each time (random IV)" do
      r1 = AESCipher.encrypt("Hello!", key)
      r2 = AESCipher.encrypt("Hello!", key)
      expect(r1[:ciphertext]).not_to eq(r2[:ciphertext])
    end

    it "ciphertext differs from plaintext" do
      result = AESCipher.encrypt("Hello!", key)
      decoded = Base64.decode64(result[:ciphertext])
      expect(decoded).not_to eq("Hello!")
    end
  end

  describe ".decrypt" do
    it "round-trips: encrypt then decrypt returns original" do
      result = AESCipher.encrypt("Hello, World!", key)
      plaintext = AESCipher.decrypt(result[:ciphertext], key, result[:iv], result[:auth_tag])
      expect(plaintext).to eq("Hello, World!")
    end

    it "decrypts UTF-8 messages" do
      msg = "Encrypted: \u{1F512} lock emoji"
      result = AESCipher.encrypt(msg, key)
      plaintext = AESCipher.decrypt(result[:ciphertext], key, result[:iv], result[:auth_tag])
      expect(plaintext).to eq(msg)
    end

    it "decrypts empty string" do
      result = AESCipher.encrypt("", key)
      plaintext = AESCipher.decrypt(result[:ciphertext], key, result[:iv], result[:auth_tag])
      expect(plaintext).to eq("")
    end

    it "raises error when ciphertext is tampered with" do
      result = AESCipher.encrypt("Secret", key)
      tampered = Base64.strict_encode64("tampered-data-here")
      expect {
        AESCipher.decrypt(tampered, key, result[:iv], result[:auth_tag])
      }.to raise_error(OpenSSL::Cipher::CipherError)
    end

    it "raises error with wrong key" do
      result = AESCipher.encrypt("Secret", key)
      wrong_key = OpenSSL::Digest::SHA256.digest("wrong-key")
      expect {
        AESCipher.decrypt(result[:ciphertext], wrong_key, result[:iv], result[:auth_tag])
      }.to raise_error(OpenSSL::Cipher::CipherError)
    end
  end
end

RSpec.describe MessageSigner do
  let(:key) { "shared-secret-key" }

  describe ".sign" do
    it "returns a hex string" do
      sig = MessageSigner.sign("Hello!", key)
      expect(sig).to match(/\A[0-9a-f]+\z/)
    end

    it "returns a 64-character hex string (SHA-256)" do
      sig = MessageSigner.sign("Hello!", key)
      expect(sig.length).to eq(64)
    end

    it "same message and key produce same signature" do
      sig1 = MessageSigner.sign("Hello!", key)
      sig2 = MessageSigner.sign("Hello!", key)
      expect(sig1).to eq(sig2)
    end

    it "different messages produce different signatures" do
      sig1 = MessageSigner.sign("Hello!", key)
      sig2 = MessageSigner.sign("Goodbye!", key)
      expect(sig1).not_to eq(sig2)
    end

    it "different keys produce different signatures" do
      sig1 = MessageSigner.sign("Hello!", "key-1")
      sig2 = MessageSigner.sign("Hello!", "key-2")
      expect(sig1).not_to eq(sig2)
    end
  end

  describe ".verify" do
    it "returns true for valid signature" do
      sig = MessageSigner.sign("Hello!", key)
      expect(MessageSigner.verify("Hello!", sig, key)).to be true
    end

    it "returns false for tampered message" do
      sig = MessageSigner.sign("Hello!", key)
      expect(MessageSigner.verify("Tampered!", sig, key)).to be false
    end

    it "returns false for wrong key" do
      sig = MessageSigner.sign("Hello!", key)
      expect(MessageSigner.verify("Hello!", sig, "wrong-key")).to be false
    end

    it "returns false for forged signature" do
      expect(MessageSigner.verify("Hello!", "a" * 64, key)).to be false
    end
  end
end

RSpec.describe SecureChannel do
  describe "#initialize" do
    it "creates a DH instance" do
      channel = SecureChannel.new
      expect(channel.dh).to be_a(DiffieHellman)
    end

    it "accepts a custom DH instance" do
      dh = DiffieHellman.new(prime: 23, generator: 5)
      channel = SecureChannel.new(dh: dh)
      expect(channel.dh).to eq(dh)
    end

    it "has nil keys before establishing" do
      channel = SecureChannel.new
      expect(channel.encryption_key).to be_nil
      expect(channel.signing_key).to be_nil
    end
  end

  describe "#establish_keys" do
    it "sets encryption_key and signing_key" do
      alice = SecureChannel.new
      bob = SecureChannel.new

      alice.establish_keys(bob.dh.public_key)
      expect(alice.encryption_key).not_to be_nil
      expect(alice.signing_key).not_to be_nil
    end

    it "both parties derive the same keys" do
      alice = SecureChannel.new
      bob = SecureChannel.new

      alice.establish_keys(bob.dh.public_key)
      bob.establish_keys(alice.dh.public_key)

      expect(alice.encryption_key).to eq(bob.encryption_key)
      expect(alice.signing_key).to eq(bob.signing_key)
    end

    it "encryption_key and signing_key are different from each other" do
      alice = SecureChannel.new
      bob = SecureChannel.new

      alice.establish_keys(bob.dh.public_key)
      expect(alice.encryption_key).not_to eq(alice.signing_key)
    end
  end

  describe "#seal" do
    let(:alice) { SecureChannel.new }
    let(:bob) { SecureChannel.new }

    before do
      alice.establish_keys(bob.dh.public_key)
      bob.establish_keys(alice.dh.public_key)
    end

    it "returns a JSON string" do
      envelope = alice.seal("Hello Bob!")
      parsed = JSON.parse(envelope)
      expect(parsed).to be_a(Hash)
    end

    it "JSON contains iv, ciphertext, auth_tag, and signature" do
      envelope = alice.seal("Hello Bob!")
      parsed = JSON.parse(envelope)
      expect(parsed.keys.sort).to eq(%w[auth_tag ciphertext iv signature])
    end

    it "raises error if keys not established" do
      channel = SecureChannel.new
      expect { channel.seal("Hello!") }.to raise_error(RuntimeError)
    end
  end

  describe "#open" do
    let(:alice) { SecureChannel.new }
    let(:bob) { SecureChannel.new }

    before do
      alice.establish_keys(bob.dh.public_key)
      bob.establish_keys(alice.dh.public_key)
    end

    it "decrypts messages from the other party" do
      envelope = alice.seal("Hello Bob!")
      plaintext = bob.open(envelope)
      expect(plaintext).to eq("Hello Bob!")
    end

    it "works in both directions" do
      envelope = bob.seal("Hi Alice!")
      plaintext = alice.open(envelope)
      expect(plaintext).to eq("Hi Alice!")
    end

    it "handles multi-line messages" do
      msg = "Line 1\nLine 2\nLine 3"
      envelope = alice.seal(msg)
      expect(bob.open(envelope)).to eq(msg)
    end

    it "raises error if HMAC signature is tampered" do
      envelope = alice.seal("Secret message")
      parsed = JSON.parse(envelope)
      parsed["signature"] = "a" * 64
      tampered = JSON.generate(parsed)
      expect { bob.open(tampered) }.to raise_error(RuntimeError, /signature/i)
    end

    it "raises error if keys not established" do
      channel = SecureChannel.new
      expect { channel.open("{}") }.to raise_error(RuntimeError)
    end

    it "third party cannot decrypt without shared secret" do
      envelope = alice.seal("Private message")
      eve = SecureChannel.new
      charlie = SecureChannel.new
      eve.establish_keys(charlie.dh.public_key)
      # Eve has different keys, should fail
      expect { eve.open(envelope) }.to raise_error(StandardError)
    end
  end
end
