# frozen_string_literal: true

require "digest"
require "openssl"

module EpicAuth
  # Official EpicAuth API v1.3 endpoint.
  DEFAULT_BASE_URL = "https://epicauth.cc/api/1.3/"

  # Official EpicAuth Ed25519 public key (hex-encoded).
  DEFAULT_PUBLIC_KEY = "95b38710f40927b16528a073b87d942e03bd4578d49963a19ebae177945f89ac"

  # Maximum allowed difference (in seconds) between server timestamp and local UTC time.
  MAX_CLOCK_DRIFT_SECONDS = 25

  module Crypto
    ED25519_PUBLIC_KEY_SIZE = 32
    ED25519_SIGNATURE_SIZE = 64
    ED25519_SPKI_PREFIX = ["302a300506032b6570032100"].pack("H*").freeze

    module_function

    def sha256_hex(data)
      Digest::SHA256.hexdigest(data.to_s)
    end

    def decode_hex(hex_str, label:)
      str = hex_str.to_s.strip
      if str.empty? || str.length.odd? || !/\A[0-9a-fA-F]+\z/.match?(str)
        raise SignatureVerificationError, "Failed to decode #{label} hex"
      end

      [str].pack("H*")
    end

    def build_ed25519_public_key(pub_bytes)
      if OpenSSL::PKey.respond_to?(:new_raw_public_key)
        OpenSSL::PKey.new_raw_public_key("ED25519", pub_bytes)
      else
        OpenSSL::PKey.read(ED25519_SPKI_PREFIX + pub_bytes)
      end
    rescue OpenSSL::PKey::PKeyError => e
      raise SignatureVerificationError, "Invalid Ed25519 public key: #{e.message}"
    end

    def verify_signature(public_key_hex:, signature_hex:, message:)
      pub_bytes = decode_hex(public_key_hex, label: "public key")
      unless pub_bytes.bytesize == ED25519_PUBLIC_KEY_SIZE
        raise SignatureVerificationError,
              "Invalid public key length: got #{pub_bytes.bytesize}, want #{ED25519_PUBLIC_KEY_SIZE}"
      end

      sig_bytes = decode_hex(signature_hex, label: "signature")
      unless sig_bytes.bytesize == ED25519_SIGNATURE_SIZE
        raise SignatureVerificationError,
              "Invalid signature length: got #{sig_bytes.bytesize}, want #{ED25519_SIGNATURE_SIZE}"
      end

      pkey = build_ed25519_public_key(pub_bytes)
      pkey.verify(nil, sig_bytes, message)
    rescue OpenSSL::PKey::PKeyError => e
      raise SignatureVerificationError, "Ed25519 verification error: #{e.message}"
    end
  end
end
