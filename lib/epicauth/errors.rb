# frozen_string_literal: true

module EpicAuth
  # Base error class for all EpicAuth SDK exceptions.
  class Error < StandardError; end

  # Raised when required client configuration fields are missing or invalid.
  class InvalidConfigError < Error; end

  # Raised when the server responds with "EpicAuth_Invalid".
  class InvalidApplicationError < Error
    def initialize(message = "This application does not exist")
      super
    end
  end

  # Raised when a session-bound method is called before Client#init.
  class NotInitializedError < Error
    def initialize(message = "Client is not initialized; call #init first")
      super
    end
  end

  # Raised when Client#init is called on an already-initialized client.
  class AlreadyInitializedError < Error
    def initialize(message = "Client is already initialized")
      super
    end
  end

  # Base class for Ed25519 signature and anti-replay verification failures.
  class SignatureError < Error; end

  # Raised when a non-exempt API response omits required Ed25519 signature headers.
  class MissingSignatureHeadersError < SignatureError
    def initialize(message = "Missing signature or timestamp in response headers")
      super
    end
  end

  # Raised when the server timestamp differs from local UTC time by more than 25 seconds.
  class ClockDesyncError < SignatureError
    attr_reader :clock_diff

    def initialize(clock_diff:, message: nil)
      @clock_diff = clock_diff
      super(message || "Time difference is too large (#{clock_diff}s); sync your system clock")
    end
  end

  # Raised when Ed25519 signature verification fails.
  class SignatureVerificationError < SignatureError
    def initialize(message = "Signature verification failed")
      super
    end
  end

  # Raised when an authentication response lacks user subscription data.
  class MissingSubscriptionsError < Error
    def initialize(message = "Missing or invalid user subscriptions")
      super
    end
  end

  # Raised when the client's HWID or IP is blacklisted.
  class BlacklistedError < Error
    def initialize(message = "Client is blacklisted")
      super
    end
  end

  # Raised when the application version is outdated.
  class OutdatedVersionError < Error
    attr_reader :download_url

    def initialize(download_url: nil, message: nil)
      @download_url = download_url
      default_msg = if download_url && !download_url.empty?
                      "Application is outdated; download update at: #{download_url}"
                    else
                      "Application version is outdated"
                    end
      super(message || default_msg)
    end
  end

  # Raised for general EpicAuth API errors or non-2xx HTTP responses.
  class APIError < Error
    attr_reader :status_code

    def initialize(message = "EpicAuth API error", status_code: nil)
      @status_code = status_code
      super(message)
    end
  end

  # Raised when an HTTP transport or JSON decoding failure occurs.
  class NetworkError < Error; end
end
