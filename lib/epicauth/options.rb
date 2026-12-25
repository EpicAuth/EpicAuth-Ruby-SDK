# frozen_string_literal: true

require "uri"

module EpicAuth
  # Validated configuration options for constructing an EpicAuth::Client.
  class Options
    DEFAULT_TIMEOUT = 15
    DEFAULT_OPEN_TIMEOUT = 10

    attr_accessor :name, :ownerid, :version, :hash_to_check, :base_url,
                  :token_path, :public_key, :timeout, :open_timeout,
                  :http_client, :clock

    def initialize(
      name: nil,
      ownerid: nil,
      version: nil,
      hash_to_check: nil,
      base_url: DEFAULT_BASE_URL,
      token_path: nil,
      public_key: DEFAULT_PUBLIC_KEY,
      timeout: DEFAULT_TIMEOUT,
      open_timeout: DEFAULT_OPEN_TIMEOUT,
      http_client: nil,
      clock: nil
    )
      @name = name
      @ownerid = ownerid
      @version = version
      @hash_to_check = hash_to_check
      @base_url = base_url
      @token_path = token_path
      @public_key = public_key
      @timeout = timeout
      @open_timeout = open_timeout
      @http_client = http_client
      @clock = clock

      yield self if block_given?
      validate!
    end

    def validate!
      @name = require_present!(@name, "name")
      @ownerid = require_present!(@ownerid, "ownerid")
      @version = require_present!(@version, "version")

      @hash_to_check = normalize_optional(@hash_to_check)
      @token_path = normalize_optional(@token_path)

      @base_url = normalize_optional(@base_url) || DEFAULT_BASE_URL
      validate_uri!(@base_url)

      @public_key = normalize_optional(@public_key) || DEFAULT_PUBLIC_KEY

      @timeout = validate_positive_number!(@timeout, "timeout", DEFAULT_TIMEOUT)
      @open_timeout = validate_positive_number!(@open_timeout, "open_timeout", DEFAULT_OPEN_TIMEOUT)
      @clock ||= -> { Time.now.utc }

      self
    end

    private

    def require_present!(value, field)
      str = value.to_s.strip
      raise InvalidConfigError, "#{field} is required" if str.empty?

      str
    end

    def normalize_optional(value)
      return nil if value.nil?

      str = value.to_s.strip
      str.empty? ? nil : str
    end

    def validate_uri!(url)
      uri = URI.parse(url)
      unless uri.is_a?(URI::HTTP) && !uri.host.nil? && !uri.host.empty?
        raise InvalidConfigError, "invalid base_url #{url.inspect}: must be an http(s) URL"
      end
    rescue URI::InvalidURIError => e
      raise InvalidConfigError, "invalid base_url #{url.inspect}: #{e.message}"
    end

    def validate_positive_number!(value, field, default)
      return default if value.nil?

      unless value.is_a?(Numeric) && value.positive?
        raise InvalidConfigError, "#{field} must be a positive number"
      end

      value
    end
  end
end
