# frozen_string_literal: true

require_relative "epicauth/version"
require_relative "epicauth/errors"
require_relative "epicauth/crypto"
require_relative "epicauth/hwid"
require_relative "epicauth/types"
require_relative "epicauth/options"
require_relative "epicauth/client"

module EpicAuth
  # Convenience constructor equivalent to EpicAuth::Client.new(...).
  def self.new(...)
    Client.new(...)
  end
end
