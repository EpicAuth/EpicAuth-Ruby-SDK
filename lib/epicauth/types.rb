# frozen_string_literal: true

module EpicAuth
  module Types
    module_function

    # Coerces numbers, numeric strings, "N/A", or nil into an Integer.
    def flex_int(value)
      case value
      when Integer
        value
      when Float
        value.to_i
      when String
        str = value.strip
        return 0 if str.empty? || str.casecmp?("n/a") || str.casecmp?("null")

        Integer(str, 10)
      else
        0
      end
    rescue ArgumentError, TypeError
      begin
        Float(value.to_s.strip).to_i
      rescue ArgumentError, TypeError
        0
      end
    end

    # Coerces numbers, numeric strings, "N/A", or nil into a non-negative Integer.
    def flex_uint(value)
      int = flex_int(value)
      int.negative? ? 0 : int
    end

    def define_value_object(*members)
      if defined?(::Data) && ::Data.respond_to?(:define)
        ::Data.define(*members)
      else
        Struct.new(*members, keyword_init: true) do
          def initialize(**kwargs)
            super
            freeze
          end
        end
      end
    end
  end

  # Immutable snapshot of a single user subscription.
  Subscription = Types.define_value_object(:subscription, :key, :expiry, :timeleft, :level)

  # Immutable snapshot of an authenticated user's profile and subscriptions.
  UserData = Types.define_value_object(
    :username,
    :ip,
    :hwid,
    :expires,
    :createdate,
    :lastlogin,
    :subscription,
    :subscriptions
  )

  # Immutable snapshot of aggregate application statistics.
  AppData = Types.define_value_object(
    :num_users,
    :num_keys,
    :app_ver,
    :customer_panel,
    :online_users
  )

  # Immutable snapshot of a chat channel message.
  ChatMessage = Types.define_value_object(:author, :message, :timestamp)

  # Immutable snapshot of 2FA setup details returned by enable_2fa.
  TwoFactorData = Types.define_value_object(:secret_code, :qr_code)
end
