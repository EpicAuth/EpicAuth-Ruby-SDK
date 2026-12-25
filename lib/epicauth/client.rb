# frozen_string_literal: true

require "json"
require "monitor"
require "net/http"
require "uri"

module EpicAuth
  # Stateful, thread-safe client for the EpicAuth API v1.3.
  #
  # Create one Client per EpicAuth application, call #init once at startup,
  # and reuse that same instance across threads for all subsequent calls.
  # Internal session state (including the server-issued session ID) is private
  # and synchronized behind internal Monitors.
  class Client
    SIGNATURE_EXEMPT_TYPES = %w[file log 2faenable 2fadisable].freeze

    attr_reader :name, :ownerid, :version, :base_url

    # Explicit **kwargs keeps optional leading `options` separated from keyword args on Ruby 3.1-3.3.
    # rubocop:disable Style/ArgumentsForwarding
    def initialize(options = nil, **kwargs, &)
      opts = if options.is_a?(Options)
               options.validate!
             elsif options.nil?
               Options.new(**kwargs, &)
             else
               raise InvalidConfigError, "expected EpicAuth::Options or keyword arguments"
             end
      # rubocop:enable Style/ArgumentsForwarding

      @name = opts.name.dup.freeze
      @ownerid = opts.ownerid.dup.freeze
      @version = opts.version.dup.freeze
      @hash_to_check = opts.hash_to_check&.dup&.freeze
      @base_url = opts.base_url.dup.freeze
      @token_path = opts.token_path&.dup&.freeze
      @public_key = opts.public_key.dup.freeze
      @timeout = opts.timeout
      @open_timeout = opts.open_timeout
      @http_client = opts.http_client
      @clock = opts.clock

      @state_lock = Monitor.new
      @lifecycle_lock = Monitor.new
      @session_id = nil
      @initialized = false
      @user_data = nil
      @app_data = nil
    end

    # Redacted representation that never exposes session IDs or sensitive tokens.
    def inspect
      init_flag, auth_flag = @state_lock.synchronize { [@initialized, !@user_data.nil?] }
      "#<#{self.class.name} name=#{@name.inspect} ownerid=#{@ownerid.inspect} " \
        "version=#{@version.inspect} base_url=#{@base_url.inspect} " \
        "initialized=#{init_flag} authenticated=#{auth_flag}>"
    end
    alias to_s inspect

    # Returns the hardware identifier (HWID) for the current machine.
    def hwid
      HWID.current
    end
    alias get_hwid hwid

    # Reports whether #init has succeeded and an active session is held.
    def initialized?
      @state_lock.synchronize { @initialized && !@session_id.nil? && !@session_id.empty? }
    end

    # Reports whether a user is currently authenticated on this client.
    def authenticated?
      @state_lock.synchronize { !@user_data.nil? }
    end

    # Raises NotInitializedError unless the client has an active initialized session.
    def check_init!
      raise NotInitializedError unless initialized?

      true
    end

    # Returns an immutable snapshot of the authenticated user's metadata, or nil.
    def user_data
      @state_lock.synchronize { @user_data }
    end

    # Returns an immutable snapshot of cached application statistics, or nil.
    def app_data
      @state_lock.synchronize { @app_data }
    end

    # Establishes the EpicAuth session for this client.
    # Must be called once before invoking session-bound methods.
    def init
      @lifecycle_lock.synchronize do
        raise AlreadyInitializedError if initialized?

        params = {
          "type" => "init",
          "ownerid" => @ownerid,
          "version" => @version,
          "name" => @name
        }

        params["hash"] = @hash_to_check if @hash_to_check

        if @token_path
          token = read_token_file!(@token_path)
          params["token"] = token
          params["thash"] = Crypto.sha256_hex(token)
        end

        resp = perform_request("init", params)

        if resp["message"] == "invalidver"
          raise OutdatedVersionError.new(download_url: resp["download"])
        end

        unless response_success?(resp)
          raise APIError, non_empty(resp["message"], "init failed")
        end

        sid = extract_session_id(resp)
        raise APIError, "server response missing sessionid" if sid.empty?

        raw_app = extract_app_info(resp)
        built_app = raw_app ? build_app_data(raw_app) : nil

        @state_lock.synchronize do
          @session_id = sid.freeze
          @initialized = true
          @app_data = built_app if built_app
        end

        self
      end
    end

    # Authenticates the current machine using a license key on the active session.
    def license(key:, code: nil, hwid: nil)
      extra = {
        "key" => key.to_s,
        "hwid" => resolve_hwid(hwid)
      }
      extra["code"] = code.to_s unless empty_str?(code)

      resp = session_request("license", extra)
      unless response_success?(resp)
        raise APIError, non_empty(resp["message"], "license verification failed")
      end

      load_user_data!(resp["info"])
    end

    # Authenticates an existing user with username and password on the active session.
    def login(username:, password:, code: nil, hwid: nil)
      extra = {
        "username" => username.to_s,
        "pass" => password.to_s,
        "hwid" => resolve_hwid(hwid)
      }
      extra["code"] = code.to_s unless empty_str?(code)

      resp = session_request("login", extra)
      unless response_success?(resp)
        raise APIError, non_empty(resp["message"], "login failed")
      end

      load_user_data!(resp["info"])
    end

    # Creates a new user account with a license key on the active session.
    def register(username:, password:, key:, hwid: nil)
      extra = {
        "username" => username.to_s,
        "pass" => password.to_s,
        "key" => key.to_s,
        "hwid" => resolve_hwid(hwid)
      }

      resp = session_request("register", extra)
      unless response_success?(resp)
        raise APIError, non_empty(resp["message"], "registration failed")
      end

      load_user_data!(resp["info"])
    end

    # Applies an unused license key to extend an existing user's subscription.
    def upgrade(username:, key:)
      extra = {
        "username" => username.to_s,
        "key" => key.to_s
      }

      resp = session_request("upgrade", extra)
      unless response_success?(resp)
        raise APIError, non_empty(resp["message"], "upgrade failed")
      end

      non_empty(resp["message"], "Restart the application to apply the changes.")
    end

    # Verifies that the current session is still active on the EpicAuth server.
    def check
      resp = session_request("check")
      unless response_success?(resp)
        raise APIError, non_empty(resp["message"], "check failed")
      end

      true
    end

    # Checks whether the current machine's HWID or IP is blacklisted.
    # Returns false when clean; raises BlacklistedError when blacklisted.
    def check_blacklist(hwid: nil)
      extra = { "hwid" => resolve_hwid(hwid) }
      resp = session_request("checkblacklist", extra)

      # In EpicAuth backend:
      # - Blacklisted: success = true, message = "Client is blacklisted"
      # - Clean:       success = false, message = "Client is not blacklisted"
      if response_success?(resp)
        raise BlacklistedError, non_empty(resp["message"], "Client is blacklisted")
      end

      false
    end

    # Retrieves a global server-side variable defined in the EpicAuth dashboard.
    def var(name)
      resp = session_request("var", { "varid" => name.to_s })
      unless response_success?(resp)
        raise APIError, non_empty(resp["message"], "var error")
      end

      resp["message"].to_s
    end

    # Retrieves a user-scoped variable for the authenticated user.
    def get_var(name)
      resp = session_request("getvar", { "var" => name.to_s })
      unless response_success?(resp)
        raise APIError, non_empty(resp["message"], "getvar error")
      end

      resp["response"].to_s
    end

    # Creates or updates a user-scoped variable for the authenticated user.
    def set_var(name, value)
      resp = session_request("setvar", { "varid" => name.to_s, "data" => value.to_s })
      unless response_success?(resp)
        raise APIError, non_empty(resp["message"], "setvar error")
      end

      true
    end

    # Bans the currently authenticated user on the active session.
    def ban
      resp = session_request("ban")
      unless response_success?(resp)
        raise APIError, non_empty(resp["message"], "ban error")
      end

      true
    end

    # Downloads a protected binary file by ID from EpicAuth storage.
    def file(file_id)
      resp = session_request("file", { "fileid" => file_id.to_s })
      unless response_success?(resp)
        raise APIError, non_empty(resp["message"], "file error")
      end

      resp["contents"].to_s.b
    end

    # Executes a server-configured webhook on the active session.
    def webhook(id:, param: "", body: nil, content_type: nil)
      extra = {
        "webid" => id.to_s,
        "params" => param.to_s
      }
      extra["body"] = body.to_s unless empty_str?(body)
      extra["conttype"] = content_type.to_s unless empty_str?(content_type)

      resp = session_request("webhook", extra)
      unless response_success?(resp)
        raise APIError, non_empty(resp["message"], "webhook error")
      end

      non_empty(resp["response"], resp["message"].to_s)
    end

    # Sends an audit log message to EpicAuth (or its configured webhook).
    def log(message)
      extra = {
        "message" => message.to_s,
        "pcuser" => HWID.current_username
      }
      session_request("log", extra)
      true
    end

    # Fetches the current number of online users, if reported by the server.
    # Returns an Integer or nil when the server omits an online count.
    def fetch_online
      resp = session_request("fetchOnline")
      return nil unless response_success?(resp)

      users = resp["users"]
      case users
      when Integer
        users >= 0 ? users : nil
      when String
        str = users.strip
        return nil unless /\A\d+\z/.match?(str)

        str.to_i
      when Array
        users.length
      end
    end

    # Retrieves and caches aggregate application statistics.
    def fetch_stats
      resp = session_request("fetchStats")
      raw_app = extract_app_info(resp)
      if response_success?(resp) && raw_app
        built_app = build_app_data(raw_app)
        @state_lock.synchronize { @app_data = built_app }
        return built_app
      end

      raise APIError, non_empty(resp["message"], "failed to fetch stats")
    end

    # Retrieves chat messages from the specified channel.
    def chat_get(channel)
      resp = session_request("chatget", { "channel" => channel.to_s })
      unless response_success?(resp)
        raise APIError, non_empty(resp["message"], "chatget failed")
      end

      raw_messages = resp["messages"]
      return [].freeze unless raw_messages.is_a?(Array)

      raw_messages.map do |msg|
        ChatMessage.new(
          author: msg["author"].to_s.freeze,
          message: msg["message"].to_s.freeze,
          timestamp: Types.flex_int(msg["timestamp"])
        )
      end.freeze
    end

    # Sends a message to the specified chat channel.
    def chat_send(channel, message)
      resp = session_request("chatsend", { "channel" => channel.to_s, "message" => message.to_s })
      response_success?(resp)
    end

    # Changes the authenticated user's username on the server and in cached user_data.
    def change_username(new_username)
      new_name = new_username.to_s
      resp = session_request("changeUsername", { "newUsername" => new_name })
      ok = response_success?(resp)

      if ok
        @state_lock.synchronize do
          if @user_data
            @user_data = UserData.new(
              username: new_name.dup.freeze,
              ip: @user_data.ip,
              hwid: @user_data.hwid,
              expires: @user_data.expires,
              createdate: @user_data.createdate,
              lastlogin: @user_data.lastlogin,
              subscription: @user_data.subscription,
              subscriptions: @user_data.subscriptions
            )
          end
        end
      end

      ok
    end

    # Terminates the active session on the server and clears local session state.
    # After #logout completes, the client becomes uninitialized until #init is called again.
    def logout
      @lifecycle_lock.synchronize do
        begin
          resp = session_request("logout")
        ensure
          @state_lock.synchronize do
            @session_id = nil
            @user_data = nil
            @initialized = false
          end
        end

        unless response_success?(resp)
          raise APIError, non_empty(resp["message"], "logout failed")
        end

        true
      end
    end

    # Initiates (when code is nil/empty) or confirms (when code is provided) 2FA.
    def enable_2fa(code: nil)
      extra = {}
      extra["code"] = code.to_s unless empty_str?(code)

      resp = session_request("2faenable", extra)
      unless response_success?(resp)
        raise APIError, non_empty(resp["message"], "2faenable failed")
      end

      raw_tf = resp["2fa"] || resp["twoFactor"]
      return nil unless raw_tf.is_a?(Hash)

      TwoFactorData.new(
        secret_code: raw_tf["secret_code"].to_s.freeze,
        qr_code: raw_tf["QRCode"].to_s.freeze
      )
    end

    # Deactivates 2FA using a valid verification code.
    def disable_2fa(code:)
      resp = session_request("2fadisable", { "code" => code.to_s })
      unless response_success?(resp)
        raise APIError, non_empty(resp["message"], "2fadisable failed")
      end

      true
    end

    private

    def active_session_id!
      @state_lock.synchronize do
        raise NotInitializedError unless @initialized && !@session_id.nil? && !@session_id.empty?

        @session_id
      end
    end

    def session_request(request_type, extra = nil)
      sid = active_session_id!
      params = {
        "type" => request_type,
        "name" => @name,
        "ownerid" => @ownerid,
        "sessionid" => sid
      }
      extra&.each { |k, v| params[k.to_s] = v.to_s }
      perform_request(request_type, params)
    end

    def perform_request(request_type, params)
      uri = URI.parse(@base_url)
      encoded_body = URI.encode_www_form(params)

      status_code, headers, raw_body = execute_http_post(uri, encoded_body)

      raise InvalidApplicationError if raw_body == "EpicAuth_Invalid"

      unless status_code.between?(200, 299)
        raise APIError.new("HTTP #{status_code}", status_code: status_code)
      end

      parsed = begin
        JSON.parse(raw_body)
      rescue JSON::ParserError => e
        raise NetworkError, "Failed to decode response JSON: #{e.message}"
      end

      unless parsed.is_a?(Hash)
        raise NetworkError, "Unexpected JSON response type: #{parsed.class}"
      end

      verify_response_signature!(request_type, headers, raw_body)

      parsed
    end

    def execute_http_post(uri, encoded_body)
      if @http_client
        return @http_client.call(uri, encoded_body)
      end

      request = Net::HTTP::Post.new(uri.request_uri)
      request["Content-Type"] = "application/x-www-form-urlencoded"
      request.body = encoded_body

      response = Net::HTTP.start(
        uri.host,
        uri.port,
        use_ssl: uri.scheme == "https",
        open_timeout: @open_timeout,
        read_timeout: @timeout
      ) do |http|
        http.request(request)
      end

      headers = {}
      response.each_header { |k, v| headers[k.downcase] = v }
      [response.code.to_i, headers, response.body.to_s]
    rescue Error
      raise
    rescue StandardError => e
      raise NetworkError, "HTTP request failed: #{e.message}"
    end

    def verify_response_signature!(request_type, headers, raw_body)
      return if SIGNATURE_EXEMPT_TYPES.include?(request_type)

      sig_header = headers["x-signature-ed25519"].to_s.strip
      time_header = headers["x-signature-timestamp"].to_s.strip
      if sig_header.empty? || time_header.empty?
        raise MissingSignatureHeadersError
      end

      if /\A-?\d+\z/.match?(time_header)
        server_ts = time_header.to_i
        now_ts = @clock.call.to_i
        diff = (server_ts - now_ts).abs
        if diff > MAX_CLOCK_DRIFT_SECONDS
          raise ClockDesyncError.new(clock_diff: diff)
        end
      end

      message = time_header.b + raw_body.b
      valid = Crypto.verify_signature(
        public_key_hex: @public_key,
        signature_hex: sig_header,
        message: message
      )
      raise SignatureVerificationError unless valid
    end

    def load_user_data!(info)
      unless info.is_a?(Hash) && info["subscriptions"].is_a?(Array) && !info["subscriptions"].empty?
        raise MissingSubscriptionsError
      end

      subs = info["subscriptions"].map do |s|
        Subscription.new(
          subscription: s["subscription"].to_s.freeze,
          key: s["key"].to_s.freeze,
          expiry: s["expiry"].to_s.freeze,
          timeleft: Types.flex_int(s["timeleft"]),
          level: s["level"].to_s.freeze
        )
      end.freeze

      first = subs.first
      expires = Types.flex_int(first.expiry)
      hwid_val = info["hwid"].nil? ? "N/A" : info["hwid"].to_s

      snapshot = UserData.new(
        username: info["username"].to_s.freeze,
        ip: info["ip"].to_s.freeze,
        hwid: hwid_val.freeze,
        expires: expires,
        createdate: Types.flex_int(info["createdate"]),
        lastlogin: Types.flex_int(info["lastlogin"]),
        subscription: first.subscription,
        subscriptions: subs
      )

      @state_lock.synchronize { @user_data = snapshot }
      snapshot
    end

    def build_app_data(raw_app)
      AppData.new(
        num_users: Types.flex_uint(raw_app["numUsers"]),
        num_keys: Types.flex_uint(raw_app["numKeys"]),
        app_ver: raw_app["version"].to_s.freeze,
        customer_panel: raw_app["customerPanelLink"].to_s.freeze,
        online_users: Types.flex_uint(raw_app["numOnlineUsers"])
      )
    end

    def read_token_file!(path)
      File.read(path).strip
    rescue StandardError => e
      raise InvalidConfigError, "Failed to read token_path #{path.inspect}: #{e.message}"
    end

    def resolve_hwid(custom_hwid)
      empty_str?(custom_hwid) ? hwid : custom_hwid.to_s
    end

    def response_success?(resp)
      return resp["success"] == true if resp.key?("success")
      return resp["sucess"] == true if resp.key?("sucess") # occasional server typo

      false
    end

    def extract_session_id(resp)
      non_empty(resp["sessionid"], resp["sessionId"].to_s).strip
    end

    def extract_app_info(resp)
      info = resp["appinfo"] || resp["appInfo"]
      info.is_a?(Hash) ? info : nil
    end

    def non_empty(primary, fallback)
      str = primary.to_s
      str.empty? ? fallback : str
    end

    def empty_str?(value)
      value.nil? || value.to_s.empty?
    end
  end
end
