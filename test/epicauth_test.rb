# frozen_string_literal: true

require_relative "test_helper"
require "tempfile"

class EpicAuthTest < Minitest::Test
  def with_server(handler)
    server = SignedTestServer.new(&handler)
    yield server
  ensure
    server&.close
  end

  def test_client_validation_and_defaults
    assert_raises(EpicAuth::InvalidConfigError) { EpicAuth::Client.new }
    assert_raises(EpicAuth::InvalidConfigError) { EpicAuth::Client.new(name: "App", version: "1.0.0") }
    assert_raises(EpicAuth::InvalidConfigError) { EpicAuth::Client.new(name: "App", ownerid: "Owner") }
    assert_raises(EpicAuth::InvalidConfigError) do
      EpicAuth::Client.new(name: "App", ownerid: "Owner", version: "1.0.0", base_url: "://bad")
    end
    assert_raises(EpicAuth::InvalidConfigError) do
      EpicAuth::Client.new(name: "App", ownerid: "Owner", version: "1.0.0", timeout: 0)
    end

    client = EpicAuth.new(name: "MyApp", ownerid: "Owner123", version: "1.0.0")
    assert_equal EpicAuth::DEFAULT_BASE_URL, client.base_url
    refute client.initialized?
    refute client.authenticated?
    assert_nil client.user_data
    assert_nil client.app_data
    assert_raises(EpicAuth::NotInitializedError) { client.check_init! }

    # Block builder style
    built = EpicAuth::Client.new do |c|
      c.name = "BlockApp"
      c.ownerid = "Owner456"
      c.version = "2.0.0"
      c.timeout = 20
    end
    assert_equal "BlockApp", built.name
    assert_equal "2.0.0", built.version
  end

  def test_session_lifecycle_continuity_and_redaction
    expected_session = "sess_secret_987654321"
    init_calls = 0

    handler = lambda do |form, _headers|
      case form["type"]
      when "init"
        init_calls += 1
        {
          body: JSON.generate(
            success: true,
            message: "Initialized",
            sessionid: expected_session,
            appinfo: {
              numUsers: "150",
              numOnlineUsers: "12",
              numKeys: "300",
              version: "1.0.0",
              customerPanelLink: "https://epicauth.cc/panel"
            }
          )
        }
      when "license"
        if form["sessionid"] == expected_session
          {
            body: JSON.generate(
              success: true,
              message: "Logged in",
              info: {
                username: "alice",
                ip: "127.0.0.1",
                hwid: "HWID-TEST",
                createdate: "1700000000",
                lastlogin: 1_700_001_000,
                subscriptions: [
                  {
                    subscription: "pro",
                    key: "KEY-VALID-123",
                    expiry: "1900000000",
                    timeleft: "86400",
                    level: "2"
                  }
                ]
              }
            )
          }
        else
          { body: JSON.generate(success: false, message: "Session is not validated") }
        end
      when "check"
        { body: JSON.generate(success: form["sessionid"] == expected_session, message: "Session is validated.") }
      when "logout"
        { body: JSON.generate(success: true, message: "Logged out") }
      else
        { body: JSON.generate(success: false, message: "Unknown type") }
      end
    end

    with_server(handler) do |server|
      client = EpicAuth::Client.new(
        name: "MyApp",
        ownerid: "Owner123",
        version: "1.0.0",
        base_url: server.base_url,
        public_key: server.public_key_hex
      )

      assert_same client, client.init
      assert_equal 1, init_calls
      assert client.initialized?
      assert client.check_init!

      # Calling init twice raises AlreadyInitializedError without another network call
      assert_raises(EpicAuth::AlreadyInitializedError) { client.init }
      assert_equal 1, init_calls

      # Inspect and to_s must never leak the private session ID
      refute_includes client.inspect, expected_session
      refute_includes client.to_s, expected_session
      assert_includes client.inspect, "initialized=true"

      # AppData snapshot populated on init
      stats = client.app_data
      assert stats.frozen?
      assert_equal 150, stats.num_users
      assert_equal 12, stats.online_users
      assert_equal 300, stats.num_keys
      assert_equal "1.0.0", stats.app_ver

      # License auth reuses the same private session ID
      user = client.license(key: "KEY-VALID-123")
      assert client.authenticated?
      assert_equal "alice", user.username
      assert_equal "pro", user.subscription
      assert_equal 1_900_000_000, user.expires
      assert_equal 86_400, user.subscriptions.first.timeleft

      # Snapshot immutability
      assert user.frozen?
      assert user.subscriptions.frozen?
      assert user.subscriptions.first.frozen?
      assert_raises(FrozenError) { user.subscriptions << "tamper" }

      # Check succeeds
      assert client.check

      # Logout clears local state
      assert client.logout
      refute client.initialized?
      refute client.authenticated?
      assert_nil client.user_data
      assert_raises(EpicAuth::NotInitializedError) { client.check }

      # Can re-init cleanly after logout
      client.init
      assert_equal 2, init_calls
      assert client.initialized?
    end
  end

  def test_thread_safety_concurrent_init_and_reads
    init_calls = 0
    count_lock = Mutex.new

    handler = lambda do |form, _headers|
      case form["type"]
      when "init"
        sleep 0.02
        count_lock.synchronize { init_calls += 1 }
        { body: JSON.generate(success: true, sessionid: "sess_concurrent_1", message: "ok") }
      when "var"
        { body: JSON.generate(success: true, message: "val_#{form["varid"]}") }
      when "check"
        { body: JSON.generate(success: true, message: "valid") }
      else
        { body: JSON.generate(success: false, message: "unknown") }
      end
    end

    with_server(handler) do |server|
      client = EpicAuth::Client.new(
        name: "ConcurrentApp",
        ownerid: "Owner123",
        version: "1.0.0",
        base_url: server.base_url,
        public_key: server.public_key_hex
      )

      # 8 threads race to call init — exactly 1 must succeed and 7 raise AlreadyInitializedError
      results = Array.new(8) do
        Thread.new do
          client.init
          :ok
        rescue EpicAuth::AlreadyInitializedError
          :already
        end
      end.map(&:value)

      assert_equal 1, init_calls
      assert_equal 1, results.count(:ok)
      assert_equal 7, results.count(:already)

      # Concurrent session-bound calls across threads share the same client safely
      worker_results = Array.new(10) do |i|
        Thread.new do
          assert client.check
          client.var("k#{i}")
        end
      end.map(&:value)

      assert_equal Array.new(10) { |i| "val_k#{i}" }, worker_results
    end
  end

  def test_signature_verification_and_clock_desync
    mode = :valid

    handler = lambda do |form, _headers|
      body = JSON.generate(success: true, sessionid: "sess_sig", message: "ok")
      case mode
      when :missing_headers
        { body: body, sign: false }
      when :bad_signature
        {
          body: body,
          sign: false,
          headers: {
            "x-signature-timestamp" => Time.now.utc.to_i.to_s,
            "x-signature-ed25519" => "00" * 64
          }
        }
      when :clock_desync
        { body: body, sign: true, timestamp: Time.now.utc.to_i - 120 }
      when :exempt_file
        if form["type"] == "init"
          { body: body, sign: true }
        else
          { body: JSON.generate(success: true, contents: "BINARY_PAYLOAD"), sign: false }
        end
      else
        { body: body, sign: true }
      end
    end

    with_server(handler) do |server|
      build_client = lambda do
        EpicAuth::Client.new(
          name: "SigApp",
          ownerid: "Owner123",
          version: "1.0.0",
          base_url: server.base_url,
          public_key: server.public_key_hex
        )
      end

      mode = :missing_headers
      assert_raises(EpicAuth::MissingSignatureHeadersError) { build_client.call.init }

      mode = :bad_signature
      assert_raises(EpicAuth::SignatureVerificationError) { build_client.call.init }

      mode = :clock_desync
      err = assert_raises(EpicAuth::ClockDesyncError) { build_client.call.init }
      assert_operator err.clock_diff, :>=, 115

      # Signature-exempt endpoint ("file") succeeds without signature headers
      mode = :exempt_file
      c = build_client.call
      c.init
      assert_equal "BINARY_PAYLOAD", c.file("file_01")
    end
  end

  def test_resilient_json_and_all_api_endpoints
    captured = {}

    handler = lambda do |form, _headers|
      captured[form["type"]] = form
      case form["type"]
      when "init"
        {
          body: JSON.generate(
            sucess: true, # server typo handled resiliently
            sessionId: "sess_all_1", # camelCase variant
            appInfo: {
              numUsers: "N/A",
              numOnlineUsers: nil,
              numKeys: 42.9,
              version: "1.0.0",
              customerPanelLink: "https://epicauth.cc/panel"
            }
          )
        }
      when "login"
        {
          body: JSON.generate(
            success: true,
            info: {
              username: "bob",
              ip: "10.0.0.1",
              hwid: nil,
              createdate: "N/A",
              lastlogin: "1700005000",
              subscriptions: [
                { subscription: "starter", key: "K1", expiry: "1800000000", timeleft: "N/A", level: "1" }
              ]
            }
          )
        }
      when "register"
        {
          body: JSON.generate(
            success: true,
            info: {
              username: "carol",
              ip: "10.0.0.2",
              hwid: "HW-CAROL",
              createdate: 1_700_000_000,
              lastlogin: 1_700_000_000,
              subscriptions: [
                { subscription: "pro", key: "K2", expiry: "1900000000", timeleft: 1000, level: "2" }
              ]
            }
          )
        }
      when "upgrade"
        { body: JSON.generate(success: true, message: "") }
      when "checkblacklist"
        if form["hwid"] == "BAD-HWID"
          { body: JSON.generate(success: true, message: "Client is blacklisted") }
        else
          { body: JSON.generate(success: false, message: "Client is not blacklisted") }
        end
      when "var"
        { body: JSON.generate(success: true, message: "global_val") }
      when "getvar"
        { body: JSON.generate(success: true, response: "user_val") }
      when "setvar", "ban", "chatsend", "changeUsername"
        { body: JSON.generate(success: true, message: "ok") }
      when "webhook"
        { body: JSON.generate(success: true, response: "hook_ok") }
      when "log"
        { body: JSON.generate(success: true), sign: false }
      when "fetchOnline"
        { body: JSON.generate(success: true, users: %w[a b c]) }
      when "fetchStats"
        {
          body: JSON.generate(
            success: true,
            appinfo: {
              numUsers: 99,
              numOnlineUsers: 7,
              numKeys: 200,
              version: "1.0.0",
              customerPanelLink: "https://epicauth.cc/panel"
            }
          )
        }
      when "chatget"
        {
          body: JSON.generate(
            success: true,
            messages: [
              { author: "alice", message: "hello", timestamp: "1700000100" }
            ]
          )
        }
      when "2faenable"
        {
          body: JSON.generate(
            "success" => true,
            "2fa" => { secret_code: "SECRET123", QRCode: "otpauth://totp/EpicAuth" }
          ),
          sign: false
        }
      when "2fadisable"
        { body: JSON.generate(success: true, message: "disabled"), sign: false }
      else
        { body: JSON.generate(success: false, message: "unhandled") }
      end
    end

    with_server(handler) do |server|
      token_file = Tempfile.new("epicauth_token")
      token_file.write("my-secret-token\n")
      token_file.flush

      client = EpicAuth::Client.new(
        name: "FullApp",
        ownerid: "Owner123",
        version: "1.0.0",
        hash_to_check: "deadbeef",
        token_path: token_file.path,
        base_url: server.base_url,
        public_key: server.public_key_hex
      )

      client.init
      assert_equal "deadbeef", captured["init"]["hash"]
      assert_equal "my-secret-token", captured["init"]["token"]
      assert_equal EpicAuth::Crypto.sha256_hex("my-secret-token"), captured["init"]["thash"]
      assert_equal 0, client.app_data.num_users
      assert_equal 42, client.app_data.num_keys

      user = client.login(username: "bob", password: "pw", code: "123456")
      assert_equal "N/A", user.hwid
      assert_equal 0, user.createdate
      assert_equal "123456", captured["login"]["code"]

      reg = client.register(username: "carol", password: "pw", key: "K2", hwid: "HW-CAROL")
      assert_equal "carol", reg.username

      assert_equal "Restart the application to apply the changes.",
                   client.upgrade(username: "carol", key: "K3")

      refute client.check_blacklist(hwid: "CLEAN-HWID")
      assert_raises(EpicAuth::BlacklistedError) { client.check_blacklist(hwid: "BAD-HWID") }

      assert_equal "global_val", client.var("v1")
      assert_equal "user_val", client.get_var("u1")
      assert client.set_var("u1", "new_val")
      assert client.ban
      assert_equal "hook_ok", client.webhook(id: "wh1", param: "a=1", body: "{}", content_type: "application/json")
      assert client.log("audit event")
      assert_equal 3, client.fetch_online

      stats = client.fetch_stats
      assert_equal 99, stats.num_users
      assert_equal 7, stats.online_users

      msgs = client.chat_get("general")
      assert_equal 1, msgs.length
      assert_equal "alice", msgs.first.author
      assert_equal 1_700_000_100, msgs.first.timestamp
      assert client.chat_send("general", "hi")

      prev_snapshot = client.user_data
      assert client.change_username("carol_new")
      assert_equal "carol", prev_snapshot.username
      assert_equal "carol_new", client.user_data.username

      tf = client.enable_2fa
      assert_equal "SECRET123", tf.secret_code
      assert_equal "otpauth://totp/EpicAuth", tf.qr_code
      assert client.disable_2fa(code: "654321")
    ensure
      token_file&.close!
    end
  end

  def test_outdated_version_and_invalid_application
    mode = :outdated

    handler = lambda do |_form, _headers|
      if mode == :outdated
        { body: JSON.generate(success: false, message: "invalidver", download: "https://epicauth.cc/dl") }
      else
        { body: "EpicAuth_Invalid", sign: false }
      end
    end

    with_server(handler) do |server|
      client = EpicAuth::Client.new(
        name: "App",
        ownerid: "Owner",
        version: "0.1.0",
        base_url: server.base_url,
        public_key: server.public_key_hex
      )

      err = assert_raises(EpicAuth::OutdatedVersionError) { client.init }
      assert_equal "https://epicauth.cc/dl", err.download_url

      mode = :invalid_app
      assert_raises(EpicAuth::InvalidApplicationError) { client.init }
    end
  end
end
