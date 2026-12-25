# frozen_string_literal: true

require "io/console"
require "epicauth"

def prompt(label)
  print label
  $stdin.gets&.strip.to_s
end

def prompt_secret(label)
  print label
  value = if $stdin.respond_to?(:noecho) && $stdin.tty?
            result = $stdin.noecho { $stdin.gets }
            puts
            result
          else
            $stdin.gets
          end
  value&.strip.to_s
end

# Set your EpicAuth app credentials from https://epicauth.cc/app:
#   EPICAUTH_APP_NAME, EPICAUTH_OWNER_ID, EPICAUTH_APP_VERSION
client = EpicAuth::Client.new(
  name: ENV.fetch("EPICAUTH_APP_NAME"),
  ownerid: ENV.fetch("EPICAUTH_OWNER_ID"),
  version: ENV.fetch("EPICAUTH_APP_VERSION")
)

begin
  client.init

  puts "Choose authentication method:"
  puts "  [1] License Key"
  puts "  [2] Username & Password"
  choice = prompt("Select (1 or 2): ")

  user =
    case choice
    when "1"
      key = prompt("License key: ")
      abort "License key cannot be empty." if key.empty?

      code = prompt("2FA code (optional, press Enter to skip): ")
      client.license(key: key, code: code.empty? ? nil : code)
    when "2"
      username = prompt("Username: ")
      abort "Username cannot be empty." if username.empty?

      password = prompt_secret("Password: ")
      abort "Password cannot be empty." if password.empty?

      code = prompt("2FA code (optional, press Enter to skip): ")
      client.login(username: username, password: password, code: code.empty? ? nil : code)
    else
      abort "Invalid choice: #{choice.inspect}"
    end

  puts "\nAuthenticated as: #{user.username}"
  puts "Subscription: #{user.subscription}"
  puts "HWID: #{user.hwid}"
  puts "Expires: #{user.expires}"
rescue EpicAuth::Error => e
  warn "EpicAuth error: #{e.message}"
  exit 1
ensure
  client.logout if client.initialized?
end
