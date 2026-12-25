# frozen_string_literal: true

require "io/console"
require "epicauth"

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

  print "Enter username: "
  username = $stdin.gets&.strip.to_s
  abort "Username cannot be empty." if username.empty?

  password = prompt_secret("Enter password: ")
  abort "Password cannot be empty." if password.empty?

  print "Enter 2FA code (press Enter to skip): "
  code = $stdin.gets&.strip
  code = nil if code.nil? || code.empty?

  user = client.login(username: username, password: password, code: code)

  puts "\nLogged in as: #{user.username} (plan: #{user.subscription})"

  stats = client.fetch_stats
  puts "App v#{stats.app_ver}: #{stats.num_users} users (#{stats.online_users} online)"
rescue EpicAuth::Error => e
  warn "EpicAuth error: #{e.message}"
  exit 1
ensure
  client.logout if client.initialized?
end
