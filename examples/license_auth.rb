# frozen_string_literal: true

require "epicauth"

# Set your EpicAuth app credentials from https://epicauth.cc/app:
#   EPICAUTH_APP_NAME, EPICAUTH_OWNER_ID, EPICAUTH_APP_VERSION
client = EpicAuth::Client.new(
  name: ENV.fetch("EPICAUTH_APP_NAME"),
  ownerid: ENV.fetch("EPICAUTH_OWNER_ID"),
  version: ENV.fetch("EPICAUTH_APP_VERSION")
)

begin
  client.init

  print "Enter license key: "
  key = $stdin.gets&.strip.to_s
  abort "License key cannot be empty." if key.empty?

  print "Enter 2FA code (press Enter to skip): "
  code = $stdin.gets&.strip
  code = nil if code.nil? || code.empty?

  user = client.license(key: key, code: code)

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
