# frozen_string_literal: true

require "epicauth"

# Construct and initialize ONE EpicAuth::Client per application at startup,
# then share it safely across Ruby threads without an external Mutex.
client = EpicAuth::Client.new(
  name: ENV.fetch("EPICAUTH_APP_NAME"),
  ownerid: ENV.fetch("EPICAUTH_OWNER_ID"),
  version: ENV.fetch("EPICAUTH_APP_VERSION")
)

client.init
client.license(key: ENV.fetch("EPICAUTH_LICENSE"))

threads = 4.times.map do |i|
  Thread.new do
    valid = client.check
    user = client.user_data # immutable frozen snapshot
    puts "[thread #{i}] session=#{valid} user=#{user.username}"
  end
end

threads.each(&:join)
client.logout
