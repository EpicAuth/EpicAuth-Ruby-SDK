# Getting Started with `epicauth` (Ruby SDK)

This guide walks you through installing the `epicauth` gem, obtaining your credentials from the EpicAuth dashboard, and running your first authenticated session.

## Requirements

- **Ruby 3.1+** (uses standard library `net/http`, `json`, `openssl` Ed25519, `monitor`, and `digest` — zero runtime gem dependencies).

## 1. Install the Gem

Add `epicauth` to your `Gemfile`:

```ruby
gem "epicauth"
```

Then run:

```bash
bundle install
```

Or install globally:

```bash
gem install epicauth
```

## 2. Obtain Your EpicAuth Credentials

Open the EpicAuth Dashboard at **[https://epicauth.cc/app](https://epicauth.cc/app)** and collect:

- **`name`**: Manage Applications → Application Name
- **`ownerid`**: Account Settings → OwnerID
- **`version`**: Your application's configured version (e.g., `"1.0.0"`)

*(EpicAuth API v1.3 does not require a client `secret`.)*

Store these values in environment variables rather than committing them to source control:

```bash
export EPICAUTH_APP_NAME="MyRubyApp"
export EPICAUTH_OWNER_ID="YourOwnerId"
export EPICAUTH_APP_VERSION="1.0.0"
export EPICAUTH_LICENSE="YOUR-LICENSE-KEY"
```

## 3. Initialize & Authenticate

```ruby
# frozen_string_literal: true

require "epicauth"

client = EpicAuth::Client.new(
  name: ENV.fetch("EPICAUTH_APP_NAME"),
  ownerid: ENV.fetch("EPICAUTH_OWNER_ID"),
  version: ENV.fetch("EPICAUTH_APP_VERSION")
)

# 1. Initialize once at application startup
client.init

# 2. Authenticate with a license key
user = client.license(key: ENV.fetch("EPICAUTH_LICENSE"))
puts "Welcome, #{user.username} (#{user.subscription})!"

# 3. Use the same client for variables, files, and session checks
puts "Session active: #{client.check}"

# 4. Cleanly close the session on shutdown
client.logout
```

## 4. Builder / Block Configuration Style

You can also configure optional parameters (`base_url`, `hash_to_check`, `token_path`, `timeout`, `open_timeout`, `public_key`) using a block:

```ruby
client = EpicAuth::Client.new do |c|
  c.name = ENV.fetch("EPICAUTH_APP_NAME")
  c.ownerid = ENV.fetch("EPICAUTH_OWNER_ID")
  c.version = ENV.fetch("EPICAUTH_APP_VERSION")
  c.timeout = 20
end
```

## 5. Error Handling

Rescue specific typed exceptions from `EpicAuth::Error`:

```ruby
begin
  client.init
  client.license(key: ENV.fetch("EPICAUTH_LICENSE"))
rescue EpicAuth::OutdatedVersionError => e
  warn "Update required! Download at: #{e.download_url}"
rescue EpicAuth::ClockDesyncError => e
  warn "System clock is off by #{e.clock_diff}s; please sync NTP."
rescue EpicAuth::SignatureError => e
  warn "Response signature check failed: #{e.message}"
rescue EpicAuth::APIError => e
  warn "EpicAuth rejected request: #{e.message}"
end
```

Next: read [Session Lifecycle & Thread Safety](session-lifecycle.md) and the [API Reference](api-reference.md).
