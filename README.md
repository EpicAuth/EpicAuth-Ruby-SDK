# EpicAuth Ruby SDK

[![Gem Version](https://badge.fury.io/rb/epicauth.svg)](https://rubygems.org/gems/epicauth)
[![CI](https://github.com/EpicAuth/EpicAuth-Ruby-SDK/actions/workflows/ci.yml/badge.svg)](https://github.com/EpicAuth/EpicAuth-Ruby-SDK/actions/workflows/ci.yml)
[![License: Elastic 2.0](https://img.shields.io/badge/License-Elastic%202.0-blue.svg)](LICENSE)

Official, idiomatic, **zero-dependency** Ruby SDK for [EpicAuth](https://epicauth.cc) — licensing, user authentication, hardware ID (HWID) locking, remote variables, protected files, webhooks, and Ed25519-verified sessions.

---

## Features

- **Zero Runtime Dependencies**: Built purely on the Ruby standard library (`net/http`, `json`, `openssl`, `monitor`, `digest`, `uri`, `socket`).
- **Encapsulated Single-Instance Lifecycle**: Internal session state (`@session_id`, `@initialized`, `@user_data`, `@app_data`) is private inside `EpicAuth::Client` — never passed manually across calls.
- **Thread-Safe & Redacted**: Synchronized with Ruby `Monitor` locks, returns immutable frozen snapshots (`Data.define` / frozen `Struct`) from `user_data` and `app_data`, and redacts `#inspect` / `#to_s` so session tokens never leak into logs.
- **Ed25519 Tamper & Replay Protection**: Verifies `x-signature-ed25519` and `x-signature-timestamp` (25-second anti-replay window) on every non-exempt API v1.3 response using Ruby's built-in `OpenSSL::PKey` Ed25519 support.
- **Typed Exception Hierarchy**: Clean subclasses of `EpicAuth::Error` (`InvalidConfigError`, `NotInitializedError`, `AlreadyInitializedError`, `OutdatedVersionError`, `SignatureError`, `ClockDesyncError`, `BlacklistedError`, `APIError`, `NetworkError`).
- **Cross-Platform HWID Fingerprinting**: Windows `Win32::Registry` `MachineGuid` (with `reg`/`wmic` fallback), Linux `/etc/machine-id`, macOS `IOPlatformSerialNumber`, and deterministic SHA-256 fallback.

---

## Installation

Add to your `Gemfile`:

```ruby
gem "epicauth"
```

Or install directly:

```bash
gem install epicauth
```

Requires **Ruby >= 3.1**.

---

## Quick Start

Retrieve your **App Name (`name`)**, **Owner ID (`ownerid`)**, and **Version (`version`)** from the EpicAuth Dashboard at **[https://epicauth.cc/app](https://epicauth.cc/app)**.

> **Documentation & AI Guides:**
> - [Getting Started](docs/getting-started.md) · [Session Lifecycle](docs/session-lifecycle.md) · [API Reference](docs/api-reference.md)
> - AI coding assistants: see [llms.txt](llms.txt) and [AGENTS.md](AGENTS.md)

### 1. License Authentication

```ruby
require "epicauth"

client = EpicAuth::Client.new(
  name: ENV.fetch("EPICAUTH_APP_NAME"),
  ownerid: ENV.fetch("EPICAUTH_OWNER_ID"),
  version: ENV.fetch("EPICAUTH_APP_VERSION")
)

# Initialize session once at startup
client.init

# Authenticate with a license key on the same instance
client.license(key: ENV.fetch("EPICAUTH_LICENSE"))

user = client.user_data
puts "Authenticated as: #{user.username}"
puts "Subscription: #{user.subscription}"
puts "HWID: #{user.hwid}"
puts "Expires: #{user.expires}"
```

### 2. Username & Password Login (with Optional 2FA)

```ruby
client.login(
  username: ENV.fetch("EPICAUTH_USERNAME"),
  password: ENV.fetch("EPICAUTH_PASSWORD"),
  code: ENV["EPICAUTH_2FA_CODE"] # optional
)
```

### 3. Variables, Files & Session Checks

```ruby
# Global dashboard variable
config_val = client.var("server_config")

# User-scoped variables
client.set_var("theme", "dark")
theme = client.get_var("theme")

# Protected binary file
bytes = client.file("protected_asset_id")

# Validate active session
client.check

# End session cleanly
client.logout
```

---

## Examples

Runnable examples are included under [`examples/`](examples/):

- [`examples/console_auth.rb`](examples/console_auth.rb) — Interactive console prompt to authenticate with either a license key or username/password
- [`examples/license_auth.rb`](examples/license_auth.rb) — License key authentication flow (reads key from console)
- [`examples/login_user.rb`](examples/login_user.rb) — Username/password login from console (with hidden password input, optional 2FA, and app stats)
- [`examples/shared_client.rb`](examples/shared_client.rb) — Sharing one initialized `EpicAuth::Client` across concurrent threads

---

## Publishing to RubyGems.org

Releases are automated via [`.github/workflows/release.yml`](.github/workflows/release.yml) whenever a semantic version tag (`v*.*.*`) is pushed:

1. Configure **Trusted Publishing (OIDC)** on [RubyGems.org](https://guides.rubygems.org/trusted-publishing/) for this repository (`EpicAuth/EpicAuth-Ruby-SDK`, workflow `release.yml`, environment `rubygems`).
2. Bump `EpicAuth::VERSION` in [`lib/epicauth/version.rb`](lib/epicauth/version.rb).
3. Tag and push:

```bash
git tag v0.1.0
git push origin v0.1.0
```

For manual publishing with an API key:

```bash
gem build epicauth.gemspec
gem push epicauth-0.1.0.gem
```

---

## License

This project is licensed under the [Elastic License 2.0](LICENSE).
