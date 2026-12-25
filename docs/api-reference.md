# API Reference (`epicauth` Ruby SDK)

Complete reference for `EpicAuth::Client`, configuration options, immutable data models, and exceptions.

---

## Configuration (`EpicAuth::Options` / `EpicAuth::Client.new`)

```ruby
client = EpicAuth::Client.new(
  name: "MyApp",                          # required
  ownerid: "YourOwnerId",                 # required
  version: "1.0.0",                       # required
  hash_to_check: nil,                     # optional SHA-256 integrity hash sent on init
  base_url: EpicAuth::DEFAULT_BASE_URL,   # optional endpoint override
  token_path: nil,                        # optional path to local token file sent on init
  public_key: EpicAuth::DEFAULT_PUBLIC_KEY, # optional hex Ed25519 public key override
  timeout: 15,                            # optional HTTP read timeout in seconds
  open_timeout: 10                        # optional HTTP open timeout in seconds
)
```

`EpicAuth.new(...)` is an alias for `EpicAuth::Client.new(...)`. Both also accept a configuration block: `EpicAuth::Client.new { |c| ... }`.

---

## Client State & Utility Methods

| Method | Return Type | Description |
|---|---|---|
| `client.name` | `String` | Configured application name |
| `client.ownerid` | `String` | Configured EpicAuth OwnerID |
| `client.version` | `String` | Configured application version |
| `client.base_url` | `String` | Configured API endpoint URL |
| `client.hwid` / `client.get_hwid` | `String` | Current machine HWID |
| `client.initialized?` | `Boolean` | Whether `#init` succeeded and a session is active |
| `client.authenticated?` | `Boolean` | Whether a user is currently authenticated |
| `client.check_init!` | `true` | Raises `EpicAuth::NotInitializedError` if uninitialized |
| `client.user_data` | `EpicAuth::UserData`, `nil` | Frozen snapshot of authenticated user metadata |
| `client.app_data` | `EpicAuth::AppData`, `nil` | Frozen snapshot of cached application statistics |

---

## API v1.3 Methods

### Session & Authentication

- **`client.init` → `self`**  
  Establishes the EpicAuth session, populates `app_data` if returned, and stores the private session ID. Raises `AlreadyInitializedError` if already initialized, or `OutdatedVersionError` if `invalidver`.
- **`client.license(key:, code: nil, hwid: nil)` → `EpicAuth::UserData`**  
  Authenticates using a license key (with optional 2FA `code` and custom `hwid`).
- **`client.login(username:, password:, code: nil, hwid: nil)` → `EpicAuth::UserData`**  
  Authenticates an existing user with username and password (and optional 2FA `code` / `hwid`).
- **`client.register(username:, password:, key:, hwid: nil)` → `EpicAuth::UserData`**  
  Registers a new user with a license key.
- **`client.upgrade(username:, key:)` → `String`**  
  Applies an unused license key to extend an existing user's subscription.
- **`client.check` → `true`**  
  Verifies that the current session is still active on the server.
- **`client.check_blacklist(hwid: nil)` → `false`**  
  Returns `false` if clean; raises `EpicAuth::BlacklistedError` if the machine's HWID or IP is blacklisted.
- **`client.logout` → `true`**  
  Ends the session on the server and clears local session state (even if the request errors).

### Variables, Files, Webhooks & Logging

- **`client.var(name)` → `String`** — Fetches a global dashboard variable.
- **`client.get_var(name)` → `String`** — Fetches a user-scoped variable.
- **`client.set_var(name, value)` → `true`** — Creates or updates a user-scoped variable.
- **`client.ban` → `true`** — Bans the currently authenticated user.
- **`client.file(file_id)` → `String` (binary)** — Downloads a protected binary file.
- **`client.webhook(id:, param: "", body: nil, content_type: nil)` → `String`** — Triggers a server-configured webhook.
- **`client.log(message)` → `true`** — Sends an audit log message with the local OS username.

### Stats, Chat, Profile & 2FA

- **`client.fetch_online` → `Integer`, `nil`** — Fetches the current online user count if reported.
- **`client.fetch_stats` → `EpicAuth::AppData`** — Fetches and caches aggregate application statistics.
- **`client.chat_get(channel)` → `Array<EpicAuth::ChatMessage>` (frozen)** — Fetches chat messages from `channel`.
- **`client.chat_send(channel, message)` → `Boolean`** — Sends a message to `channel`.
- **`client.change_username(new_username)` → `Boolean`** — Updates the username on the server and refreshes `user_data`.
- **`client.enable_2fa(code: nil)` → `EpicAuth::TwoFactorData`, `nil`** — Initiates (when `code` is omitted) or confirms 2FA setup.
- **`client.disable_2fa(code:)` → `true`** — Disables 2FA with a valid TOTP verification code.

---

## Immutable Data Models

All data objects are frozen value objects (`Data.define` on Ruby 3.2+, frozen `Struct` on Ruby 3.1):

- **`EpicAuth::UserData`**: `username`, `ip`, `hwid`, `expires`, `createdate`, `lastlogin`, `subscription`, `subscriptions` (frozen `Array<Subscription>`)
- **`EpicAuth::Subscription`**: `subscription`, `key`, `expiry`, `timeleft`, `level`
- **`EpicAuth::AppData`**: `num_users`, `num_keys`, `app_ver`, `customer_panel`, `online_users`
- **`EpicAuth::ChatMessage`**: `author`, `message`, `timestamp`
- **`EpicAuth::TwoFactorData`**: `secret_code`, `qr_code`

---

## Exception Hierarchy

All SDK exceptions inherit from `EpicAuth::Error < StandardError`:

- `EpicAuth::InvalidConfigError` — Missing/invalid `name`, `ownerid`, `version`, `base_url`, or `timeout`.
- `EpicAuth::InvalidApplicationError` — Server returned `"EpicAuth_Invalid"`.
- `EpicAuth::NotInitializedError` — Session-bound method called before `#init`.
- `EpicAuth::AlreadyInitializedError` — `#init` called on an already-initialized client.
- `EpicAuth::OutdatedVersionError` — Server returned `invalidver` (`#download_url` reader).
- `EpicAuth::SignatureError` — Base class for Ed25519 / anti-replay errors:
  - `EpicAuth::MissingSignatureHeadersError`
  - `EpicAuth::ClockDesyncError` (`#clock_diff` reader in seconds)
  - `EpicAuth::SignatureVerificationError`
- `EpicAuth::MissingSubscriptionsError` — Auth response lacked subscription entries.
- `EpicAuth::BlacklistedError` — Machine HWID or IP is blacklisted.
- `EpicAuth::APIError` — General API failure or non-2xx HTTP status (`#status_code` reader).
- `EpicAuth::NetworkError` — Transport or JSON decoding failure.
