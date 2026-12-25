# AI Assistant Integration Guide (`epicauth` Ruby SDK)

This document defines strict rules for AI coding assistants (Cursor, Antigravity, GitHub Copilot, Claude, ChatGPT, etc.) integrating the `epicauth` Ruby gem (`github.com/EpicAuth/EpicAuth-Ruby-SDK`) into a user's Ruby project.

---

## 1. Mandatory Rule: Ask the User for Real Credentials First

**NEVER silently hardcode fake or placeholder credentials and present the integration as ready-to-run.**

Before generating final working integration code, you **MUST ask the user** for their EpicAuth application credentials:

1. **`name`** — Application Name (`EpicAuth::Client.new(name: ...)`)
2. **`ownerid`** — Owner ID (`EpicAuth::Client.new(ownerid: ...)`)
3. **`version`** — Application Version (e.g., `"1.0.0"`, `EpicAuth::Client.new(version: ...)`)

*(Note: EpicAuth API v1.3 used by this Ruby SDK does **not** require a `secret` field.)*

If the user has not provided real credentials yet, you may show a structural skeleton reading from `ENV.fetch(...)` accompanied by an explicit note asking them to supply their real values from **https://epicauth.cc/app**, but never present it as ready-to-run without asking first.

Direct the user to obtain these values from the EpicAuth Dashboard:

> **https://epicauth.cc/app**
> - **App Name (`name`)**: Manage Applications → Application Name
> - **Owner ID (`ownerid`)**: Account Settings → OwnerID
> - **Version (`version`)**: Your application's configured version (e.g., `1.0.0`)

### Credential Storage Best Practice

- **Prefer environment variables** loaded via `ENV.fetch(...)` rather than committing credentials to source control:
  - App config: `EPICAUTH_APP_NAME`, `EPICAUTH_OWNER_ID`, `EPICAUTH_APP_VERSION`
  - Auth inputs: `EPICAUTH_LICENSE` (license flows), or `EPICAUTH_USERNAME` / `EPICAUTH_PASSWORD` / `EPICAUTH_2FA_CODE` (login flows)
- Ensure `.env` is listed in `.gitignore`.

---

## 2. Mandatory Rule: Single-Instance Session Lifecycle

`EpicAuth::Client` encapsulates server-side session state (`@session_id`, `@initialized`, `@user_data`, `@app_data`) privately inside the client instance.

- **Construct once, `#init` once**: Create `EpicAuth::Client` once at startup via `EpicAuth::Client.new(...)`, call `client.init` once, and reuse that **same** instance for every subsequent call (`license`, `login`, `register`, `var`, `get_var`, `set_var`, `file`, `check`, `logout`, etc.).
- **Never recreate `EpicAuth::Client` per request or per controller action**: Constructing a new `Client` starts an uninitialized instance with no session ID. Re-running `client.init` creates duplicate server sessions and risks rate-limiting or session invalidation.
- **Multi-app exception**: The single-instance rule means **one `EpicAuth::Client` per EpicAuth application**. Only construct separate `Client` instances if the same process intentionally connects to *different* EpicAuth applications.
- **Never pass `session_id` manually**: `@session_id` is private and automatically attached to every session-bound request.
- **Do not wrap `EpicAuth::Client` in an external `Mutex`**:
  - `EpicAuth::Client` is thread-safe internally (using Ruby `Monitor` locks for state and lifecycle transitions).
  - Share the same `EpicAuth::Client` directly across threads, Puma workers/threads, background jobs, or service objects.

---

## 3. Verified Ruby API Quick-Check (Avoid Common Hallucinations)

Always verify your generated Ruby code against these exact names and signatures:

| Concept | Correct Ruby API | Common Mistake to Avoid |
|---|---|---|
| Require | `require "epicauth"` | `require "epic_auth"` |
| Client construction | `EpicAuth::Client.new(name:, ownerid:, version:)` | Passing `owner_id:` or `secret:` |
| Initialize session | `client.init` | Calling `client.init` before every request |
| License auth | `client.license(key: ENV.fetch("EPICAUTH_LICENSE"))` | Passing positional string or `session_id:` |
| User login + 2FA | `client.login(username:, password:, code: nil)` | Passing `pass:` instead of `password:` |
| Reading user data | `client.user_data` (returns frozen `EpicAuth::UserData` or `nil`) | Mutating `client.user_data.subscriptions` |
| Reading app stats | `client.app_data` (returns frozen `EpicAuth::AppData` or `nil`) | Accessing `@app_data` directly |
| Checking init state | `client.initialized?` or `client.check_init!` | Accessing `client.session_id` |
| Error handling | `rescue EpicAuth::APIError`, `rescue EpicAuth::SignatureError`, `rescue EpicAuth::Error` | Rescuing generic `Exception` or matching strings |

---

## 4. Reference Integration Template

```ruby
# frozen_string_literal: true

require "epicauth"

client = EpicAuth::Client.new(
  name: ENV.fetch("EPICAUTH_APP_NAME"),
  ownerid: ENV.fetch("EPICAUTH_OWNER_ID"),
  version: ENV.fetch("EPICAUTH_APP_VERSION")
)

# 1. Initialize once at startup
client.init

# 2. Authenticate on the same instance
client.license(key: ENV.fetch("EPICAUTH_LICENSE"))

if (user = client.user_data)
  puts "Logged in as #{user.username} (subscription: #{user.subscription})"
end

# 3. Share the same client safely across threads
worker = Thread.new do
  puts "Background session check: #{client.check}"
end
worker.join
```

For full details, see [docs/getting-started.md](docs/getting-started.md), [docs/session-lifecycle.md](docs/session-lifecycle.md), and [docs/api-reference.md](docs/api-reference.md).
