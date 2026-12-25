# Session Lifecycle & Thread Safety

`EpicAuth::Client` is designed around a **single-instance session lifecycle** that keeps session tokens private and makes multi-threaded Ruby usage safe by default.

## Core Lifecycle Rules

1. **Create one `EpicAuth::Client` per EpicAuth application** at process startup.
2. **Call `client.init` once** before invoking any session-bound method (`license`, `login`, `register`, `var`, `get_var`, `set_var`, `file`, `check`, `logout`, etc.).
3. **Reuse that same `client` instance** for the lifetime of the session.
4. **Never pass `session_id` manually.** The server-issued session ID is stored privately inside `@session_id` and automatically attached to every session-bound request.
5. **Do not recreate `Client` per request.** A new `Client` has no session ID and calling `#init` repeatedly creates duplicate server sessions and risks rate-limiting.

> **Multi-App Exception:** If one Ruby process intentionally talks to *two different* EpicAuth applications, create one long-lived `EpicAuth::Client` per application.

## State Transitions

```text
  EpicAuth::Client.new(...)
            │
            ▼
     [Uninitialized] ──(session method)──▶ raises EpicAuth::NotInitializedError
            │
       client.init
            │
            ▼
      [Initialized] ──(client.init)──▶ raises EpicAuth::AlreadyInitializedError
            │
     license / login / register
            │
            ▼
     [Authenticated] ──(var / file / check / ...)──▶ reuses private @session_id
            │
      client.logout
            │
            ▼
     [Uninitialized] (can call client.init again cleanly)
```

## Thread Safety Guarantees

- **Internal `Monitor` Synchronization:**
  - `@state_lock` protects reads and writes to `@session_id`, `@initialized`, `@user_data`, and `@app_data`.
  - `@lifecycle_lock` serializes `#init` and `#logout` transitions so concurrent startup threads cannot race and create duplicate sessions (only the first `#init` succeeds; concurrent callers receive `EpicAuth::AlreadyInitializedError`).
- **No External `Mutex` Needed:** You can pass one `EpicAuth::Client` directly into background threads, Puma worker threads, or service singletons.

## Immutable Data Snapshots

`client.user_data` and `client.app_data` return **frozen immutable value objects** (`Data.define` on Ruby 3.2+, frozen `Struct` on Ruby 3.1) with frozen nested arrays (`user_data.subscriptions`).

- Reading `user_data` while another thread calls `change_username` or `logout` never mutates a snapshot you already hold.
- Attempting to modify fields or push into `user_data.subscriptions` raises `FrozenError`.

## Log & `#inspect` Redaction

`Client#inspect` and `Client#to_s` intentionally omit `@session_id`, `@public_key`, and `@token_path`:

```ruby
puts client.inspect
# => #<EpicAuth::Client name="MyApp" ownerid="Owner123" version="1.0.0" base_url="https://epicauth.cc/api/1.3/" initialized=true authenticated=true>
```

This prevents accidental leakage of active session tokens into application logs, exception trackers, or IRB output.
