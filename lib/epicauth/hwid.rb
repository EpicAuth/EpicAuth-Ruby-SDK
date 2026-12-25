# frozen_string_literal: true

require "etc"
require "open3"
require "socket"

module EpicAuth
  # Cross-platform hardware identifier (HWID) resolution.
  module HWID
    module_function

    # Returns a stable hardware identifier for the current machine.
    # On Windows it queries HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid (with SID fallback);
    # on Linux it reads /etc/machine-id; on macOS it queries IOPlatformSerialNumber.
    # Falls back to a deterministic 32-character SHA-256 fingerprint if platform queries fail.
    def current
      platform_id = platform_hwid
      return platform_id unless platform_id.nil? || platform_id.empty?

      fallback_hwid
    end

    def current_username
      username = ENV.fetch("USERNAME", nil)
      return username unless username.nil? || username.empty?

      username = ENV.fetch("USER", nil)
      return username unless username.nil? || username.empty?

      login = Etc.getlogin
      return login unless login.nil? || login.empty?

      "unknown_user"
    rescue StandardError
      "unknown_user"
    end

    def platform_hwid
      case RUBY_PLATFORM
      when /mswin|mingw|cygwin/i
        windows_hwid
      when /linux/i
        linux_hwid
      when /darwin/i
        macos_hwid
      end
    rescue StandardError
      nil
    end

    def windows_hwid
      # 1. Primary: Native Win32::Registry lookup (avoids spawning console windows).
      begin
        require "win32/registry"
        Win32::Registry::HKEY_LOCAL_MACHINE.open(
          'SOFTWARE\Microsoft\Cryptography',
          Win32::Registry::KEY_READ | 0x0100 # KEY_WOW64_64KEY
        ) do |reg|
          guid = reg["MachineGuid"].to_s.strip
          return guid unless guid.empty?
        end
      rescue LoadError, StandardError
        # Fall through to reg query / wmic fallback.
      end

      # 2. Fallback: reg query
      stdout, status = Open3.capture2("reg", "query", 'HKLM\SOFTWARE\Microsoft\Cryptography', "/v", "MachineGuid")
      if status.success?
        stdout.each_line do |line|
          next unless line.include?("MachineGuid")

          parts = line.split
          return parts[2].strip if parts.length >= 3 && !parts[2].strip.empty?
        end
      end

      # 3. Fallback: Windows user SID via wmic
      user = ENV.fetch("USERNAME", nil)
      if user && !user.empty?
        stdout, status = Open3.capture2("wmic", "useraccount", "where", "name='#{user}'", "get", "sid")
        if status.success?
          lines = stdout.lines.map(&:strip).reject(&:empty?)
          return lines[1] if lines.length >= 2 && lines[1].length > 10
        end
      end

      nil
    rescue StandardError
      nil
    end

    def linux_hwid
      %w[/etc/machine-id /var/lib/dbus/machine-id].each do |path|
        next unless File.readable?(path)

        id = File.read(path).strip
        return id if id.length > 10
      end
      nil
    rescue StandardError
      nil
    end

    def macos_hwid
      stdout, status = Open3.capture2("ioreg", "-rd1", "-c", "IOPlatformExpertDevice")
      return nil unless status.success?

      stdout.each_line do |line|
        next unless line.include?("IOPlatformSerialNumber")

        _, value = line.split("=", 2)
        next unless value

        serial = value.delete('"').strip
        return serial unless serial.empty?
      end
      nil
    rescue StandardError
      nil
    end

    def fallback_hwid
      hostname = begin
        Socket.gethostname
      rescue StandardError
        ""
      end
      if hostname.nil? || hostname.empty?
        hostname = ENV["COMPUTERNAME"] || ENV["HOSTNAME"] || "unknown_host"
      end

      payload = "#{hostname}|#{current_username}|#{RUBY_PLATFORM}"
      Crypto.sha256_hex(payload)[0, 32]
    end
  end
end
