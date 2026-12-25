# frozen_string_literal: true

$LOAD_PATH.unshift File.expand_path("../lib", __dir__)

require "minitest/autorun"
require "json"
require "openssl"
require "socket"
require "uri"
require "epicauth"

# Lightweight local HTTP stub server using Ruby stdlib TCPServer.
# Generates a fresh Ed25519 keypair per test and signs responses identically to EpicAuth API v1.3.
class SignedTestServer
  attr_reader :base_url, :public_key_hex, :private_key

  def initialize(&handler)
    @handler = handler
    @private_key = OpenSSL::PKey.generate_key("ED25519")
    @public_key_hex = extract_raw_public_key(@private_key).unpack1("H*")
    @server = TCPServer.new("127.0.0.1", 0)
    @port = @server.addr[1]
    @base_url = "http://127.0.0.1:#{@port}/api/1.3/"
    @running = true
    @thread = Thread.new { accept_loop }
  end

  def close
    @running = false
    @server.close unless @server.closed?
    @thread.join(2)
  rescue StandardError
    nil
  end

  private

  def extract_raw_public_key(pkey)
    if pkey.respond_to?(:raw_public_key)
      pkey.raw_public_key
    else
      # Last 32 bytes of Ed25519 SPKI DER are the raw public key.
      pkey.public_to_der[-32, 32]
    end
  end

  def accept_loop
    while @running
      begin
        socket = @server.accept
      rescue IOError, Errno::EBADF
        break
      end

      Thread.new(socket) { |conn| handle_connection(conn) }
    end
  end

  def handle_connection(socket)
    request_line = socket.gets
    return unless request_line

    headers = {}
    while (line = socket.gets)
      line = line.strip
      break if line.empty?

      key, value = line.split(":", 2)
      headers[key.downcase] = value.to_s.strip if key
    end

    content_length = headers["content-length"].to_i
    body = content_length.positive? ? socket.read(content_length).to_s : ""
    form = URI.decode_www_form(body).to_h

    result = @handler.call(form, headers)
    status = result.fetch(:status, 200)
    resp_body = result.fetch(:body, "{}").to_s
    sign = result.fetch(:sign, true)
    custom_headers = (result[:headers] || {}).dup

    if sign
      ts = (result[:timestamp] || Time.now.utc.to_i).to_s
      sig = @private_key.sign(nil, ts.b + resp_body.b).unpack1("H*")
      custom_headers["x-signature-timestamp"] ||= ts
      custom_headers["x-signature-ed25519"] ||= sig
    end

    custom_headers["Content-Type"] ||= "application/json"
    custom_headers["Content-Length"] = resp_body.bytesize.to_s
    custom_headers["Connection"] = "close"

    header_lines = custom_headers.map { |k, v| "#{k}: #{v}" }.join("\r\n")
    socket.write("HTTP/1.1 #{status} OK\r\n#{header_lines}\r\n\r\n#{resp_body}")
  rescue StandardError
    nil
  ensure
    socket.close unless socket.closed?
  end
end
