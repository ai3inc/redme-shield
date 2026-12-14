# frozen_string_literal: true

module RedmeShield
  # The one place that opens an outgoing connection. Used only for the paired rule server (REDME_SHIELD_KEY_ID and
  # REDME_SHIELD_SECRET set), for `crawlers update` and for `init` pairing — never by an unpaired engine.
  # Redirects are not followed, the certificate is verified, and the answer is cut at `max_bytes`.
  module Http
    module_function

    # Returns { status:, headers: {lower-case name => value}, body:, error: }; status 0 = no answer.
    def request(method, url, headers, body, timeout_ms, max_bytes)
      require 'net/http'
      require 'uri'
      out = { status: 0, headers: {}, body: +'', error: '' }
      uri = URI.parse(url)
      local = %w[127.0.0.1 localhost].include?(uri.host.to_s.downcase)
      unless uri.is_a?(URI::HTTPS) || (uri.is_a?(URI::HTTP) && local)
        out[:error] = 'https only'
        return out
      end
      secs = [[timeout_ms.to_f, 200].max, 30_000].min / 1000.0
      http = ::Net::HTTP.new(uri.host, uri.port)
      http.use_ssl = uri.is_a?(URI::HTTPS)
      http.verify_mode = OpenSSL::SSL::VERIFY_PEER if http.use_ssl?
      http.open_timeout = secs
      http.read_timeout = secs
      http.write_timeout = secs
      http.max_retries = 0
      req = (method == 'POST' ? ::Net::HTTP::Post : ::Net::HTTP::Get).new(uri.request_uri)
      headers.each { |k, v| req[k] = v }
      req.body = body if method == 'POST'
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + secs
      http.start do |conn|
        conn.request(req) do |res|
          res.each_header { |k, v| out[:headers][k.downcase] = v if out[:headers].size < 64 }
          res.read_body do |chunk|
            raise IOError, 'RESPONSE_TOO_LARGE' if out[:body].bytesize + chunk.bytesize > max_bytes
            raise IOError, 'timeout' if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline

            out[:body] << chunk
          end
          out[:status] = res.code.to_i
        end
      end
      out[:body].force_encoding(Encoding::UTF_8)
      out
    rescue StandardError => e
      out[:status] = 0
      out[:body] = +''
      out[:error] = e.message == 'RESPONSE_TOO_LARGE' ? 'RESPONSE_TOO_LARGE' : "network: #{e.class.name.split('::').last}"[0, 60]
      out
    end
  end
end
