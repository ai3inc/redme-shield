# frozen_string_literal: true

module RedmeShield
  # The one place that opens an outgoing connection. Used only for the paired rule server (REDME_SHIELD_KEY_ID and
  # REDME_SHIELD_SECRET set), for `crawlers update` and for `init` pairing — never by an unpaired engine.
  # Redirects are not followed, the certificate is verified, and the answer is cut at `max_bytes`. One call has a
  # total time limit (connecting, the TLS handshake, the response headers and the body together), the header block is
  # at most HEAD_MAX_BYTES with at most HEAD_MAX_FIELDS header lines, at most INTERIM_MAX interim (1xx) responses are
  # accepted before the final one, and everything read from the connection for the call (chunk-size lines, trailers
  # and interim responses included) is at most `max_bytes` plus HEAD_MAX_BYTES. A call that goes past any of these is
  # closed and reported like a network error.
  module Http
    HEAD_MAX_BYTES = 64 * 1024
    HEAD_MAX_FIELDS = 100
    INTERIM_MAX = 3
    # A status line as Net::HTTP reads it (the version may be left out, any white space may separate the parts), so
    # that a response counts as interim here exactly when Net::HTTP waits for the next one.
    STATUS_RX = %r{\AHTTP(?:/\d+\.\d+)?\s+(\d{3})(?:\s|\z)}in

    # What a call ran into: the message says which limit.
    class Breach < StandardError; end

    # Counts what is read before the final response head is complete, and stops the call when a limit is passed. It
    # only counts: the head itself is read and understood by Net::HTTP. The first line is kept whole (the head is
    # cut at HEAD_MAX_BYTES anyway) because the white space in it can be any length.
    class Head
      def initialize
        @bytes = 0
        @interim = 0
        @done = false
        reset
      end

      def done?
        @done
      end

      def feed(data)
        return if @done

        data.each_byte do |b|
          @bytes += 1
          raise Breach, 'header block too large' if @bytes > HEAD_MAX_BYTES

          if b == 10
            end_of_line
            break if @done
          else
            @blank = @len.zero? && b == 13
            @first << b if @lines.zero?
            @len += 1
          end
        end
      end

      private

      def reset
        @lines = 0
        @len = 0
        @blank = false
        @first = String.new(encoding: Encoding::BINARY)
      end

      def end_of_line
        blank = @len.zero? || (@len == 1 && @blank)
        @len = 0
        @blank = false
        if !blank
          @lines += 1
          raise Breach, 'too many headers' if @lines > HEAD_MAX_FIELDS + 1 # the status line and the headers
        elsif @lines.positive?
          # The end of a head: an interim response (1xx) is followed by another one, anything else is the answer.
          m = STATUS_RX.match(@first)
          code = m ? m[1].to_i : 0
          if code >= 100 && code < 200
            @interim += 1
            raise Breach, 'too many interim responses' if @interim > INTERIM_MAX

            reset
          else
            @done = true
          end
        end
      end
    end

    # Stands in for the socket Net::HTTP reads from. Every read is checked against the time limit of the call and
    # counted: against the limit of the whole call, and, until the final head is complete, against the limits of a head.
    class Guard
      # What Net::HTTP waits on: the wait is never longer than what is left of the call.
      class Wait
        def initialize(io, deadline)
          @io = io
          @deadline = deadline
        end

        def wait_readable(timeout = nil)
          @io.wait_readable(left(timeout))
        end

        def wait_writable(timeout = nil)
          @io.wait_writable(left(timeout))
        end

        def inspect
          @io.inspect
        end

        private

        def left(timeout)
          rest = [@deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC), 0].max
          timeout.nil? ? rest : [timeout, rest].min
        end
      end

      def initialize(io, deadline, limit)
        @io = io
        @deadline = deadline
        @limit = limit
        @total = 0
        @head = Head.new
        @wait = Wait.new(io.to_io, deadline)
      end

      def read_nonblock(len, buf = nil, exception: true)
        check
        data = @io.read_nonblock(len, buf, exception: exception)
        if data.is_a?(String)
          @total += data.bytesize
          raise Breach, 'RESPONSE_TOO_LARGE' if @total > @limit

          @head.feed(data) unless @head.done?
        end
        data
      end

      def write_nonblock(data, exception: true)
        check
        @io.write_nonblock(data, exception: exception)
      end

      def to_io
        @wait
      end

      def method_missing(name, *args, &block)
        @io.respond_to?(name) ? @io.public_send(name, *args, &block) : super
      end
      ruby2_keywords :method_missing

      def respond_to_missing?(name, include_private = false)
        @io.respond_to?(name, include_private) || super
      end

      private

      def check
        raise Breach, 'time limit' if Process.clock_gettime(Process::CLOCK_MONOTONIC) > @deadline
      end
    end

    # Connecting and the TLS handshake ran out of the time limit of the call.
    class Late < Breach; end

    module_function

    # Returns { status:, headers: {lower-case name => value}, body:, error: }; status 0 = no answer.
    def request(method, url, headers, body, timeout_ms, max_bytes)
      require 'net/http'
      require 'timeout'
      require 'uri'
      out = { status: 0, headers: {}, body: +'', error: '' }
      uri = URI.parse(url)
      local = %w[127.0.0.1 localhost].include?(uri.host.to_s.downcase)
      unless uri.is_a?(URI::HTTPS) || (uri.is_a?(URI::HTTP) && local)
        out[:error] = 'https only'
        return out
      end
      secs = [[timeout_ms.to_f, 200].max, 30_000].min / 1000.0
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + secs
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
      begin
        # Connecting and the TLS handshake are inside the time limit of the call, not a time of their own on top of it.
        begin
          Timeout.timeout(secs, Late) { http.start }
        rescue Late
          raise Breach, 'time limit'
        end
        guard(http, deadline, max_bytes + HEAD_MAX_BYTES)
        http.request(req) do |res|
          res.each_header { |k, v| out[:headers][k.downcase] = v if out[:headers].size < 64 }
          res.read_body do |chunk|
            raise IOError, 'RESPONSE_TOO_LARGE' if out[:body].bytesize + chunk.bytesize > max_bytes
            raise Breach, 'time limit' if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline

            out[:body] << chunk
          end
          out[:status] = res.code.to_i
        end
      ensure
        begin
          http.finish if http.started?
        rescue StandardError
          nil # the connection is closed; what went wrong before is what is reported
        end
      end
      out[:body].force_encoding(Encoding::UTF_8)
      out
    rescue StandardError => e
      out[:status] = 0
      out[:body] = +''
      out[:error] = if e.message == 'RESPONSE_TOO_LARGE' then 'RESPONSE_TOO_LARGE'
                    elsif e.is_a?(Breach) then "network: #{e.message}"[0, 60]
                    else "network: #{e.class.name.split('::').last}"[0, 60]
                    end
      out
    end

    # Puts the checks between Net::HTTP and its socket. Nothing is sent yet when this runs. If the connection is not
    # built the way this expects (a different Ruby), the call fails rather than runs without the limits.
    def guard(conn, deadline, limit)
      sock = conn.instance_variable_get(:@socket)
      io = sock.respond_to?(:io) ? sock.io : nil
      raise Breach, 'limits cannot be applied' if io.nil?

      sock.instance_variable_set(:@io, Guard.new(io, deadline, limit))
    end
  end
end
