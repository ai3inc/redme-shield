# frozen_string_literal: true

module RedmeShield
  # Rack middleware. Put it first:
  #
  #   use RedmeShield::Middleware                                    # config.ru, Sinatra
  #   config.middleware.insert_before 0, RedmeShield::Middleware     # Rails (the Railtie does this for you)
  #
  # Options are those of RedmeShield::Shield (mode:, trusted_proxies:, …); without any, REDME_SHIELD_* is read from
  # the environment. Pass `shield:` to share one engine between several mounts.
  class Middleware
    attr_reader :shield

    def initialize(app, shield: nil, **opts)
      @app = app
      @shield = shield || Shield.from_env(**opts)
    end

    def call(env)
      return @app.call(env) if @shield.disabled

      ctx = nil
      begin
        # Every string of the request is taken as the bytes it holds (see RedmeShield.bin): one that is tagged UTF-8
        # but is not valid UTF-8 is judged like the same bytes from a web server, not by an error that lets it through.
        headers = {}
        env.each do |k, v|
          next unless v.is_a?(String)

          if k.start_with?('HTTP_')
            headers[RedmeShield.bin(k)[5..].downcase.tr('_', '-')] = RedmeShield.bin(v)
          elsif %w[CONTENT_TYPE CONTENT_LENGTH].include?(k)
            headers[k.downcase.tr('_', '-')] = RedmeShield.bin(v)
          end
        end
        # The two parts are joined as the bytes they are: one that is valid UTF-8 and one that is not cannot be joined as text.
        script = RedmeShield.bin(env['SCRIPT_NAME']).b
        whole = RedmeShield.bin((script << RedmeShield.bin(env['PATH_INFO']).b).force_encoding(Encoding::UTF_8))
        long = whole.length > MAX_PATH
        path = RedmeShield.decode_path(whole)
        path = '/' if path.empty?
        ip, scope = @shield.resolve_client(env['REMOTE_ADDR'], headers)
        method = RedmeShield.bin(env['REQUEST_METHOD'])
        ctx = [ip, scope, path, method, headers['host'].to_s, RedmeShield.bin(env['QUERY_STRING']), headers['user-agent'].to_s, headers]
        dec = @shield.decide_request(method: method, path: path, query: ctx[5], host: ctx[4], client_ip: ip, client_scope: scope, headers: headers, req: env, _long: long)
        if dec
          h = dec.headers.dup
          return [304, h, []] if dec.status == 200 && RedmeShield.decoy_held?(method, headers, h)

          h['content-type'] = dec.content_type
          h['content-length'] = dec.body.bytesize.to_s
          return [dec.status, h, method == 'HEAD' ? [] : [dec.body]]
        end
      rescue StandardError
        ctx = nil # strict fail-open: the application answers as if the engine were not there
      end
      response = @app.call(env)
      if ctx
        status = response[0].to_i
        @shield.note_response(status, ctx[0], ctx[1], ctx[2], method: ctx[3], host: ctx[4], query: ctx[5], ua: ctx[6], headers: ctx[7]) if [404, 401].include?(status)
      end
      response
    end
  end
end
