# frozen_string_literal: true

require_relative 'http'
require_relative 'shared_state'
require_relative 'cloud'
require_relative 'known_crawlers'

module RedmeShield
  # One engine per process. Thread-safe: all mutable state is guarded by one re-entrant lock that is never held while
  # a hook of yours (is_protected, on_event, logger, real_path) runs. In a forking server (Puma cluster, Unicorn)
  # every worker has its own quarantine table unless `state_dir` is set, exactly like one process of the other engines.
  class Shield
    include Cloud
    include KnownCrawlers

    attr_reader :base, :key_id, :disabled, :cloud_enabled, :mode, :mirage_mode, :trust_proxy, :trust_proxy_hops,
                :client_ip_header, :refresh_ms, :timeout_ms, :quarantine_ttl_ms, :lists_max_stale_ms, :require_signed_lists
    attr_accessor :last_error

    # What a hook of the application (is_protected, real_path, on_event, logger) may raise without breaking the request.
    HOOK_ERRORS = [StandardError, ScriptError, SecurityError, SystemStackError].freeze

    def initialize(**opts)
      env = ENV
      @lock = Monitor.new
      @clock = opts[:clock].respond_to?(:call) ? opts[:clock] : nil
      @on_event = opts[:on_event].respond_to?(:call) ? opts[:on_event] : nil
      @logger = opts[:logger].respond_to?(:call) ? opts[:logger] : nil
      @quiet = RedmeShield.env_flag(env['REDME_SHIELD_QUIET'])
      @warned = {}
      @base = (opts[:url] || 'https://redme.ai').to_s.sub(%r{/+\z}, '')
      @key_id = opts[:key_id].to_s.strip
      @sec = opts[:secret].to_s.strip
      # Canary key. With REDME_SHIELD_SEED (or a pairing secret) every process of the installation derives the same
      # key, so a canary handed out by one worker is recognised by all of them and after a restart. Without either,
      # the key is random per process. The seed itself is never logged, reported or exposed through stats.
      seed = (opts.key?(:seed) ? opts[:seed] : env['REDME_SHIELD_SEED']).to_s.strip
      @seeded = seed.length >= 16
      seed_ignored = !seed.empty? && !@seeded
      key_base = @seeded ? seed : @sec
      @ck = key_base.empty? ? SecureRandom.random_bytes(32) : OpenSSL::HMAC.digest('SHA256', key_base, 'redme-shield/v1/canary')
      b = OpenSSL::HMAC.digest('SHA256', @ck, 'prefix').bytes
      az = 'abcdefghijklmnopqrstuvwxyz'
      an = 'abcdefghijklmnopqrstuvwxyz0123456789'
      @pfx = (az[b[0] % 26] + an[b[1] % 36] + an[b[2] % 36] + an[b[3] % 36]).freeze
      @pfx_u = "#{@pfx}_".freeze
      # A canary in the form this installation writes them (the prefix, `_` or an encoded one, 32 hex digits), whether or not it is one.
      @look_alike = Regexp.new("#{Regexp.escape(@pfx)}(?:_|%5[fF])[0-9a-f]{32}", Regexp::NOENCODING)
      @issued = {}
      # Emergency switch: REDME_SHIELD_DISABLED=1 turns the middleware into a pass-through (no rules, no network).
      @disabled = opts[:disabled] == true || RedmeShield.env_flag(env['REDME_SHIELD_DISABLED'])
      @cloud_enabled = !@base.empty? && !@key_id.empty? && !@sec.empty? && !@disabled
      @mode = opts[:mode].to_s == 'observe' ? 'observe' : 'enforce'
      @mirage_mode = %w[off observe deceive].include?(opts[:mirage_mode].to_s) ? opts[:mirage_mode].to_s : 'deceive'
      @trust_proxy = opts[:trust_proxy] != false
      hops_raw = opts.key?(:trust_proxy_hops) ? opts[:trust_proxy_hops] : env['REDME_SHIELD_TRUST_PROXY_HOPS']
      hops = Float(hops_raw.to_s, exception: false)
      @trust_proxy_hops = hops && hops.finite? && hops.floor >= 1 ? [hops.floor, 16].min : 1
      proxies = opts.key?(:trusted_proxies) && !opts[:trusted_proxies].nil? ? opts[:trusted_proxies] : RedmeShield.env_list(env['REDME_SHIELD_TRUSTED_PROXIES'])
      proxies = [] unless proxies.is_a?(Array)
      @trusted_proxies = proxies.empty? ? nil : IpSet.build(proxies.reject { |p| %w[private loopback].include?(p) })
      @trust_private_peers = @trusted_proxies.nil? || proxies.include?('private') || proxies.include?('loopback')
      @tp_has_ranges = !@trusted_proxies.nil? && @trusted_proxies.size.positive?
      @obs = { single: 0, chain: 0, first: 0, distinct: {}, cdn: false, done: false }
      @path_words = (opts.key?(:telemetry_paths) ? opts[:telemetry_paths] : env['REDME_SHIELD_TELEMETRY_PATHS']).to_s.strip.downcase != 'shape'
      @client_ip_header = (opts.key?(:client_ip_header) ? opts[:client_ip_header] : env['REDME_SHIELD_CLIENT_IP_HEADER']).to_s.strip.downcase[0, 64]
      # "Explicit" = the operator told us the proxy topology. Only then is a forwarded address trusted outright.
      @explicit_proxy = !@trusted_proxies.nil? || !@client_ip_header.empty? || !hops_raw.to_s.strip.empty?
      @refresh_ms = [10_000, (opts[:refresh_ms] || 30_000).to_i].max
      @timeout_ms = [[(opts[:timeout_ms] || 1500).to_i, 200].max, 5000].min
      @quarantine_ttl_ms = [[(opts[:quarantine_ttl_ms] || 1_800_000).to_i, 10_000].max, MAX_QUARANTINE_MS].min
      stale = opts.key?(:lists_max_stale_ms) ? opts[:lists_max_stale_ms] : env['REDME_SHIELD_LISTS_MAX_STALE_MS']
      @lists_max_stale_ms = stale.nil? || stale.to_s.empty? ? 86_400_000 : [0, stale.to_i].max
      # Rule updates are signed by default: a rules document without a valid response signature is refused as a whole
      # (require_signed_lists: false / REDME_SHIELD_REQUIRE_SIGNED_LISTS=0 switches that off: the 6.4.0 behaviour).
      @require_signed_lists = opts[:require_signed_lists] != false && !OFF_WORDS.include?(env['REDME_SHIELD_REQUIRE_SIGNED_LISTS'].to_s.strip.downcase)
      @extra_decoys = {}
      (opts[:extra_decoys] || {}).each { |k, v| @extra_decoys[k.to_s.downcase] = v.to_s if k.to_s.start_with?('/') }
      allow_paths = opts.key?(:allow_paths) && !opts[:allow_paths].nil? ? opts[:allow_paths] : RedmeShield.env_list(env['REDME_SHIELD_ALLOW_PATHS'])
      @allow_paths = allow_paths.select { |p| p.is_a?(String) && p.start_with?('/') }.map(&:downcase).first(64)
      @allow_ips = IpSet.build(opts.key?(:allow_ips) && !opts[:allow_ips].nil? ? opts[:allow_ips] : RedmeShield.env_list(env['REDME_SHIELD_ALLOW_IPS']))
      @is_protected = opts[:is_protected].respond_to?(:call) ? opts[:is_protected] : nil
      tt = (opts.key?(:test_token) ? opts[:test_token] : env['REDME_SHIELD_TEST_TOKEN']).to_s
      @test_digest = tt.length >= 16 ? OpenSSL::Digest::SHA256.digest(tt) : nil

      @lists = compile_lists({})
      @quarantine = {}
      @quarantine_scoped = {}
      @q_sub = Hash.new(0)
      @q_swept = nil
      @imported = {} # entries taken from the shared state => when their file was last looked at
      @pending_probes = {}
      @etag = ''
      @last_error = nil
      @sbom_sent_at = 0
      @sbom_try = nil
      @started = now_ms
      @cloud = { state: @cloud_enabled ? 'starting' : 'off', fails: 0, paused_until: 0, last_ok: 0, lists_ok: 0, lists_expired: false, next_refresh: 0, signed_lists: false, skew_s: nil,
                 signed_at: @started, recheck_ms: (45 + (rand * 30)) * 60_000 }
      @ev_tokens = 20.0
      @ev_refill = now_ms
      @ev_seen = {}
      @c = Hash.new(0)
      @by_rule = { 'canary' => 0, 'quarantine' => 0, 'blocklist' => 0, 'ua' => 0, 'decoy' => 0 }
      @would_by_rule = { 'canary' => 0, 'quarantine' => 0, 'blocklist' => 0, 'ua' => 0, 'decoy' => 0 }
      @top_paths = {}
      @samples = []
      @proxy_seen = {}
      @sbom_enabled = !%w[0 false off no].include?((env['REDME_SHIELD_SBOM'] || '1').strip.downcase)
      @transport = opts[:transport].respond_to?(:call) ? opts[:transport] : Http.method(:request)

      if opts.key?(:mode) && !opts[:mode].nil? && !%w[observe enforce].include?(opts[:mode].to_s)
        log('warn', 'bad_mode', %(Unknown mode "#{opts[:mode].to_s[0, 20]}" (expected "observe" or "enforce"); running in enforce mode.))
      end
      # Settings that are only safe when the origin cannot be reached except through the declared proxy.
      if !@client_ip_header.empty? && !@tp_has_ranges
        log('warn', 'header_no_ranges', "client_ip_header=#{@client_ip_header} is set without proxy ranges in trusted_proxies: the header is accepted from any private-address peer. This is safe only if your proxy overwrites that header and nothing else can reach the app; otherwise whoever reaches the proxy can name any address as the client. Declare the proxy/CDN ranges in trusted_proxies.")
      end
      if @explicit_proxy && @trusted_proxies.nil? && @trust_proxy_hops >= 2
        log('warn', 'hops_multi', "trust_proxy_hops=#{@trust_proxy_hops} assumes every request passed all #{@trust_proxy_hops} proxies. Anyone who can connect to the last proxy directly can forge the client address (and get a third party quarantined). Let only your CDN reach the origin, or declare its ranges in trusted_proxies instead.")
      end
      br = opts[:block_response].is_a?(Hash) ? opts[:block_response] : {}
      st = br[:status]
      @forbidden = Decision.new(
        st.is_a?(Integer) && st >= 400 && st <= 599 ? st : 403,
        (br[:content_type] || 'text/plain; charset=utf-8').to_s[0, 120],
        (br.key?(:body) && !br[:body].nil? ? br[:body] : 'Forbidden').to_s[0, 65_536],
        NO_STORE
      ).freeze
      @decoy_notice = (opts.key?(:decoy_notice) ? opts[:decoy_notice] : env['REDME_SHIELD_DECOY_NOTICE']).to_s.gsub(/[^\x20-\x7e]/, ' ')[0, 200].to_s.strip
      pick = lambda do |v, name, allowed, dflt|
        x = (v.nil? ? env[name] : v).to_s.strip.downcase
        allowed.include?(x) ? x : dflt
      end
      @scanner_ua = pick.call(opts[:scanner_ua], 'REDME_SHIELD_SCANNER_UA', %w[off observe block], 'observe')
      @burst = pick.call(opts[:burst], 'REDME_SHIELD_BURST', %w[off observe quarantine], 'observe')
      bt = opts[:burst_threshold].to_i
      @burst_threshold = [[bt.zero? ? 120 : bt, 10].max, 100_000].min
      @ua_scope = pick.call(opts[:quarantine_scope], 'REDME_SHIELD_QUARANTINE_SCOPE', %w[ip ip+ua], 'ip') == 'ip+ua'
      @escalate = opts[:quarantine_escalate] == true || RedmeShield.env_flag(env['REDME_SHIELD_QUARANTINE_ESCALATE'])
      @mask_ips = opts[:mask_ips] == true || RedmeShield.env_flag(env['REDME_SHIELD_MASK_IPS'])
      @strikes = {}
      @scanner_seen = {}
      @ua_sig = {}
      @bursts = {}
      @recent = []
      t = now_ms
      @vis = { quarantined: [], qn: 0, decoy: 0, canary: 0, seen: 0, scanner: 0, scanner_req: 0, burst: 0, refused: 0, crawler: 0, tokens: 30.0, refill: t, suppressed: 0, timer: nil,
               b_canary: { tokens: 10.0, refill: t }, b_quarantine: { tokens: 10.0, refill: t }, b_crawler: { tokens: 10.0, refill: t } }
      @cv = { scanner_ua: 0, bursts: 0, canary_seen: 0, decoy_browser: 0 }
      # Paths the application serves itself are never decoys (see real_path?).
      @real_path = opts[:real_path].respond_to?(:call) ? opts[:real_path] : nil
      @public_dir = opts[:public_dir].to_s.sub(%r{/+\z}, '')
      dir = (opts.key?(:state_dir) ? opts[:state_dir] : env['REDME_SHIELD_STATE_DIR']).to_s
      @shared = dir.empty? || @disabled ? nil : SharedState.new(dir)
      init_crawlers(opts)
      log('warn', 'seed_short', 'REDME_SHIELD_SEED is shorter than 16 characters and was ignored.') if seed_ignored
      if !@seeded && @sec.empty? && !@disabled
        log('warn', 'no_seed', 'REDME_SHIELD_SEED is not set: canary tokens are tied to this process, so a token handed out by one worker or before a restart is not recognised by another. Run `bundle exec redme-shield init` (it writes a seed to .env) or set REDME_SHIELD_SEED to a random string of 32+ characters, the same for every instance.')
      end
      log('warn', 'disabled', 'REDME_SHIELD_DISABLED is set: every request passes through untouched.') if @disabled
      @bg_pid = nil
      @bg = nil
      @closed = false
      # No thread is started here: a forking server (Puma cluster, Unicorn) builds the app before it forks, and a
      # thread does not survive the fork. The background thread starts with the first request each process handles.
      @background = opts[:background] != false
    end

    # Reads REDME_SHIELD_* from the environment. A `.env` in the working directory is read first for REDME_SHIELD_*
    # values that are not set yet (pass env_file: false to skip it, or a path to read another file).
    def self.from_env(**overrides)
      env_file = overrides.key?(:env_file) ? overrides.delete(:env_file) : '.env'
      RedmeShield.load_env(env_file) if env_file
      o = { url: ENV['REDME_SHIELD_URL'].to_s.empty? ? 'https://redme.ai' : ENV['REDME_SHIELD_URL'], key_id: ENV['REDME_SHIELD_KEY_ID'].to_s, secret: ENV['REDME_SHIELD_SECRET'].to_s }
      mode = ENV['REDME_SHIELD_MODE'].to_s.strip.downcase
      mirage = ENV['REDME_SHIELD_MIRAGE'].to_s.strip.downcase
      o[:mode] = mode unless mode.empty?
      o[:mirage_mode] = mirage unless mirage.empty?
      new(**o.merge(overrides))
    end

    def close
      # Give reports already queued a short, bounded chance to leave before the sole cloud thread stops. A stalled
      # transport may make this wait reach twice CLOSE_DRAIN_S, never longer; closing never waits for a new rule update.
      if @cloud_enabled && @background
        @closing_deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + RedmeShield::Cloud::CLOSE_DRAIN_S
        start_background
        flush_probes
        until @lock.synchronize { @jobs.to_a.empty? } || !close_drain?
          sleep(0.01)
        end
        @bg&.join(RedmeShield::Cloud::CLOSE_DRAIN_S)
      end
      @closed = true
      @bg&.kill
      @bg = nil
      t = @vis[:timer]
      @vis[:timer] = nil
      t&.kill
    end

    def now_ms
      @clock ? @clock.call.to_f : Process.clock_gettime(Process::CLOCK_MONOTONIC, :float_millisecond)
    end

    def prefix
      @pfx
    end

    def log(level, code, msg)
      @lock.synchronize do
        return if @warned.key?(code)

        @warned[code] = true
      end
      notify({ type: 'log', level: level, code: code, message: msg })
      return if @quiet

      begin
        @logger ? @logger.call(level, "[redme-shield] #{msg}", { code: code }) : warn("[redme-shield] #{msg}")
      rescue *HOOK_ERRORS
        nil # a logger must never break the host app
      end
    end

    def notify(evt)
      return unless @on_event

      begin
        @on_event.call(evt)
      rescue *HOOK_ERRORS
        nil # callbacks must never break the host app
      end
    end

    def h(label)
      OpenSSL::HMAC.hexdigest('SHA256', @ck, label)
    end

    # A canary is `<prefix>_<nonce><mac>`: the prefix and the MAC key come from the seed (different for every
    # installation), the nonce from the requester and the path (each requester gets its own stable value, and the
    # token says nothing about when it was issued).
    def token(ip, path)
      nonce = h("n|#{ip}|#{path}")[0, 12]
      unless ip.empty?
        @lock.synchronize do
          @issued.delete(@issued.first[0]) if @issued.size >= 4096
          @issued[nonce] = ip
        end
      end
      "#{@pfx_u}#{nonce}#{h("m|#{nonce}")[0, 20]}"
    end

    def mint_canary(ip, kind = 'env')
      k = kind.to_s
      token(Net.clean_ip(ip), (k.empty? ? 'env' : k).downcase[0, 64])
    end

    # Searched for by position: every `<prefix>_` occurrence (up to the budget, within the first CANARY_SCAN_BYTES)
    # is checked. Returns the nonce of a valid token, or ''. `budget` is [candidates, prefixes]: a request has one
    # budget for candidates in the form of a canary (each costs keyed hashes) and one for places where only the prefix
    # stands (each costs a comparison). Without the second number (nil), every occurrence costs one candidate.
    def canary_in(text, budget)
      t = text.bytesize > CANARY_SCAN_BYTES ? text.byteslice(0, CANARY_SCAN_BYTES) : text
      t = t.b
      i = t.index(@pfx_u)
      while i && budget[0].positive?
        body = t[i + 5, 32]
        shaped = !body.nil? && body.length == 32 && /\A[0-9a-f]{32}\z/.match?(body)
        if shaped || budget[1].nil?
          budget[0] -= 1
        else
          budget[1] -= 1
          break if budget[1] <= 0
        end
        if shaped
          nonce = body[0, 12]
          return nonce if OpenSSL.fixed_length_secure_compare(body[12, 20], h("m|#{nonce}")[0, 20])
        end
        i = t.index(@pfx_u, i + 5)
      end
      ''
    end

    def verify_canary(text)
      !canary_in(text.to_s, [CANARY_MAX_WINDOWS]).empty?
    end

    # What a browser writes in Sec-Fetch-Site, and in Origin (a scheme, "://" and a host, or "null"). Whitespace as a
    # header value reaches us (bytes): the ASCII ones and the no-break space, as the Node.js engine counts it.
    SEC_FETCH_SITE_VALUES = %w[cross-site same-origin same-site none].freeze
    ORIGIN_RX = %r{\A(?:null|[a-z][a-z0-9+.-]{0,31}://[^ \t\n\v\f\r\xA0/]{1,255})\z}in
    HEADER_SPACE = Array.new(256) { |b| [0x20, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0xa0].include?(b) }.freeze
    BROWSER_HEADER_MAX = 300 # bytes: a longer value of one of the headers read here is taken as not there
    private_constant :SEC_FETCH_SITE_VALUES, :ORIGIN_RX, :HEADER_SPACE, :BROWSER_HEADER_MAX

    # The first value of a header that came more than once, as bytes; '' when it is not a string or longer than `max`.
    def first_header_value(v, max = nil)
      v = v.first if v.is_a?(Array)
      v.is_a?(String) && (max.nil? || v.bytesize <= max) ? v.b : ''
    end

    # `v` (bytes) without the white space at both ends. Each byte is looked at once: no pattern is run over a value
    # that the sender chose the length of.
    def trim_header_value(v)
      first = 0
      last = v.bytesize
      first += 1 while first < last && HEADER_SPACE[v.getbyte(first)]
      last -= 1 while last > first && HEADER_SPACE[v.getbyte(last - 1)]
      v.byteslice(first, last - first)
    end
    private :trim_header_value

    # True when the request was assembled by a web browser: it carries Sec-Fetch-Site or Origin in the form a browser
    # writes them, or (`page_load`) Upgrade-Insecure-Requests: 1, which a browser sends with a page load, also to
    # plain-http sites, where Sec-Fetch-Site is left out. A page, another site's or the application's own script
    # copying a value out of a link, can make a browser ask for any path and put a value into a URL, a cookie or a
    # Basic credential, so such a request does not prove who wanted it. Requests from tools carry none of these
    # headers. `page_load` is false where a page load cannot be the cause: a page cannot make a browser load a page
    # with a credential header of its own choosing (other than Basic, through the address).
    # A value of Sec-Fetch-Site, Origin or Upgrade-Insecure-Requests longer than BROWSER_HEADER_MAX bytes is taken as
    # not there: a browser writes none of them that long.
    def sent_by_browser?(headers, page_load = true)
      sfs = first_header_value(headers['sec-fetch-site'], BROWSER_HEADER_MAX)
      return true if !sfs.empty? && SEC_FETCH_SITE_VALUES.include?(trim_header_value(sfs).downcase)

      origin = first_header_value(headers['origin'], BROWSER_HEADER_MAX)
      return true if !origin.empty? && ORIGIN_RX.match?(trim_header_value(origin))

      page_load && trim_header_value(first_header_value(headers['upgrade-insecure-requests'], BROWSER_HEADER_MAX)) == '1'
    end

    # Where a replayed canary can arrive, and what it proves. Returns nil or [nonce, where]:
    #   'credential' — a header a client fills on purpose (Authorization, X-Api-Key, …). Only this quarantines.
    #   'url' | 'referer' | 'header' | 'browser' — a page on another site can make a visitor's browser send those,
    #                  so the caller may be a victim: the request is refused and reported, nobody is quarantined.
    #   'cookie'     — reported and nothing else: a cookie can be planted in a visitor's browser.
    def find_canary(headers, query, path)
      pfx = @pfx
      # One budget for the whole request: a request stuffed with look-alike tokens costs a fixed number of checks.
      budget = [CANARY_MAX_CHECKS, CANARY_MAX_PREFIXES]
      look = lambda do |v|
        next '' unless v.include?(pfx)

        v = v.b
        v = v.byteslice(0, CANARY_SCAN_BYTES) if v.bytesize > CANARY_SCAN_BYTES
        spent = budget[0] <= 0 || budget[1] <= 0
        hit = canary_in(v, budget)
        hit = canary_in(v.gsub(/%5f/i, '_'), budget) if hit.empty? && budget[0].positive? && v.include?('%5')
        # The budget is spent: the request holds eight values in the exact form of this installation's canaries that
        # are none, or its canary prefix hundreds of times. Nothing ordinary looks like that. It counts as a canary,
        # so that filling a request with look-alikes does not hide a real one behind them. That holds for the value
        # during which the budget ran out; a value after that counts when it holds a whole look-alike (the prefix,
        # `_` and a body in the form of a canary), and the four characters of the prefix alone, which ordinary text
        # can contain, do not.
        hit = CANARY_STUFFED if hit.empty? && (budget[0] <= 0 || budget[1] <= 0) && (!spent || @look_alike.match?(v))
        hit
      end
      weak = nil
      cookie = nil
      n = 0
      headers.each do |k, v|
        # Past the first headers only those that hold a credential are still looked at, so that a real canary cannot
        # be pushed out of sight with a row of other headers. The two budgets above bound the work either way.
        n += 1
        next if n > CANARY_MAX_HEADERS && !CREDENTIAL_HEADER_RX.match?(RedmeShield.bin(k.to_s))

        if v.is_a?(String)
          v = RedmeShield.bin(v)
        elsif v.is_a?(Array)
          v = v.map { |x| RedmeShield.bin(x).b }.join(', ')
        else
          next
        end
        next if v.bytesize < 37

        hit = look.call(v)
        if hit.empty? && %w[authorization proxy-authorization].include?(k) && v.bytesize <= 2048 && /\Abasic /i.match?(v)
          dec = begin
            v[6..].strip.unpack1('m')
          rescue StandardError
            ''
          end
          hit = look.call(dec) unless dec.to_s.empty?
        end
        next if hit.empty?

        if CREDENTIAL_HEADER_RX.match?(k) && k != 'cookie' && k != 'set-cookie'
          # Upgrade-Insecure-Requests counts for a Basic credential only (see sent_by_browser?).
          basic = %w[authorization proxy-authorization].include?(k) && /\Abasic /i.match?(v)
          return [hit, sent_by_browser?(headers, basic) ? 'browser' : 'credential']
        end

        if k == 'cookie'
          cookie = [hit, 'cookie']
        elsif weak.nil?
          weak = [hit, k == 'referer' ? 'referer' : 'header']
        end
      end
      return weak if weak

      query = RedmeShield.bin(query)
      path = RedmeShield.bin(path)
      hit = query.empty? ? '' : look.call(query)
      hit = look.call(path) if hit.empty? && !path.empty?
      return [hit, 'url'] unless hit.empty?

      cookie
    end

    # ---- quarantine ------------------------------------------------------------------------------------------------

    def q_evict(map, cap)
      return if map.size <= cap

      now = now_ms
      map.each { |k, exp| q_delete(map, k) if exp <= now }
      # Still full: drop the oldest quarter (insertion order) instead of wiping every entry at once.
      drop = map.size > cap ? (cap / 4.0).ceil : 0
      map.keys.first(drop).each { |k| q_delete(map, k) }
    end

    def q_delete(map, key)
      return if map.delete(key).nil?

      @imported.delete(key)
      return unless map.equal?(@quarantine)

      sub = Net.quarantine_subnet(key)
      return unless sub

      n = @q_sub[sub] - 1
      n.positive? ? @q_sub[sub] = n : @q_sub.delete(sub)
    end

    # Is there room for one more quarantine in the neighbourhood `sub` (at most MAX_PER_SUBNET)? When the count is at
    # the limit, the quarantines that have run out are dropped first (they stand in the table until their address
    # comes back or the table is full), at most once a second and over at most the 4096 entries the table holds.
    def q_room?(sub)
      return true if @q_sub[sub] < MAX_PER_SUBNET

      now = now_ms
      if @q_swept.nil? || now - @q_swept >= 1000
        @q_swept = now
        left = 4096
        @quarantine.each do |k, exp|
          q_delete(@quarantine, k) if exp <= now
          break if (left -= 1) <= 0
        end
      end
      @q_sub[sub] < MAX_PER_SUBNET
    end

    # `scope` narrows the quarantine to one forwarded client behind a shared address (CDN edge, corporate proxy)
    # whenever the proxy topology was not declared, so one probe can never lock out everyone behind that address.
    def quarantine_ip(raw_ip, ttl_ms = @quarantine_ttl_ms, raw_scope = '')
      ip = Net.clean_ip(raw_ip)
      return false if Net.protected_ip?(ip) || @allow_ips.include?(ip)
      return false if @crw[:on] && !crawler_of_internal(ip, false).empty? # last line of defence: a known crawler is never quarantined

      ttl = [[(ttl_ms.to_f.zero? ? @quarantine_ttl_ms : ttl_ms).to_f, 1000].max, MAX_QUARANTINE_MS].min
      scope = raw_scope.to_s.empty? ? '' : (raw_scope.start_with?('ua~') ? raw_scope : Net.clean_ip(raw_scope))
      # The address itself was tested above; from here on it goes by the name it is quarantined under (see Net.quarantine_key).
      name = Net.quarantine_key(ip)
      @lock.synchronize do
        if @escalate
          # Optional: first offence 2 minutes, second 10 minutes, then the full duration.
          n = @strikes[name] || 0
          @strikes.delete(@strikes.first[0]) if @strikes.size >= 4096 && n.zero?
          @strikes[name] = n + 1
          ttl = [ttl, n.zero? ? 120_000 : (n == 1 ? 600_000 : ttl)].min
        end
        if !scope.empty? && scope != ip
          key = "#{name}|#{scope_name(scope)}"
          fresh = !q_hit(@quarantine_scoped, key)
          q_evict(@quarantine_scoped, 2048)
          @quarantine_scoped[key] = now_ms + ttl
          @shared&.put(key, ttl)
          return fresh
        end
        fresh = !@quarantine.key?(name)
        if fresh
          # At most 64 quarantines in one IPv4 /24, and 64 quarantined /64s in one IPv6 /48.
          sub = Net.quarantine_subnet(name)
          if sub
            return false unless q_room?(sub)

            @q_sub[sub] += 1
          end
          q_evict(@quarantine, 4096)
        end
        @quarantine[name] = now_ms + ttl
        @shared&.put(name, ttl)
        fresh
      end
    end

    # The name a forwarded client goes by inside the name of a scoped quarantine.
    def scope_name(scope)
      scope.start_with?('ua~') ? scope : Net.quarantine_key(scope)
    end

    def q_hit(map, key)
      recheck = false
      @lock.synchronize do
        exp = map[key]
        if exp
          now = now_ms
          if exp > now
            # An entry that came from the shared state is looked at again while its client is being refused (at most
            # once a second): when its file is gone, another worker has lifted the quarantine.
            at = @imported[key]
            return true if at.nil? || now - at < 1000

            @imported[key] = now
            recheck = true
          else
            q_delete(map, key)
          end
        end
      end
      if recheck
        return true unless @shared&.gone?(key)

        @lock.synchronize { q_delete(map, key) }
        return false
      end
      # Another worker of this server may have quarantined the address (only with state_dir).
      left = @shared&.remaining_ms(key)
      return false unless left&.finite?

      # Whatever the shared state says, no quarantine read from it lasts longer than the longest one this engine sets.
      left = [left, MAX_QUARANTINE_MS].min

      @lock.synchronize do
        unless map.key?(key)
          if map.equal?(@quarantine)
            # Taken only while there is room in its neighbourhood, so that the count never passes the limit.
            sub = Net.quarantine_subnet(key)
            if sub
              return false unless q_room?(sub)

              @q_sub[sub] += 1
            end
          end
          q_evict(map, map.equal?(@quarantine) ? 4096 : 2048)
        end
        map[key] = now_ms + left
        @imported[key] = now_ms
      end
      true
    end

    # Lifts the quarantine of an address (of its /64 for an IPv6 address in global unicast space), the scoped ones that
    # name it, and with `state_dir` their entries in the shared folder.
    def unquarantine(ip)
      cip = Net.clean_ip(ip)
      return if cip.empty?

      name = Net.quarantine_key(cip)
      @lock.synchronize do
        q_delete(@quarantine, name)
        @quarantine_scoped.keys.each { |key| q_delete(@quarantine_scoped, key) if key.start_with?("#{name}|") }
      end
      @shared&.drop_owner(name)
    end

    # Why (if at all) this address would be refused, regardless of mode: 'quarantine' | 'blocklist' | ''.
    def ip_rule(cip, scope)
      block = @lists[:block]
      if cip.empty? || Net.protected_ip?(cip)
        return !scope.empty? && !Net.protected_ip?(scope) && block.include?(scope) ? 'blocklist' : ''
      end
      name = Net.quarantine_key(cip)
      return 'quarantine' if (@shared || !@quarantine.empty?) && q_hit(@quarantine, name)
      return 'quarantine' if !scope.empty? && (@shared || !@quarantine_scoped.empty?) && q_hit(@quarantine_scoped, "#{name}|#{scope_name(scope)}")
      return 'blocklist' if block.include?(cip)
      return 'blocklist' if !scope.empty? && !Net.protected_ip?(scope) && block.include?(scope)

      ''
    end

    # For the application: is this address (or e-mail address) quarantined or on the paired blocklist?
    def blocked(ip: '', email: '', scope: '')
      return false if @disabled

      cip = Net.clean_ip(ip)
      hit = false
      if !cip.empty? && !@allow_ips.include?(cip)
        rule = ip_rule(cip, scope.to_s.empty? ? '' : Net.clean_ip(scope))
        unless rule.empty?
          crawler = @crw[:on] && @mode == 'enforce' ? crawler_of_internal(cip, true) : ''
          if crawler.empty?
            hit = true
          else
            crawler_pass(crawler, rule, cip, '')
          end
        end
      end
      if !hit && !email.to_s.empty? && email.to_s.length <= MAX_EMAIL * 4
        if @lists[:email_hashes].key?(RedmeShield.email_hash(email))
          hit = true
        else
          dom = RedmeShield.canonical_email(email).split('@', -1)[1].to_s
          parts = dom.split('.', -1).last(8)
          (0...(parts.length - 1)).each do |i|
            if @lists[:domains].key?(parts[i..].join('.'))
              hit = true
              break
            end
          end
        end
      end
      @mode == 'enforce' ? hit : false
    rescue StandardError
      false # fail open
    end

    # ---- decoys ----------------------------------------------------------------------------------------------------

    def render_decoy(kind, ip, path)
      k = DECOY_KINDS.key?(kind) ? kind : (LEGACY_KINDS[kind] || 'env')
      content_type, variants = DECOY_KINDS[k]
      tpl = variants[h("tpl|#{path}")[0, 2].to_i(16) % variants.length]
      tok = token(ip, path)
      body = tpl.gsub('{T}', tok)
      if body.include?('{')
        body = body.gsub('{B}') { ["ci:#{tok}"].pack('m0') } if body.include?('{B}')
        body = body.gsub('{H}') { h("h|#{path}")[0, 40] } if body.include?('{H}')
        body = body.gsub('{N}') { !@decoy_notice.empty? && NOTICE_PREFIX[k] ? "#{NOTICE_PREFIX[k]}#{@decoy_notice}\n" : '' } if body.include?('{N}')
      end
      # Served the way a static file is: a stable validator and modification date (the same on every request and
      # on every instance that shares the seed). `private` keeps shared caches and CDNs from storing it.
      lm = Time.at(1_700_000_000 + (h("lm|#{path}")[0, 6].to_i(16) % 34_560_000)).utc.httpdate
      Decision.new(200, content_type, body, {
                     'etag' => %("#{body.bytesize.to_s(16)}-#{h("e|#{tok}")[0, 16]}"),
                     'last-modified' => lm,
                     'cache-control' => 'private, no-cache',
                     'x-robots-tag' => 'noindex, nofollow'
                   })
    end

    # True when the application itself serves this path, so no decoy rule may apply to it: the `real_path` hook says
    # so (the Rails integration asks the router), or it is an existing file under `public_dir`. A hook that raises
    # counts as "real": on doubt, a visitor is never answered with a decoy.
    def real_path?(path)
      if @real_path
        begin
          return true if @real_path.call(path) == true
        rescue *HOOK_ERRORS
          log('warn', 'real_path_hook', 'The real_path hook raised an exception; the path was treated as one the application serves (no decoy).')
          return true
        end
      end
      unless @public_dir.empty?
        return false if path.length > 1024 || path.include?("\0") || path.include?('..')

        return true if File.file?(File.join(@public_dir, path))
      end
      false
    rescue StandardError
      true
    end

    # What happened, for the operator: bounded callbacks, a ring of recent detections and one summary line a minute.
    def seen(type, ip, path, rule, crawler = '')
      evt = nil
      @lock.synchronize do
        v = @vis
        now = now_ms
        shown = if @mask_ips && !ip.empty?
                  ip.include?(':') ? "#{ip.split(':', -1).first(3).join(':')}::x" : ip.sub(/\.\d+\z/, '.x')
                else
                  ip
                end
        at = Time.now.utc.strftime('%Y-%m-%dT%H:%M:%S.%LZ')
        shown_path = event_path(path) # no control characters: the path goes into the operator's logs
        unless crawler.empty?
          # Crawler reports have a budget of their own, so they cannot use up the budget of other detections.
          b = v[:b_crawler]
          b[:tokens] = [10.0, b[:tokens] + ((now - b[:refill]) / 6000.0)].min
          b[:refill] = now
          if b[:tokens] < 1
            v[:suppressed] += 1
            return
          end
          b[:tokens] -= 1
          @recent.shift if @recent.length >= 20
          @recent << { at: at, type: type, ip: shown, path: shown_path, rule: rule, crawler: crawler }
          evt = { type: type, ip: shown, path: shown_path, rule: rule, crawler: crawler }
          next
        end
        if type != 'refused'
          @recent.shift if @recent.length >= 20
          @recent << { at: at, type: type, ip: shown, path: shown_path, rule: rule }
          # `canary_trip` and `quarantine` each have a small budget of their own, so a flood of cheaper events
          # cannot keep them from the operator.
          b = type == 'canary_trip' ? v[:b_canary] : (type == 'quarantine' ? v[:b_quarantine] : v)
          main = b.equal?(v)
          b[:tokens] = [main ? 30.0 : 10.0, b[:tokens] + ((now - b[:refill]) / (main ? 2000.0 : 6000.0))].min
          b[:refill] = now
          if b[:tokens] >= 1
            b[:tokens] -= 1
            evt = { type: type, ip: shown, path: shown_path, rule: rule }
          else
            v[:suppressed] += 1
          end
        end
        case type
        when 'quarantine'
          v[:quarantined] << shown if v[:quarantined].length < 5
          v[:qn] += 1
        when 'decoy_hit' then v[:decoy] += 1
        when 'canary_trip' then v[:canary] += 1
        when 'canary_seen' then v[:seen] += 1
        when 'scanner_ua' then v[:scanner] += 1
        when 'burst' then v[:burst] += 1
        else v[:refused] += 1
        end
        arm_summary
      end
      notify(evt) if evt
    end

    CONTROL_RX = /[\x00-\x1f\x7f]/
    private_constant :CONTROL_RX

    # The first 120 characters of a path, with each control character replaced by `?`.
    def event_path(path)
      RedmeShield.bin(path.to_s[0, 120]).gsub(CONTROL_RX, '?')
    end

    def arm_summary
      v = @vis
      return if v[:timer] || @quiet || @closed

      v[:timer] = Thread.new do
        sleep 60
        @lock.synchronize { v[:timer] = nil }
        flush_summary
      rescue StandardError
        nil
      end
    end

    def flush_summary
      line = @lock.synchronize do
        v = @vis
        next nil unless [v[:qn], v[:decoy], v[:canary], v[:seen], v[:scanner], v[:scanner_req], v[:burst], v[:refused], v[:crawler]].any?(&:positive?)

        watching = @mode == 'observe'
        parts = []
        parts << "#{v[:qn]} address(es) #{watching ? 'would have been quarantined' : 'quarantined'} (#{v[:quarantined].join(', ')}#{v[:qn] > v[:quarantined].length ? ', …' : ''})" if v[:qn].positive?
        parts << "#{v[:decoy]} decoy hit(s)" if v[:decoy].positive?
        parts << "#{v[:canary]} canary replay(s)" if v[:canary].positive?
        parts << "#{v[:seen]} request(s) carrying a canary in a URL, cookie or other non-credential place (refused, not quarantined)" if v[:seen].positive?
        parts << "#{v[:scanner_req]} request(s) with a scanner User-Agent (#{v[:scanner]} address(es) first seen this minute)" if v[:scanner_req].positive?
        parts << "#{v[:burst]} address(es) with a 404/401 burst" if v[:burst].positive?
        parts << "#{v[:refused]} request(s) refused" if v[:refused].positive?
        parts << "#{v[:crawler]} request(s) from known crawler addresses matched a rule and were let through" if v[:crawler].positive?
        %i[qn decoy canary seen scanner scanner_req burst refused crawler].each { |k| v[k] = 0 }
        v[:quarantined] = []
        "[redme-shield] last minute: #{parts.join(', ')}#{watching ? ' (observe mode: nothing was refused)' : ''}."
      end
      return unless line

      begin
        @logger ? @logger.call('info', line, { code: 'summary' }) : warn(line)
      rescue StandardError
        nil
      end
    end

    # 404 / 401 answers per address. Default: observe and report. Quarantine is opt-in (`burst: 'quarantine'`),
    # because a shared address or a page with broken asset links can produce the same pattern.
    # `browser`: the request was assembled by a browser (see sent_by_browser?). A page can make a visitor's browser ask
    # for any number of missing paths, so such a request is counted and reported, and never moves the address towards a
    # quarantine.
    def note_status(status, ip, scope, path, browser = false)
      return if (status != 404 && status != 401) || ip.to_s.empty? || @burst == 'off' || Net.protected_ip?(ip)

      name = Net.quarantine_key(ip)
      tell, act = @lock.synchronize do
        now = now_ms
        b = @bursts[name]
        if b.nil? || now - b[:t] > 60_000
          @bursts.delete(@bursts.first[0]) if b.nil? && @bursts.size >= 4096
          b = { t: now, n: 0, own: 0, told: false, acted: false }
          @bursts[name] = b
        end
        b[:n] += 1
        b[:own] += 1 unless browser
        tell = b[:n] >= @burst_threshold && !b[:told]
        act = !browser && b[:own] >= @burst_threshold && !b[:acted]
        b[:told] = true if tell
        b[:acted] = true if act
        [tell, act]
      end
      return unless tell || act

      crawler = @crw[:on] ? crawler_of_internal(ip, true) : ''
      if tell
        if crawler.empty?
          @lock.synchronize { @cv[:bursts] += 1 }
          seen('burst', ip, path, 'burst')
        else
          crawler_pass(crawler, 'burst', ip, path)
        end
      end
      return unless act && crawler.empty? && @burst == 'quarantine' && @mode == 'enforce' && !@allow_ips.include?(ip)

      seen('quarantine', ip, path, 'burst') if quarantine_ip(ip, @quarantine_ttl_ms, scope)
    end

    # ---- client address ----------------------------------------------------------------------------------------------

    # Trust boundary for the client address. Returns [ip, scope]:
    #   ip    — the address rules are applied to;
    #   scope — set when `ip` may be a shared intermediary (undeclared proxy/CDN); quarantine then covers only
    #           that forwarded client, and nobody else behind the shared address.
    # `headers`: lower-case names.
    def resolve_client(peer_raw, headers = {}, framework_ip = '')
      peer = Net.clean_ip(peer_raw)
      return [peer, ''] unless @trust_proxy

      peer_trusted = (@trusted_proxies && @trusted_proxies.include?(peer)) || (@trust_private_peers && (peer.empty? || Net.protected_ip?(peer)))
      xff = forwarded_text(headers['x-forwarded-for'])
      # When the header you name holds several values (a second header line, or a proxy that appends), the last one is
      # the one the nearest proxy wrote; anything before it came with the request.
      hdr_raw = @client_ip_header.empty? ? '' : forwarded_text(headers[@client_ip_header])
      hdr_ip = hdr_raw.empty? ? '' : Net.clean_ip(hdr_raw[((hdr_raw.rindex(',') || -1) + 1)..])
      if !hdr_ip.empty? && @tp_has_ranges && @trusted_proxies.include?(hdr_ip)
        # The named header ends in one of the declared proxies (it is a list the proxies append to): the client is the
        # right-most value that is not one of them. Without such a value the header says nothing.
        hdr_ip = ''
        rest = hdr_raw[0, [hdr_raw.rindex(',') || 0, 0].max]
        n = 0
        while !rest.empty? && n < 16
          n += 1
          i = rest.rindex(',')
          c = Net.clean_ip(rest[((i || -1) + 1)..])
          rest = i ? rest[0, i] : ''
          break if c.empty? # a value that is no address: what is left of it says nothing
          next if @trusted_proxies.include?(c)

          hdr_ip = c
          break
        end
        log('warn', 'header_holds_proxy', "#{@client_ip_header} (client_ip_header) ended in the address of one of the proxies declared in trusted_proxies. The right-most value that is not a declared proxy was taken as the client. Name a header in which your proxy puts the client address alone, if it sets one.")
      end

      unless peer_trusted
        # Direct client, or a proxy we were not told about. Forwarded values are claims, never identities.
        claimed = hdr_ip
        claimed = Net.clean_ip(xff[((xff.rindex(',') || -1) + 1)..]) if claimed.empty? && !xff.empty?
        claimed = Net.clean_ip(framework_ip) if claimed.empty? && !framework_ip.to_s.empty?
        if !claimed.empty? && claimed != peer
          note_proxy(peer, claimed)
          # Declared topology: this peer is not one of the operator's proxies, so its headers are ignored outright.
          return [peer, claimed] unless @explicit_proxy
        end
        return [peer, '']
      end
      unless hdr_ip.empty?
        # With proxy ranges declared, the client header counts only when the hop that handed it to our own
        # (private) infrastructure is inside those ranges. Without ranges, the header is taken from any trusted
        # peer: that is only safe when the proxy overwrites it and the app is reachable through that proxy alone.
        return [hdr_ip, ''] unless @tp_has_ranges

        edge = !peer.empty? && !Net.protected_ip?(peer) ? peer : ''
        rest = xff
        n = 0
        while edge.empty? && !rest.empty? && n < 16
          i = rest.rindex(',')
          c = Net.clean_ip(rest[((i || -1) + 1)..])
          rest = i ? rest[0, i] : ''
          edge = c if !c.empty? && !Net.protected_ip?(c)
          n += 1
        end
        return [hdr_ip, ''] if !edge.empty? && @trusted_proxies.include?(edge)

        log('warn', 'header_untrusted_hop', "A request carried #{@client_ip_header} but did not arrive through a declared proxy range; the header was ignored for it. If this is your CDN, its ranges are missing from trusted_proxies; if not, someone is reaching the origin directly — restrict the origin to the CDN ranges.")
      end
      if xff.empty?
        f = framework_ip.to_s.empty? ? '' : Net.clean_ip(framework_ip)
        return [f.empty? ? peer : f, '']
      end
      unless @explicit_proxy
        # Undeclared topology. Only the right-most entry was certainly appended by the proxy that connected to us; it
        # is the address rules apply to, even when it is private. If another entry precedes it, the right-most
        # address may itself be a CDN edge, so the preceding entry narrows the scope.
        ip = ''
        scope = ''
        rest = xff
        n = 0
        while !rest.empty? && n < 32
          n += 1
          i = rest.rindex(',')
          c = Net.clean_ip(rest[((i || -1) + 1)..])
          rest = i ? rest[0, i] : ''
          next if c.empty?

          if ip.empty?
            ip = c
          else
            scope = c if c != ip
            break
          end
        end
        return [peer, ''] if ip.empty?

        unless scope.empty?
          @lock.synchronize { @obs[:chain] += 1 }
          log('info', 'xff_chain', 'X-Forwarded-For shows more than one hop. Until trusted_proxies / trust_proxy_hops is set, IP quarantine is scoped to each forwarded client so users behind a shared proxy or CDN edge are never locked out together. If the extra hops are your own private-address proxies that each append the address they saw, declare trusted_proxies: ["private"]. Run `bundle exec redme-shield doctor` for the exact setting.')
          return [ip, scope]
        end
        observe_single_hop(ip, headers) unless @obs[:done]
        return [ip, '']
      end
      parts = xff.split(',', -1).map { |p| Net.clean_ip(p) }.reject(&:empty?)
      return [peer, ''] if parts.empty?

      if @trusted_proxies
        i = parts.length - 1
        hops = 1
        while i.positive? && hops < 16 && (@trusted_proxies.include?(parts[i]) || (@trust_private_peers && Net.protected_ip?(parts[i])))
          i -= 1
          hops += 1
        end
        return check_resolved(parts[i])
      end
      idx = parts.length - @trust_proxy_hops
      if idx.negative?
        log('warn', 'xff_short', "X-Forwarded-For carries fewer entries than trust_proxy_hops=#{@trust_proxy_hops}; a request reached the app without passing every declared proxy. Falling back to the socket address for such requests.")
        return [peer, '']
      end
      check_resolved(parts[idx])
    end

    # A forwarding header as one string: repeated lines joined, bytes (not characters) when it is not valid text, and
    # cut to the last MAX_XFF characters (the entries nearest to this server).
    def forwarded_text(raw)
      raw = raw.map { |x| RedmeShield.bin(x).b }.join(',') if raw.is_a?(Array)
      t = RedmeShield.bin(raw)
      t.length > MAX_XFF ? t[-MAX_XFF, MAX_XFF] : t
    end

    # Advice only, never applied automatically. It is given only when nothing suggests a CDN or a second proxy:
    # no multi-hop request ever, no CDN marker header ever, at least 20 different client addresses, over 10 minutes.
    def observe_single_hop(ip, headers)
      verdict = @lock.synchronize do
        o = @obs
        o[:first] = now_ms if o[:first].zero?
        o[:distinct][ip] = true if o[:distinct].size < 20 && !Net.protected_ip?(ip)
        o[:cdn] ||= CDN_MARKER_HEADERS.any? { |name| headers.key?(name) }
        o[:single] += 1
        next nil if (o[:single] & 255) != 0 || o[:single] < 512

        if o[:cdn]
          o[:done] = true
          :cdn
        elsif o[:chain].positive?
          o[:done] = true
          nil
        elsif o[:distinct].size >= 20 && now_ms - o[:first] >= 600_000
          o[:done] = true
          :single
        end
      end
      if verdict == :cdn
        log('info', 'cdn_hint', 'Requests carry CDN headers, so the app appears to sit behind a CDN. Do NOT set trust_proxy_hops=1 here. For strict per-address quarantine declare the CDN ranges in trusted_proxies (plus "private" if a load balancer sits in between) together with client_ip_header, and let only the CDN reach the origin.')
      elsif verdict == :single
        log('info', 'proxy_hint', 'Traffic so far looks like exactly one proxy in front of the app (private peer, one X-Forwarded-For entry, many different clients). ONLY IF no CDN or other proxy sits in front of that proxy, set REDME_SHIELD_TRUST_PROXY_HOPS=1 (or trust_proxy_hops: 1) for strict per-address quarantine; without it a prober can escape the local quarantine by adding a forged X-Forwarded-For entry. If a CDN is in front, do not set it — declare trusted_proxies + client_ip_header instead.')
      end
    end

    def check_resolved(ip)
      if Net.protected_ip?(ip)
        log('warn', 'client_private', 'The declared proxy settings resolve client addresses to private/loopback ranges, so IP rules cannot apply. trust_proxy_hops is probably too high, or trusted_proxies lists an address that is not a proxy.')
      end
      [ip, '']
    end

    def note_proxy(peer, claimed)
      warn_now = @lock.synchronize do
        next false if @warned.key?('untrusted_proxy')

        seen = @proxy_seen[peer]
        unless seen
          @proxy_seen.clear if @proxy_seen.size >= 64
          seen = @proxy_seen[peer] = {}
        end
        seen[claimed] = true
        if seen.size >= 3
          @proxy_seen.clear
          true
        else
          false
        end
      end
      return unless warn_now

      log('warn', 'untrusted_proxy', "Requests from #{peer} carry forwarding headers for several different clients, so it looks like a reverse proxy or CDN that is not declared. Client addresses are not trusted from it (quarantine stays scoped per forwarded client). Declare it with trusted_proxies / REDME_SHIELD_TRUSTED_PROXIES, plus client_ip_header if your CDN sets one.")
    end

    # ---- the decision ------------------------------------------------------------------------------------------------

    def test_request?(headers)
      return false unless @test_digest

      got = headers['x-redme-shield-test']
      return false if !got.is_a?(String) || got.empty? || got.bytesize > 256

      OpenSSL.fixed_length_secure_compare(OpenSSL::Digest::SHA256.digest(got), @test_digest)
    end

    # Decides whether a matched rule may act. Protected or allow-listed callers are never blocked or deceived:
    # the hit is counted and reported instead.
    def may_act?(rule, ip, path_l, req, test)
      return true if test

      # Only the address established by the trust boundary can be allow-listed, never a forwarded claim.
      if !ip.empty? && @allow_ips.size.positive? && @allow_ips.include?(ip)
        @lock.synchronize { @c[:allowlisted] += 1 }
        return false
      end
      # A known crawler (by address — a forwarded claim or a User-Agent never counts) is let through and reported.
      if @crw[:on] && !ip.empty?
        crawler = crawler_of_internal(ip, true)
        unless crawler.empty?
          crawler_pass(crawler, rule, ip, path_l)
          return false
        end
      end
      if @is_protected && !req.nil?
        prot = begin
          @is_protected.call(req) == true
        rescue *HOOK_ERRORS
          # A failing hook protects the caller — and says so, because a hook that always raises would silently
          # switch enforcement off.
          log('warn', 'hook_error', 'is_protected raised an exception; the caller was treated as protected (not blocked). Fix the hook: while it raises, matched rules do not act.')
          true
        end
        if prot
          @lock.synchronize { @c[:protected_hits] += 1 }
          notify({ type: 'protected_hit', rule: rule, ip: ip, path: event_path(path_l) })
          # A protected caller is a real user: only the shape of the path leaves the process.
          auto_event('protected_hit', ip, { rule: rule, path: RedmeShield.shape_path(path_l, false) })
          return false
        end
      end
      true
    end

    def count(rule, path_l, headers, test, enforced)
      return if test

      @lock.synchronize do
        if enforced
          @by_rule[rule] += 1
          next
        end
        @c[:would_block] += 1
        @would_by_rule[rule] += 1
        # Heuristic only: a request that carries a session cookie or credentials is more likely a real user.
        @c[:likely_legit] += 1 if !headers['cookie'].to_s.empty? || !headers['authorization'].to_s.empty?
        next if rule == 'quarantine' # follow-up requests of an already detected client would bury the paths that matter

        key = event_path(path_l[0, 80])
        if @top_paths.key?(key)
          @top_paths[key] += 1
        elsif @top_paths.size < 64
          @top_paths[key] = 1
        end
      end
    end

    # The verdict for one request: nil (let it through) or a Decision (answer with it and stop).
    # `headers`: a Hash with lower-case names. `req` is handed to the is_protected hook. Never raises.
    # `_long`, from the Rack middleware of this gem only: the path as it was received is longer than MAX_PATH.
    def decide_request(method: 'GET', path: '/', query: '', host: '', client_ip: '', client_scope: '', headers: {}, req: nil, _long: false)
      return nil if @disabled

      start_background if @cloud_enabled && @bg_pid != Process.pid
      n = @lock.synchronize { @c[:requests] += 1 }
      sample = (n & 31) == 1
      t0 = sample ? Process.clock_gettime(Process::CLOCK_MONOTONIC, :float_microsecond) : 0
      begin
        decide(method.to_s, RedmeShield.bin(path), RedmeShield.bin(query), RedmeShield.bin(host), client_ip, client_scope, headers || {}, req, _long == true)
      rescue StandardError => e
        @last_error = e.message.to_s[0, 120]
        nil # strict fail-open
      ensure
        if sample
          us = Process.clock_gettime(Process::CLOCK_MONOTONIC, :float_microsecond) - t0
          @lock.synchronize do
            @samples << us
            @samples.shift if @samples.length > 512
          end
        end
      end
    end

    def decide(method, path, query, host, client_ip, client_scope, headers, req, long = false)
      raw = path.empty? ? '/' : RedmeShield.utf8(path)
      if raw.length > MAX_PATH
        raw = raw[0, MAX_PATH]
        long = true
      end
      pl = raw.downcase
      # A path with a `..` or `.` segment, a doubled slash or a control character is never exempt, and neither is one
      # longer than MAX_PATH (only its beginning is looked at): what the application (or a server behind it) makes of
      # such a path need not lie under the exempt prefix.
      if !@allow_paths.empty? && !long && !UNSETTLED_PATH_RX.match?(pl) && @allow_paths.any? { |ap| pl.start_with?(ap) }
        @lock.synchronize { @c[:passed] += 1 }
        return nil
      end
      ua = RedmeShield.utf8(headers['user-agent'])
      ua = ua[0, MAX_UA] if ua.length > MAX_UA
      ip = Net.clean_ip(client_ip)
      scope = client_scope.to_s.empty? ? '' : Net.clean_ip(client_scope)
      test = !@test_digest.nil? && test_request?(headers)
      @lock.synchronize { @c[:tests] += 1 } if test
      enforce = @mode == 'enforce'

      # 1. A replayed canary token: the caller is using credentials that only ever existed inside a decoy.
      q_scope = scope.empty? ? (@ua_scope && !ua.empty? ? "ua~#{h("ua|#{ua}")[0, 10]}" : '') : scope
      canary = find_canary(headers, query, pl)
      if canary && canary[1] == 'cookie'
        if !test && may_act?('canary', ip, pl, req, test)
          @lock.synchronize { @cv[:canary_seen] += 1 }
          seen('canary_seen', ip, pl, 'cookie')
        end
      elsif canary && may_act?('canary', ip, pl, req, test)
        unless test
          if canary[1] == 'credential'
            seen('quarantine', ip, pl, 'canary') if quarantine_ip(ip, [@quarantine_ttl_ms * 2, MAX_QUARANTINE_MS].min, q_scope)
            issued = @lock.synchronize { @issued[canary[0]] }
            seen('canary_trip', ip, pl, issued ? "issued to #{@mask_ips ? 'a requester' : issued}" : 'canary')
            auto_event('canary_trip', ip, { path: RedmeShield.shape_path(pl, @path_words), ua: ua[0, 160] })
          else
            # Not proof that this caller is the one who took the canary: refuse this request, quarantine nobody.
            @lock.synchronize { @cv[:canary_seen] += 1 }
            seen('canary_seen', ip, pl, canary[1])
          end
        end
        count('canary', pl, headers, test, enforce)
        if enforce
          @lock.synchronize { @c[:blocked] += 1 } unless test
          return @forbidden
        end
      end

      # 2. Local quarantine and the paired blocklist.
      rule = ip_rule(ip, q_scope)
      if !rule.empty? && may_act?(rule, ip, pl, req, test)
        count(rule, pl, headers, test, enforce)
        if enforce
          unless test
            @lock.synchronize { @c[:blocked] += 1 }
            seen('refused', ip, pl, rule)
          end
          return @forbidden
        end
      end

      # 3. Paired User-Agent signatures.
      lists = @lists
      uas = lists[:dynamic_uas]
      if !uas.empty? && !ua.empty?
        ua_l = ua.downcase
        if uas.any? { |sig| ua_l.include?(sig) } && may_act?('ua', ip, pl, req, test)
          record_probe('ua_block', method, host, pl, query, 403, ip, ua) unless test
          count('ua', pl, headers, test, enforce)
          if enforce
            @lock.synchronize { @c[:blocked] += 1 } unless test
            return @forbidden
          end
        end
      end

      # 3b. Default User-Agents of public scanning tools: observed and reported; refused only when asked to.
      if @scanner_ua != 'off' && !ua.empty?
        m = scanner_sig(ua)
        if !m.empty? && !test && may_act?('ua', ip, pl, req, test)
          # Reported once per address per 10 minutes (every request is counted): a scan must not use up the event
          # budget that decoy hits, quarantines and bursts need.
          report = @lock.synchronize do
            @cv[:scanner_ua] += 1
            @vis[:scanner_req] += 1
            arm_summary
            now = now_ms
            last = @scanner_seen[ip]
            if last.nil? || now - last > 600_000
              @scanner_seen.clear if @scanner_seen.size >= 1024
              @scanner_seen[ip] = now
              true
            else
              false
            end
          end
          seen('scanner_ua', ip, pl, m) if report
          if @scanner_ua == 'block' && enforce
            @lock.synchronize do
              @c[:blocked] += 1
              @by_rule['ua'] += 1
            end
            return @forbidden
          end
        end
      end

      # 4. Mirage decoys.
      if @mirage_mode != 'off'
        kind = @extra_decoys[pl] || lists[:dynamic_decoys][pl] || EDGE_DECOYS[pl]
        exact_decoy = !kind.nil?
        kind ||= 'env' if lists[:dynamic_prefixes].any? { |pref| pl.start_with?(pref) }
        if kind && (@real_path || !@public_dir.empty?) && real_path?(raw)
          # The application serves this path itself: no decoy, no quarantine. Counted, and said once.
          @lock.synchronize { @c[:real_path] += 1 }
          log('info', 'real_path', "A decoy rule matched #{RedmeShield.shape_path(pl)[0, 80]}, a path this application serves itself, and was not applied. A path that exists (a route, a file under public/) is never answered with a decoy.")
          kind = nil
        end
        if kind && may_act?('decoy', ip, pl, req, test)
          deceive = @mirage_mode == 'deceive'
          unless test
            # A request a browser assembled does not prove who wanted the file: a page on another site, or a post on
            # this one, can make a visitor's browser ask for any path (an image link is enough). Such a request gets
            # the decoy and is reported, and nobody is quarantined for it.
            via_browser = sent_by_browser?(headers)
            seen('decoy_hit', ip, pl, via_browser ? "#{kind} (browser)" : kind)
            if via_browser
              @lock.synchronize { @cv[:decoy_browser] += 1 }
            elsif quarantine_ip(ip, @quarantine_ttl_ms, q_scope)
              seen('quarantine', ip, pl, 'decoy')
            end
            # The path is reported as written only when it is a decoy path itself; under a prefix rule the rest of
            # the path is whatever the caller asked for, so it is shaped like every other reported path.
            shown = exact_decoy ? pl[0, 120] : RedmeShield.shape_path(pl, @path_words)
            detail = { path: shown, kind: kind, ua: ua[0, 160] }
            detail.merge!(narrow: true, browser: true) if via_browser
            auto_event('decoy_hit', ip, detail)
            record_probe('decoy_hit', method, host, pl, query, 200, ip, ua)
          end
          count('decoy', pl, headers, test, deceive)
          if deceive
            @lock.synchronize { @c[:deceived] += 1 } unless test
            return render_decoy(kind, ip, pl)
          end
        end
      end
      @lock.synchronize { @c[:passed] += 1 }
      nil
    end

    # Which scanner signature a User-Agent carries ('' = none). Remembered per distinct string (bounded).
    def scanner_sig(ua)
      @lock.synchronize do
        sig = @ua_sig[ua]
        if sig.nil?
          m = SCANNER_UA_RX.match(ua)
          sig = m ? m[0].downcase : ''
          @ua_sig.clear if @ua_sig.size >= 1024
          @ua_sig[ua] = sig if ua.length <= 512
        end
        sig
      end
    end

    # Tell the engine how the application answered a request it let through (the Rack middleware does).
    # `headers` (lower-case names), when given, are those of the request: a request a browser assembled never counts
    # towards a burst quarantine.
    def note_response(status, ip, scope, path, method: 'GET', host: '', query: '', ua: '', headers: nil)
      return if @disabled || (status != 404 && status != 401)

      note_status(status, ip, scope, path, @burst == 'quarantine' && headers.is_a?(Hash) && sent_by_browser?(headers))
      record_probe('recon_404', method, host, path, query, 404, ip, ua) if status == 404 && @cloud_enabled
    rescue StandardError
      nil # fail open
    end

    # A snapshot for dashboards, `redme-shield doctor`, and the observe -> enforce decision.
    def stats
      @lock.synchronize do
        sorted = @samples.sort
        n = sorted.length
        pick = ->(p) { n.zero? ? nil : sorted[[n - 1, (n * p).floor].min].round(2) }
        cl = @cloud
        now = now_ms
        {
          sdk: "ruby/#{SDK_VERSION}",
          mode: @mode,
          mirage_mode: @mirage_mode,
          disabled: @disabled,
          uptime_s: ((now - @started) / 1000).round,
          requests: @c[:requests],
          passed: @c[:passed],
          blocked: @c[:blocked],
          deceived: @c[:deceived],
          by_rule: @by_rule.dup,
          observe: {
            would_block: @c[:would_block],
            by_rule: @would_by_rule.dup,
            top_paths: @top_paths.sort_by { |_p, k| -k }.first(10).map { |p, k| { path: p, n: k } },
            likely_legit: @c[:likely_legit],
            likely_legit_pct: @c[:would_block].zero? ? 0 : (@c[:likely_legit] * 100.0 / @c[:would_block]).round(1)
          },
          recent: @recent.dup,
          scanner_ua: @cv[:scanner_ua],
          canary_seen: @cv[:canary_seen],
          decoy_browser: @cv[:decoy_browser], # decoys given to a request a browser sent (nobody was quarantined for it)
          bursts: @cv[:bursts],
          suppressed_events: @vis[:suppressed],
          canary: { seeded: @seeded || !@sec.empty? },
          protected_hits: @c[:protected_hits],
          allowlisted: @c[:allowlisted],
          test_requests: @c[:tests],
          real_path_skipped: @c[:real_path],
          overhead: { samples: n, p50_us: pick.call(0.5), p99_us: pick.call(0.99), max_us: n.zero? ? nil : sorted[-1].round(2) },
          quarantine: { ips: @quarantine.size, scoped: @quarantine_scoped.size, ttl_ms: @quarantine_ttl_ms, shared: !@shared.nil? },
          crawlers: crawler_stats,
          client_ip: { observed: { single_hop: @obs[:single], chain: @obs[:chain], distinct_clients: @obs[:distinct].size, cdn_headers: @obs[:cdn] }, explicit: @explicit_proxy, trust_proxy: @trust_proxy, hops: @trust_proxy_hops, trusted_proxies: @trusted_proxies ? @trusted_proxies.size : 0, header: @client_ip_header.empty? ? nil : @client_ip_header },
          cloud: {
            enabled: @cloud_enabled,
            state: cl[:state],
            consecutive_failures: cl[:fails],
            paused_for_ms: cl[:paused_until] > now ? (cl[:paused_until] - now).round : 0,
            last_ok_ago_s: cl[:last_ok].zero? ? nil : ((now - cl[:last_ok]) / 1000).round,
            lists_age_s: cl[:lists_ok].zero? ? nil : ((now - cl[:lists_ok]) / 1000).round,
            lists_expired: cl[:lists_expired],
            signed_lists: cl[:signed_lists],
            clock_skew_s: cl[:skew_s],
            rejected_rules: @lists[:rejected],
            dropped_events: @c[:dropped_events]
          },
          warnings: @warned.keys - ['rules_rejected'] # that one is a note, counted in cloud[:rejected_rules]
        }
      end
    end
  end
end
