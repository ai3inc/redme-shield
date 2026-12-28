# frozen_string_literal: true

module RedmeShield
  # The paired mode (REDME_SHIELD_KEY_ID and REDME_SHIELD_SECRET set): signed calls to the rule server, the lists it
  # sends, and the telemetry that goes back. The wire protocol is the one the other engines speak. All network I/O
  # happens on one background thread; a request never waits for it. An unpaired engine starts no thread and makes
  # no network call at all.
  module Cloud
    INVENTORY_MAX = 600

    # Validates a lists document. Rules broad enough to match ordinary traffic are refused, as in the other engines.
    def compile_lists(doc)
      doc = {} unless doc.is_a?(Hash)
      arr = ->(k) { doc[k].is_a?(Array) ? doc[k] : [] }
      block = IpSet.new
      rejected = 0
      arr.call('ip').first(50_000).each do |r|
        ip = Net.clean_ip(r)
        block.exact[ip] = true if !ip.empty? && !Net.protected_ip?(ip)
      end
      # Blast-radius guard: private ranges and anything broader than /20 (IPv4) or /48 (IPv6) are ignored.
      arr.call('cidr').first(10_000).each do |r|
        rejected += 1 unless block.add(r, min_v4: 20, min_v6: 48, skip_protected: true)
      end
      rejected_ranges = rejected
      dynamic_decoys = {}
      if doc['dynamic_decoys'].is_a?(Hash)
        doc['dynamic_decoys'].first(256).each do |k, v|
          next unless k.is_a?(String) && k.start_with?('/')

          if RedmeShield.rule_too_broad?('decoy', k)
            rejected += 1
            next
          end
          kind = v.to_s
          dynamic_decoys[k.downcase] = (kind.empty? ? 'env' : kind)[0, 16]
        end
      end
      dynamic_prefixes = []
      arr.call('dynamic_prefixes').first(128).each do |p|
        next unless p.is_a?(String) && p.start_with?('/') && p.length >= 3

        if RedmeShield.rule_too_broad?('prefix', p)
          rejected += 1
          next
        end
        dynamic_prefixes << p.downcase
      end
      dynamic_uas = []
      arr.call('dynamic_uas').first(128).each do |u|
        next unless u.is_a?(String) && u.length >= 4

        if RedmeShield.rule_too_broad?('ua', u)
          rejected += 1
          next
        end
        dynamic_uas << RedmeShield.utf8(u).downcase
      end
      {
        block: block,
        email_hashes: arr.call('email_hash').first(50_000).to_h { |x| [x.to_s.downcase, true] },
        domains: arr.call('domain').first(50_000).to_h { |x| [x.to_s.downcase, true] },
        dynamic_decoys: dynamic_decoys.freeze,
        dynamic_prefixes: dynamic_prefixes.freeze,
        dynamic_uas: dynamic_uas.freeze,
        # One printable line only.
        server_notice: doc['server_notice'].to_s.gsub(/[^\x20-\x7e]/, ' ')[0, 400].to_s.strip,
        rejected: rejected,
        rejected_ranges: rejected_ranges
      }.freeze
    end

    # Room for one more report in the queue (256 lines), with the lock held. When it is full, reports of unknown paths
    # (`recon_404`) keep a quarter of it and the rest keeps three quarters: a flood of one kind never pushes the other
    # one out. A report of the kind that is over its part is dropped; otherwise it takes the place of the oldest one of
    # the other kind.
    def probe_room(stage)
      recon = stage == 'recon_404'
      if @pending_probes.size >= 256
        @c[:dropped_probes] += 1
        return false if recon ? @recon_probes >= 64 : @recon_probes <= 64

        oldest = @pending_probes.find { |_k, v| (v[:stage] == 'recon_404') != recon }
        return false unless oldest

        @pending_probes.delete(oldest[0])
        @recon_probes -= 1 unless recon
      end
      @recon_probes += 1 if recon
      true
    end

    def record_probe(stage, method, host, path, query, status_code, client_ip, ua)
      return unless @cloud_enabled

      now = Time.now.to_i
      cip = Net.clean_ip(client_ip)
      return if !cip.empty? && Net.protected_ip?(cip) # loopback, private and link-local clients (local tests, health checks) are not reported

      p_clean = RedmeShield.shape_path(path, @path_words)
      verb = RedmeShield.utf8(method)
      key = "#{now / 60}|#{cip}|#{stage}|#{verb}|#{p_clean}|#{status_code}"
      @lock.synchronize do
        cur = @pending_probes[key]
        if cur
          cur[:n] += 1
          return
        end
        return unless probe_room(stage)

        q_keys = query.to_s.b[0, 1024].split('&').first(16)
                      .select { |kv| (kv.index('=') || 0).positive? } # a bare `?value` is data, not a key name
                      .map { |kv| kv.split('=', 2)[0].strip.downcase[0, 32] }
                      .select { |k| /\A[a-z_][a-z0-9_.\[\]-]*\z/.match?(k) && k.count('0-9') <= 3 && !SENSITIVE_QKEY_RX.match?(k) }
        @pending_probes[key] = { ts: now, n: 1, ip: cip, stage: stage, method: (verb.empty? ? 'GET' : verb)[0, 10],
                                 host: RedmeShield.utf8(host)[0, 120], path: p_clean, query_keys: q_keys, status_code: status_code.to_i, ua: RedmeShield.utf8(ua)[0, 180] }
      end
    end

    def cloud_ready?
      cl = @cloud
      @cloud_enabled && now_ms >= cl[:paused_until] && cl[:state] != 'degraded' && cl[:state] != 'auth_failed'
    end

    def cloud_ok
      recovered = @lock.synchronize do
        cl = @cloud
        was = cl[:state]
        cl[:fails] = 0
        cl[:last_ok] = now_ms
        cl[:state] = 'ok'
        if %w[degraded auth_failed].include?(was)
          %w[cloud_degraded cloud_auth cloud_recovered].each { |c| @warned.delete(c) }
          true
        else
          false
        end
      end
      return unless recovered

      log('info', 'cloud_recovered', 'Cloud connection recovered; rule updates and telemetry resumed.')
      notify({ type: 'cloud_recovered' })
    end

    def cloud_fail(kind, detail)
      cl = @cloud
      if kind == 'rate_limited'
        # Being rate limited is not an outage: wait as told, keep every local rule, and do not count a failure.
        cl[:paused_until] = now_ms + detail
        notify({ type: 'cloud_paused', ms: detail })
        return
      end
      if kind == 'auth'
        if cl[:state] != 'auth_failed'
          cl[:state] = 'auth_failed'
          skew = cl[:skew_s] && cl[:skew_s].abs > 120 ? " This host's clock differs from the server by #{cl[:skew_s]}s, which invalidates request signatures." : ''
          log('warn', 'cloud_auth', "Cloud rejected the signed request (HTTP #{detail}). Local rules stay active; rule updates and telemetry are paused.#{skew} Check REDME_SHIELD_KEY_ID / REDME_SHIELD_SECRET with `bundle exec redme-shield doctor`.")
          notify({ type: 'cloud_degraded', reason: 'auth' })
        end
        cl[:fails] += 1
        return
      end
      cl[:fails] += 1
      return unless cl[:fails] >= 3 && cl[:state] != 'degraded'

      cl[:state] = 'degraded'
      @lock.synchronize { @warned.delete('cloud_recovered') }
      log('warn', 'cloud_degraded', "Cloud unreachable (#{detail}). Local decoys, canaries, quarantine and the last received lists stay enforced; telemetry is paused and the connection is re-tested with backoff.")
      notify({ type: 'cloud_degraded', reason: detail.to_s })
    end

    # One signed call. Returns [document, signed?], or [nil, signed?] for 304 (signed? says whether this answer carried a
    # signature of its own). Raises on every failure. With `object`, a document that is not a JSON object is a failure.
    # With `text`, the answer is the text itself, and a failure does not change the state of the connection.
    def signed_call(method, path, body_str = '', etag = '', probe: false, object: false, text: false)
      raise 'CLOUD_PAUSED' if !probe && now_ms < @cloud[:paused_until]

      ts = Time.now.to_i.to_s
      nonce = SecureRandom.hex(16)
      body_hash = OpenSSL::Digest::SHA256.hexdigest(body_str)
      sig = OpenSSL::HMAC.hexdigest('SHA256', @sec, "#{ts}\n#{nonce}\n#{method}\n#{path}\n#{body_hash}")
      headers = { 'content-type' => 'application/json', 'x-shield-key' => @key_id, 'x-shield-ts' => ts, 'x-shield-nonce' => nonce, 'x-shield-sig' => sig,
                  'user-agent' => "redmeshield-ruby/#{VERSION} sdk/#{SDK_VERSION}" }
      headers['if-none-match'] = etag unless etag.to_s.empty?
      r = begin
        @transport.call(method, "#{@base}#{path}", headers, method == 'POST' ? body_str : '', @timeout_ms, MAX_RESP_BYTES)
      rescue StandardError
        { status: 0, headers: {}, body: '', error: 'network' }
      end
      status = r[:status].to_i
      hdr = r[:headers] || {}
      txt = r[:body].to_s
      if text
        raise "HTTP_#{status}" unless status.between?(200, 299) && txt.bytesize <= MAX_RESP_BYTES

        return [txt, false]
      end
      if status.zero?
        raise 'RESPONSE_TOO_LARGE' if r[:error] == 'RESPONSE_TOO_LARGE'

        cloud_fail('network', r[:error].to_s[0, 40])
        raise(r[:error].to_s.empty? ? 'network' : r[:error].to_s)
      end
      srv = begin
        hdr['date'] ? Time.httpdate(hdr['date']) : nil
      rescue StandardError
        nil
      end
      @cloud[:skew_s] = (Time.now - srv).round if srv
      ra = hdr['retry-after'].to_s
      if status == 429 || (status == 503 && !ra.empty?)
        secs = Float(ra, exception: false)
        secs = 30 if secs.nil? || secs <= 0
        cloud_fail('rate_limited', [[secs * 1000, 1000].max, 300_000].min)
        raise "HTTP_#{status}"
      end
      if [401, 403].include?(status)
        cloud_fail('auth', status)
        raise "HTTP_#{status}"
      end
      if status == 304
        # Not modified. It confirms the rules in use only when it answers a version this engine asked about and,
        # where rules documents are signed, carries a signature of its own (over the nonce, the status and an empty body).
        if etag.to_s.empty?
          cloud_fail('http', 'unexpected 304')
          raise 'UNEXPECTED_304'
        end
        sig304 = hdr['x-shield-resp-sig'].to_s
        ok304 = false
        unless sig304.empty?
          want = OpenSSL::HMAC.hexdigest('SHA256', @sec, "resp\n#{nonce}\n304\n#{OpenSSL::Digest::SHA256.hexdigest('')}")
          ok304 = sig304.bytesize == want.bytesize && OpenSSL.fixed_length_secure_compare(sig304, want)
          unless ok304
            cloud_fail('http', 'bad response signature')
            raise 'BAD_RESPONSE_SIGNATURE'
          end
        end
        cloud_ok
        return [nil, ok304]
      end
      unless status.between?(200, 299)
        cloud_fail('http', "HTTP #{status}") if status >= 500
        raise "HTTP_#{status}"
      end
      raise 'RESPONSE_TOO_LARGE' if txt.bytesize > MAX_RESP_BYTES

      # Optional response authentication (servers that send it): HMAC over our nonce + status + body hash.
      rsig = hdr['x-shield-resp-sig'].to_s
      signed = false
      unless rsig.empty?
        want = OpenSSL::HMAC.hexdigest('SHA256', @sec, "resp\n#{nonce}\n#{status}\n#{OpenSSL::Digest::SHA256.hexdigest(txt)}")
        unless rsig.bytesize == want.bytesize && OpenSSL.fixed_length_secure_compare(rsig, want)
          cloud_fail('http', 'bad response signature')
          raise 'BAD_RESPONSE_SIGNATURE'
        end
        signed = true
      end
      doc = begin
        JSON.parse(txt)
      rescue StandardError
        cloud_fail('http', 'invalid JSON in response')
        raise 'invalid JSON in response'
      end
      # A rules document is a JSON object. Any other value (null, a number, a list) is a malformed answer like the one
      # above: it confirms nothing.
      if object && !doc.is_a?(Hash)
        cloud_fail('http', 'invalid JSON in response')
        raise 'invalid JSON in response'
      end
      cloud_ok
      [doc, signed]
    end

    # Automatic telemetry (decoy / canary hits) is coalesced per address and budgeted, so a probe flood can never
    # turn this process into a request cannon or exhaust the workspace's cloud rate limit.
    def auto_event(kind, ip, detail)
      return if !@cloud_enabled || (!ip.to_s.empty? && Net.protected_ip?(ip)) # nothing is reported about loopback, private and link-local clients

      send_it = @lock.synchronize do
        now = now_ms
        key = "#{kind}|#{ip}"
        last = @ev_seen[key]
        next false if last && now - last < 10_000

        @ev_seen.clear if @ev_seen.size >= 1024
        @ev_seen[key] = now
        @ev_tokens = [20.0, @ev_tokens + ((now - @ev_refill) / 1000.0)].min
        @ev_refill = now
        # The last EVENT_RESERVE tokens are kept for the report of a replayed canary, so that a flood of other reports
        # cannot use up its budget.
        if @ev_tokens < (kind == 'canary_trip' ? 1 : 1 + EVENT_RESERVE) || !cloud_ready?
          @c[:dropped_events] += 1
          next false
        end
        @ev_tokens -= 1
        true
      end
      event(kind, ip: ip, detail: detail) if send_it
    end

    # Reports something your application noticed (a failed login burst, an abuse report) to the paired rule server.
    # Returns at once; the call is made on the background thread.
    def event(kind, ip: '', account: {}, detail: {})
      return unless @cloud_enabled

      unless cloud_ready?
        @lock.synchronize { @c[:dropped_events] += 1 }
        return
      end
      cip = Net.clean_ip(ip)
      payload = JSON.generate({ kind: kind.to_s[0, 64], ip: cip.empty? ? nil : cip, account: account, detail: detail, sdk: "ruby/#{VERSION}" })
      enqueue do
        signed_call('POST', '/v1/events', payload)
      rescue StandardError => e
        @last_error = e.message.to_s[0, 120]
      end
    end

    def enqueue(&job)
      @lock.synchronize do
        @jobs ||= []
        if @jobs.length >= 64
          @c[:dropped_events] += 1
        else
          @jobs << job
        end
      end
      start_background
    end

    def tick
      cl = @cloud
      now = now_ms
      if @lists_max_stale_ms.positive? && !cl[:lists_ok].zero? && !cl[:lists_expired] && now - cl[:lists_ok] > @lists_max_stale_ms
        # Never keep blocking on rules nobody could confirm or retract for this long: fall back to built-in rules.
        @lists = compile_lists({})
        @etag = ''
        cl[:lists_expired] = true
        log('warn', 'lists_expired', "No rule update for #{(@lists_max_stale_ms / 3_600_000.0).round}h: lists received from the cloud were dropped (built-in decoys, canaries and local quarantine remain active).")
        notify({ type: 'lists_expired' })
      end
      refresh_now if now >= cl[:next_refresh] && now >= cl[:paused_until]
    end

    # Fetches the lists now (blocking, at most timeout_ms for each of the two calls it may take). True when the rule server answered.
    def refresh_now
      return false unless @cloud_enabled

      cl = @cloud
      ok = false
      unconfirmed = false
      begin
        doc, signed = signed_call('GET', '/v1/lists', '', @etag, probe: now_ms >= cl[:paused_until], object: true)
        if doc
          raise 'UNSIGNED_LISTS_REJECTED' if !signed && @require_signed_lists

          cl[:signed_at] = now_ms if signed
          @lists = compile_lists(doc)
          # The version comes back in a request header: anything that is not a short printable token is not kept.
          version = doc['version']
          @etag = version.is_a?(String) && ETAG_RX.match?(version) ? version : ''
          cl[:signed_lists] = signed
          sha = doc['disposable_sha']
          @mail[:want] = sha if signed && sha.is_a?(String) && MAIL_LIST_SHA_RX.match?(sha)
          if @lists[:rejected].positive?
            log('info', 'rules_rejected', "#{@lists[:rejected]} rule(s) from the cloud were not applied locally: #{@lists[:rejected_ranges]} address range(s) broader than /20 (IPv4) or /48 (IPv6) or covering private addresses, #{@lists[:rejected] - @lists[:rejected_ranges]} path or User-Agent rule(s) broad enough to match ordinary traffic. This is the engine's own safety limit; nothing needs to be done.")
          end
        else
          # Not modified. Where signatures are required (the default), an unsigned "not modified" confirms nothing: the
          # rules in use keep their age, and after a jittered 45-75 minutes without a signed answer the whole document
          # is asked for again. Whether this answer was signed is taken from this answer alone.
          if @require_signed_lists && !signed
            if now_ms - cl[:signed_at] > cl[:recheck_ms]
              @etag = ''
              cl[:recheck_ms] = (45 + (rand * 30)) * 60_000
            end
            unconfirmed = true
          elsif signed
            cl[:signed_at] = now_ms
          end
        end
        cl[:lists_ok] = now_ms unless unconfirmed
        if cl[:lists_expired] && !unconfirmed
          cl[:lists_expired] = false
          @lock.synchronize { @warned.delete('lists_expired') }
        end
        @last_error = nil
        ok = true
      rescue StandardError => e
        @last_error = e.message.to_s[0, 120]
        log('warn', 'unsigned_lists', 'The rule server answered without a valid signature, and rule updates must be signed (require_signed_lists is on by default; REDME_SHIELD_REQUIRE_SIGNED_LISTS=0 switches it off); the update was not applied.') if @last_error == 'UNSIGNED_LISTS_REJECTED'
      end
      refresh_mail_list if ok
      # Healthy: steady cadence. Failing: exponential backoff (capped at 5 min) with jitter; the next attempt is the probe.
      backoff = cl[:fails].positive? ? [300_000, @refresh_ms * (2**[cl[:fails], 6].min)].min : @refresh_ms
      cl[:next_refresh] = now_ms + (backoff * (cl[:fails].positive? ? 0.75 + (rand * 0.5) : 1)) - 50
      ok
    end

    # Throw-away mailbox providers. The names are the rule server's (GET /v1/lists/disposable_domains.txt, one host name a
    # line). The rules document says which list is current: disposable_sha, the first 20 hex digits of its SHA-256. The
    # text is fetched when that changes and used only if it is that text. Read by disposable? and signup_risk, never by
    # the middleware.
    MAIL_LIST_PATH = '/v1/lists/disposable_domains.txt'
    MAIL_LIST_RETRY_MS = 600_000
    MAIL_LIST_SHA_RX = /\A[0-9a-f]{20}\z/
    MAIL_LIST_HOST_RX = /\A[a-z0-9_-]{1,63}(?:\.[a-z0-9_-]{1,63}){1,8}\z/
    MAIL_LIST_MAX = 50_000

    # The host names of a mail list, or nil when the text is not the one `sha` names.
    def self.read_mail_list(text, sha)
      return nil unless OpenSSL::Digest::SHA256.hexdigest(text)[0, 20] == sha

      hosts = {}
      text.dup.force_encoding(Encoding::UTF_8).scrub('?').split("\n").each do |line|
        h = line.strip.downcase
        hosts[h] = true if h.length <= 253 && hosts.size < MAIL_LIST_MAX && MAIL_LIST_HOST_RX.match?(h)
      end
      hosts
    end

    # Fetches the list when the rules document names another one. A failure changes nothing else: the list in use stays,
    # and the next attempt is made after ten minutes.
    def refresh_mail_list
      want = @mail[:want]
      return if want.empty? || want == @mail[:sha] || now_ms < @mail[:next]

      @mail[:next] = now_ms + MAIL_LIST_RETRY_MS
      text, = signed_call('GET', MAIL_LIST_PATH, text: true)
      hosts = Cloud.read_mail_list(text, want)
      return if hosts.nil?

      @mail[:hosts] = hosts
      @mail[:sha] = want
      @mail[:next] = -Float::INFINITY
    rescue StandardError
      nil # tried again later
    end

    def flush_probes
      return 0 if !@cloud_enabled || !cloud_ready?

      items = @lock.synchronize do
        next [] if @pending_probes.empty?

        all = @pending_probes.values
        @pending_probes.clear
        @recon_probes = 0
        next all if all.length <= 100

        # One call carries 100 lines: a quarter of them is for unknown paths when there are that many.
        recon, rest = all.partition { |p| p[:stage] == 'recon_404' }
        rest = rest.first(100 - [recon.length, 25].min)
        @c[:dropped_probes] += all.length - 100
        rest + recon.first(100 - rest.length)
      end
      return 0 if items.empty?

      signed_call('POST', '/v1/probes', JSON.generate({ items: items }))
      items.length
    rescue StandardError
      @lock.synchronize { @c[:dropped_probes] += items.length } if items
      0
    end

    def report_sbom_now
      return false if !@cloud_enabled || !@sbom_enabled

      signed_call('POST', '/v1/sbom', JSON.generate(Cloud.collect_runtime_sbom))
      @sbom_sent_at = Time.now.to_f * 1000
      true
    rescue StandardError => e
      @last_error = "sbom: #{e.message.to_s[0, 100]}"
      false
    end

    # One background thread per process, started on first need and again in a forked worker (threads do not survive
    # a fork). It refreshes the lists, sends queued reports and the dependency inventory. Daemon: it never keeps the
    # process alive. A close lets it hand what is queued to the transport once more (see Shield#close): it makes one
    # more round with what was queued when the close began, starts no new send once CLOSE_DRAIN_S is over, and ends.
    # What requests queue after that is not waited for. A close waits twice CLOSE_DRAIN_S at the most.
    CLOSE_DRAIN_S = 2.0

    def close_drain?
      @closing_deadline && !@closed && Process.clock_gettime(Process::CLOCK_MONOTONIC) < @closing_deadline
    end

    def start_background
      return if @closed || !@cloud_enabled || !@background
      return if @bg_pid == Process.pid && @bg&.alive?

      @lock.synchronize do
        return if @closed || (@bg_pid == Process.pid && @bg&.alive?)   # (a close may have come while this waited)

        @mail[:next] = -Float::INFINITY if @bg_pid && @bg_pid != Process.pid   # a fork while the parent was fetching the mail list
        @bg_pid = Process.pid
        @sending = false   # a new thread: nothing is on its way (a forked process may have copied the parent's mark)
        @bg = Thread.new { background_loop }
        @bg.name = 'redme-shield' if @bg.respond_to?(:name=)
        @bg.report_on_exception = false
      end
    end

    def background_loop
      unless @closing_deadline
        refresh_now
        report_sbom_now if @sbom_enabled
      end
      step = [@refresh_ms, 10_000].min / 1000.0
      last_tick = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      last_probes = last_tick
      until @closed
        closing = false
        probes = false
        jobs = @lock.synchronize do
          # Between rounds the thread waits here (a quarter of a second, as before); a close wakes it at once.
          @wake.wait(0.25) if !@closed && !@closing_deadline
          closing = !@closing_deadline.nil?
          probes = closing || Process.clock_gettime(Process::CLOCK_MONOTONIC) - last_probes >= 3
          list = @closed ? [] : (@jobs || [])
          @jobs = [] unless @closed
          # From here until the round is over something may be on its way: a close waits for it.
          @sending = !@closed && (!list.empty? || (probes && !@pending_probes.empty?))
          list
        end
        break if @closed

        begin
          jobs.each do |job|
            break if closing && !close_drain?   # a close is waiting, and the time to start a send is over

            job.call
          end
          t = Process.clock_gettime(Process::CLOCK_MONOTONIC)
          if probes && (!closing || close_drain?)
            last_probes = t
            flush_probes
          end
        ensure
          @lock.synchronize { @sending = false }
        end
        # A close is waiting: what was queued when it began has been handed to the transport (or the time to start
        # sending is over), so this thread ends and the close returns. What a request queued meanwhile is not sent.
        break if closing

        next if t - last_tick < step

        last_tick = t
        tick
        # Dependency inventory: every 12 h; after a failed attempt, not again for 10 minutes.
        wall = Time.now.to_f * 1000
        if @sbom_enabled && @cloud[:state] == 'ok' && wall - @sbom_sent_at >= 43_200_000 && (@sbom_try.nil? || now_ms - @sbom_try >= 600_000)
          @sbom_try = now_ms
          report_sbom_now
        end
      end
    rescue StandardError => e
      @last_error = "background: #{e.message.to_s[0, 100]}"
    ensure
      @lock.synchronize { @sending = false } if @lock
    end

    # What the app runs on: names and versions of its gems, read from Gemfile.lock found in `start_dir` or at most
    # two levels above it. Only names and versions that read like names and versions are kept; the file is read only
    # if it is a regular file below 4 MB (a symbolic link is skipped); at most 600 gems. Any failure reports what was
    # found so far.
    def self.collect_runtime_sbom(start_dir = Dir.pwd)
      found = {}
      begin
        root = File.expand_path(start_dir)
        3.times do
          lock = File.join(root, 'Gemfile.lock')
          st = begin
            File.lstat(lock)
          rescue StandardError
            nil
          end
          if st&.file? && st.size <= 4 * 1024 * 1024
            in_specs = false
            File.foreach(lock, encoding: 'UTF-8') do |ln|
              if ln.start_with?('  specs:')
                in_specs = true
              elsif !ln.start_with?(' ')
                in_specs = false
              elsif in_specs && (m = /\A    ([A-Za-z0-9][A-Za-z0-9._-]{0,99}) \(([0-9A-Za-z][0-9A-Za-z.+_-]{0,63})\)\s*\z/.match(ln))
                found[m[1].downcase] ||= m[2] if found.size < INVENTORY_MAX && m[2].match?(/\d/)
              end
            end
            break
          end
          up = File.dirname(root)
          break if up == root

          root = up
        end
      rescue StandardError
        nil
      end
      uid = begin
        Process.euid
      rescue StandardError
        -1
      end
      {
        running_as_root: uid.zero?,
        runtime_info: { sdk: "ruby/#{VERSION}", runtime: "ruby/#{RUBY_VERSION}"[0, 29], uid: uid },
        packages: found.keys.sort.first(INVENTORY_MAX).map { |name| { ecosystem: 'RubyGems', name: name, version: found[name] } }
      }
    end
  end
end
