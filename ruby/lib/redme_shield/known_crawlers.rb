# frozen_string_literal: true

module RedmeShield
  # Known crawlers, as seen by one Shield instance: which operators are in use, the optional ranges of your own,
  # opt-in list updates and opt-in DNS verification.
  #
  # A request from a known crawler address is never refused, quarantined or answered with a decoy: the rule that
  # matched is reported (`crawler_pass`) and the request goes on to the application. The table is consulted only when
  # a rule is about to act on a request, never for a request that passes.
  module KnownCrawlers
    def init_crawlers(opts)
      env = ENV
      off = %w[off 0 false no].include?((opts.key?(:known_crawlers) ? opts[:known_crawlers] : env['REDME_SHIELD_CRAWLERS']).to_s.strip.downcase)
      ids = ->(v) { (v.is_a?(Array) ? v : []).map { |x| x.to_s.strip.downcase }.reject(&:empty?).first(64) }
      custom = IpSet.build(opts.key?(:allow_crawler_cidrs) && !opts[:allow_crawler_cidrs].nil? ? opts[:allow_crawler_cidrs] : RedmeShield.env_list(env['REDME_SHIELD_CRAWLER_CIDRS']))
      skip = ids.call(opts.key?(:exclude_crawlers) && !opts[:exclude_crawlers].nil? ? opts[:exclude_crawlers] : RedmeShield.env_list(env['REDME_SHIELD_CRAWLERS_EXCLUDE'])).to_h { |x| [x, true] }
      k = { on: !off && !@disabled, skip: skip, custom: custom.size.positive? ? custom : nil, lists: nil, table: nil, source: 'builtin', updated: Crawlers::SNAPSHOT,
            passed: 0, by_rule: Hash.new(0), by_crawler: Hash.new(0), seen: {}, dns: nil }
      @crw = k
      # DNS verification is opt-in: crawler_dns: true / REDME_SHIELD_CRAWLER_DNS=on, or naming a domain of your own.
      domains = ids.call(opts.key?(:allow_crawler_domains) && !opts[:allow_crawler_domains].nil? ? opts[:allow_crawler_domains] : RedmeShield.env_list(env['REDME_SHIELD_CRAWLER_DOMAINS']))
      want = opts.key?(:crawler_dns) && !opts[:crawler_dns].nil? ? opts[:crawler_dns] : (RedmeShield.env_flag(env['REDME_SHIELD_CRAWLER_DNS']) ? true : nil)
      suffixes = {} # suffix => [[id, pre], …]: a name under the suffix (and, with `pre`, of that form) is operator `id`
      add_rule = lambda do |sfx, id, pre|
        rules = (suffixes[sfx] ||= [])
        rules << [id, pre] unless rules.include?([id, pre])
      end
      Crawlers::SPEC['dns'].each { |sfx, id, pre| add_rule.call(sfx, id, pre) unless k[:skip].key?(id) }
      refused = []
      named = 0
      domains.each do |raw|
        d = raw.sub(/\.+\z/, '')
        d = d[2..] if d.start_with?('*.')
        d = d.sub(/\A\.+/, '')
        why = Crawlers.domain_fault(d)
        if why.empty?
          named += 1
          add_rule.call(d, d, '') unless suffixes.key?(d)
        else
          refused << %("#{raw[0, 60]}" (#{why}))
        end
      end
      if k[:on] && (want == true || (want.nil? && named.positive?))
        r = opts[:crawler_dns_resolver]
        tmo = opts[:crawler_dns_timeout_ms].to_i
        k[:dns] = { suffixes: suffixes, cache: {}, flying: {}, tokens: 20.0, refill: now_ms, refused: refused.first(8),
                    timeout_ms: [[tmo.zero? ? 300 : tmo, 50].max, 2000].min,
                    resolver: r.respond_to?(:reverse) && r.respond_to?(:resolve) ? r : nil,
                    n: { lookups: 0, verified: 0, unverified: 0, failed: 0, skipped: 0 } }
      end
      if k[:on] && !refused.empty?
        log('warn', 'crawler_domain_refused', "Configuration error in allow_crawler_domains: ignored #{refused.join('; ')}. No crawler is recognised through an ignored entry. Use a domain you control, or the domain of a crawler operator that documents its host names.")
      end
      file = (opts.key?(:crawlers_file) ? opts[:crawlers_file] : env['REDME_SHIELD_CRAWLERS_FILE']).to_s.strip
      return unless k[:on] && !file.empty?

      begin
        st = File.stat(file)
        raise 'not a regular file under 2 MB' unless st.file? && st.size <= 2 * Crawlers::MAX_BYTES

        rep = load_crawler_ranges(JSON.parse(File.read(file, encoding: 'UTF-8')), 'file')
        raise(rep[:kept].values.first || 'no operator list in it') if rep[:updated].empty?

        kept = rep[:kept].keys
        log('warn', 'crawlers_file_partial', "Crawler ranges file: the built-in list was kept for #{kept.first(8).join(', ')} (#{rep[:kept][kept[0]].to_s[0, 80]}).") unless kept.empty?
      rescue StandardError => e
        log('warn', 'crawlers_file', "The crawler ranges file could not be used (#{e.message.to_s[0, 80]}); the built-in snapshot of #{Crawlers::SNAPSHOT} stays in effect.")
      end
    end

    # Which known crawler (if any) an address belongs to: '' or an operator id. Never waits. Published ranges and
    # allow_crawler_cidrs are a table lookup. With DNS verification on, an address outside every range is known only
    # once its lookup has finished: the lookup is started here, on a thread of its own, and until it answers the
    # address is not a crawler.
    def crawler_of_internal(ip, start)
      k = @crw
      return '' if !k[:on] || ip.nil? || ip.empty?
      return 'custom' if k[:custom]&.include?(ip)

      table = k[:table]
      if table.nil?
        table = k[:lists] || !k[:skip].empty? ? Crawlers.build_table(k[:lists] || Crawlers.builtin_lists, k[:skip]) : Crawlers.builtin_table
        k[:table] = table
      end
      id = Crawlers.find(table, ip)
      return id if !id.empty? || k[:dns].nil? || Net.protected_ip?(ip)

      known = @lock.synchronize { k[:dns][:cache][ip] }
      return known[:id] if known && known[:until] > now_ms

      crawler_dns_start(ip) if start
      ''
    end

    # '' or the id of the known crawler this address belongs to, from what is known right now (no waiting).
    def crawler_of(ip)
      crawler_of_internal(Net.clean_ip(ip), true)
    rescue StandardError
      ''
    end

    # Like crawler_of, but waits for a DNS verification that is in progress (at most crawler_dns_timeout_ms).
    def verify_crawler(ip)
      cip = Net.clean_ip(ip)
      id = crawler_of_internal(cip, true)
      d = @crw[:dns]
      return id if !id.empty? || d.nil? || cip.empty?

      job = @lock.synchronize { d[:flying][cip] }
      return '' unless job

      job.join((d[:timeout_ms] / 1000.0) + 0.5)
      known = @lock.synchronize { d[:cache][cip] }
      known && known[:until] > now_ms ? known[:id] : ''
    end

    def crawler_pass(id, rule, ip, path_l)
      k = @crw
      report = @lock.synchronize do
        k[:passed] += 1
        k[:by_rule][rule] += 1
        k[:by_crawler][id] += 1
        @vis[:crawler] += 1
        arm_summary
        # Every request is counted; it is reported once per address and rule per 10 minutes. A replayed canary is
        # reported each time (within the event budget): a crawler has no reason to send one.
        next true if rule == 'canary'

        key = "#{ip}|#{rule}"
        now = now_ms
        last = k[:seen][key]
        next false if last && now - last <= 600_000

        k[:seen].clear if k[:seen].size >= 1024
        k[:seen][key] = now
        true
      end
      seen('crawler_pass', ip, path_l, rule, id) if report
    end

    # host name -> operator id when the name lies under an accepted suffix and, where the rule names a form, has it
    # ('' otherwise). A form is: exactly one label under the suffix, starting with the rule's prefix and followed by
    # digits, a-f and "-" only (the address written into the name).
    def crawler_dns_suffix(host)
      return '' if host.length > 253 || !/\A[a-z0-9._-]+\z/.match?(host)

      sfx = @crw[:dns][:suffixes]
      first = host.index('.')
      at = first
      while at&.positive?
        rules = sfx[host[(at + 1)..]]
        rules&.each { |id, pre| return id if pre.empty? || (at == first && Crawlers.label_fits?(host, at, pre)) }
        at = host.index('.', at + 1)
      end
      ''
    end

    # Bounded: at most Crawlers::DNS_FLYING lookups at once and about ten new ones a second. Beyond that the address
    # is simply not verified now (the ordinary rules apply to it, exactly as without this feature).
    def crawler_dns_start(ip)
      d = @crw[:dns]
      @lock.synchronize do
        job = d[:flying][ip]
        return job if job

        now = now_ms
        d[:tokens] = [20.0, d[:tokens] + ((now - d[:refill]) / 100.0)].min
        d[:refill] = now
        if d[:flying].size >= Crawlers::DNS_FLYING || d[:tokens] < 1
          d[:n][:skipped] += 1
          return nil
        end
        d[:tokens] -= 1
        d[:n][:lookups] += 1
        job = Thread.new do
          r = begin
            crawler_dns_verify(ip)
          rescue StandardError
            { id: '', sure: false }
          end
          verified = @lock.synchronize do
            d[:flying].delete(ip)
            d[:cache].delete(ip)
            d[:cache].delete(d[:cache].first[0]) if d[:cache].size >= Crawlers::DNS_CACHE
            ttl = r[:id].empty? ? (r[:sure] ? Crawlers::DNS_NO_MS : Crawlers::DNS_ERR_MS) : Crawlers::DNS_OK_MS
            d[:cache][ip] = { id: r[:id], until: now_ms + ttl }
            if !r[:id].empty?
              d[:n][:verified] += 1
              true
            else
              d[:n][r[:sure] ? :unverified : :failed] += 1
              false
            end
          end
          if verified
            # Whatever the ordinary rules did to this address while the lookup ran is undone.
            unquarantine(ip)
            seen('crawler_verified', ip, '', r[:host].to_s[0, 120], r[:id])
          end
        end
        job.report_on_exception = false
        d[:flying][ip] = job
      end
    end

    # Forward-confirmed reverse DNS: the address must have a PTR name under an accepted suffix, and that name must
    # resolve back to the same address. A PTR record alone proves nothing (whoever holds an address writes its PTR).
    # Returns { id:, sure:, host: }: `sure` is false when the answer is a timeout or a resolver error.
    def crawler_dns_verify(ip)
      d = @crw[:dns]
      six = ip.include?(':')
      res = d[:resolver]
      own = nil
      if res.nil?
        require 'resolv'
        require 'timeout'
        own = Resolv::DNS.new
        own.timeouts = [d[:timeout_ms] / 1000.0]
        res = SystemResolver.new(own)
      end
      work = lambda do
        names = res.reverse(ip)
        tried = 0
        (names.is_a?(Array) ? names.first(8) : []).each do |raw|
          host = raw.to_s.downcase.sub(/\.\z/, '')
          id = crawler_dns_suffix(host)
          next if id.empty?

          tried += 1
          break if tried > 2

          back = res.resolve(host, six ? 6 : 4)
          (back.is_a?(Array) ? back.first(64) : []).each { |a| return { id: id, sure: true, host: host } if Net.clean_ip(a.to_s) == ip }
        end
        { id: '', sure: true }
      end
      begin
        own ? Timeout.timeout(d[:timeout_ms] / 1000.0) { work.call } : work.call
      rescue StandardError => e
        { id: '', sure: e.respond_to?(:code) && %w[ENOTFOUND ENODATA].include?(e.code.to_s) }
      ensure
        own&.close
      end
    end

    # The system resolver, through Ruby's standard library. A name that does not exist is an empty answer.
    class SystemResolver
      def initialize(dns)
        @dns = dns
      end

      def reverse(ip)
        @dns.getnames(ip).map(&:to_s)
      end

      def resolve(host, family)
        type = family == 6 ? Resolv::DNS::Resource::IN::AAAA : Resolv::DNS::Resource::IN::A
        @dns.getresources(host, type).map { |r| r.address.to_s }
      end
    end

    # Replaces the ranges of the operators named in `doc` ({ 'ops' => { id => [cidr, …] } }, as
    # Crawlers.fetch_ranges and `redme-shield crawlers update` produce). An operator's list is taken only if every
    # entry validates and it neither shrank by more than half nor grew beyond the limits; otherwise the list in use is
    # kept and the reason reported. Returns { updated: [ids], kept: { id => reason } }.
    def load_crawler_ranges(doc, source = 'loaded')
      k = @crw
      rep = { updated: [], kept: {} }
      given = doc.is_a?(Hash) && doc['ops'].is_a?(Hash) ? doc['ops'] : nil
      if given.nil?
        rep[:kept]['*'] = 'not a crawler ranges document'
        return rep
      end
      cur = k[:lists] || Crawlers.builtin_lists
      nxt = cur.dup
      grew = []
      Crawlers::IDS.each do |id|
        next unless given.key?(id)

        list = given[id]
        begin
          raise ArgumentError, 'not a list of prefixes' unless list.is_a?(Array) && list.all? { |c| c.is_a?(String) }

          Crawlers.check_list(list)
          had = k[:lists] ? cur[id].length : Crawlers::PUBLISHED[id]
          raise ArgumentError, "shrank from #{had} to #{list.length} entries" if list.length * 2 < had
          raise ArgumentError, "grew from #{had} to #{list.length} entries" if list.length > [had * Crawlers::GROW, Crawlers::GROW_ENTRIES].max

          was4, was6 = Crawlers.space(cur[id])
          now4, now6 = Crawlers.space(list)
          raise ArgumentError, "covers #{now4} IPv4 addresses, more than the #{Crawlers::MAX_V4} allowed for one operator" if now4 > Crawlers::MAX_V4
          raise ArgumentError, "covers #{now6.floor} IPv6 /64s, more than the #{Crawlers::MAX_V6} allowed for one operator" if now6 > Crawlers::MAX_V6
          raise ArgumentError, "covers #{now4} IPv4 addresses, more than #{Crawlers::GROW} times the #{was4} in use" if now4 > [was4 * Crawlers::GROW, Crawlers::GROW_V4].max
          raise ArgumentError, "covers #{now6.floor} IPv6 /64s, more than #{Crawlers::GROW} times the #{was6.floor} in use" if now6 > [was6 * Crawlers::GROW, Crawlers::GROW_V6].max

          grew << "#{id} #{was4} to #{now4} IPv4 addresses" if now4 > was4 * 1.5 && now4 > Crawlers::GROW_V4
          nxt[id] = list.map(&:strip)
          rep[:updated] << id
        rescue StandardError => e
          rep[:kept][id] = e.message.to_s[0, 120]
        end
      end
      return rep if rep[:updated].empty?

      t4 = 0
      t6 = 0r
      nxt.each_value do |list|
        a, b = Crawlers.space(list)
        t4 += a
        t6 += b
      end
      if t4 > Crawlers::TOTAL_V4 || t6 > Crawlers::TOTAL_V6
        rep[:updated].each { |id| rep[:kept][id] = "the combined ranges would cover #{t4} IPv4 addresses and #{t6.floor} IPv6 /64s, more than the #{Crawlers::TOTAL_V4} and #{Crawlers::TOTAL_V6} allowed" }
        rep[:updated] = []
        return rep
      end
      @lock.synchronize do
        k[:lists] = nxt
        k[:table] = nil
        k[:source] = source.to_s[0, 16]
        k[:updated] = doc['updated'].is_a?(String) && /\A[0-9T:.Z+-]{10,35}\z/.match?(doc['updated']) ? doc['updated'] : Time.now.utc.strftime('%Y-%m-%dT%H:%M:%S.%LZ')
      end
      log('warn', 'crawlers_list_grew', "Crawler ranges: a list grew by more than half (#{grew.first(4).join('; ')}). Check that the source is the operator's own.") unless grew.empty?
      rep
    end

    # Opt-in: downloads the published lists now and applies them to this instance. Nothing calls this for you.
    # A list that failed, did not validate, shrank by more than half or grew beyond the limits leaves the ranges in
    # use untouched.
    def refresh_crawler_ranges(timeout_ms: 5000)
      return { updated: [], kept: { '*' => 'known crawlers are switched off' } } unless @crw[:on]

      doc = Crawlers.fetch_ranges(timeout_ms: timeout_ms, transport: @transport)
      rep = load_crawler_ranges(doc, 'refreshed')
      refused = rep[:kept].keys
      doc['failed'].each { |id, why| rep[:kept][id] = why }
      log('warn', 'crawlers_update_kept', "Crawler range update: the ranges in use were kept for #{refused.first(8).join(', ')} (#{rep[:kept][refused[0]].to_s[0, 100]}).") unless refused.empty?
      rep
    end

    def crawler_stats
      k = @crw
      d = k[:dns]
      {
        enabled: k[:on],
        snapshot: Crawlers::SNAPSHOT,
        source: k[:source],
        updated: k[:updated],
        operators: Crawlers::IDS.reject { |id| k[:skip].key?(id) },
        custom_ranges: k[:custom] ? k[:custom].size : 0,
        passed: k[:passed],
        by_rule: k[:by_rule].dup,
        by_crawler: k[:by_crawler].dup,
        dns: if d
               { enabled: true, suffixes: d[:suffixes].flat_map { |sfx, rules| rules.map { |_id, pre| pre.empty? ? sfx : "#{pre}*.#{sfx}" } },
                 refused: d[:refused].dup, timeout_ms: d[:timeout_ms], cached: d[:cache].size, in_progress: d[:flying].size }.merge(d[:n])
             else
               { enabled: false }
             end
      }
    end
  end
end
