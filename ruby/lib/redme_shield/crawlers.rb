# frozen_string_literal: true

require 'json'

module RedmeShield
  # Known crawlers. Search engines, link-preview fetchers and AI crawlers are recognised by the address a request
  # comes from, never by its User-Agent. The ranges are the snapshot in data/crawlers.json: the same text, written by
  # the same generator (tools/gen_crawlers.py), that the other engines embed. Nothing here makes a network call
  # unless fetch_ranges is called.
  module Crawlers
    SPEC_TEXT = File.read(File.join(__dir__, 'data', 'crawlers.json'), encoding: 'UTF-8').freeze
    SPEC = JSON.parse(SPEC_TEXT).freeze
    SNAPSHOT = SPEC['date']
    IDS = SPEC['ops'].map { |row| row[0] }.freeze
    PUBLISHED = SPEC['ops'].to_h { |row| [row[0], row[1]] }.freeze
    # A published prefix is accepted only if it is a public range no broader than this (same floor in every engine).
    MIN_V4 = 12
    MIN_V6 = 24
    MAX_BYTES = 1024 * 1024
    MAX_ENTRIES = 5000
    DNS_CACHE = 4096
    DNS_FLYING = 8
    DNS_OK_MS = 86_400_000
    DNS_NO_MS = 3_600_000
    DNS_ERR_MS = 300_000
    # What an update may bring in. The same numbers in every engine: test/test_hardening.rb compares each constant
    # here with the Node.js engine's source, so a change there that is not made here fails the tests.
    GROW = 3
    GROW_ENTRIES = 128
    GROW_V4 = 16_384
    GROW_V6 = 2**18
    MAX_V4 = 2**21
    MAX_V6 = 2**40
    TOTAL_V4 = 2**22
    TOTAL_V6 = 2**41
    RENTED_PTR = SPEC['rented'].freeze
    PUBLIC_SLD = SPEC['sld'].to_h { |x| [x, true] }.freeze
    # Labels that are a registry's second level only under the country codes listed ("or" => "at bi … kr").
    PUBLIC_SLD_CC = (SPEC['sldcc'] || {}).flat_map { |label, codes| codes.split(' ').map { |cc| ["#{label}.#{cc}", true] } }.to_h.freeze
    DNS_PREFIXED = SPEC['dns'].select { |row| !row[2].empty? }.map { |row| row[0] }.freeze
    V4_RESERVED = [[0x00000000, 0x00ffffff], [0x0a000000, 0x0affffff], [0x64400000, 0x647fffff], [0x7f000000, 0x7fffffff], [0xa9fe0000, 0xa9feffff], [0xac100000, 0xac1fffff], [0xc0a80000, 0xc0a8ffff], [0xe0000000, 0xffffffff]].freeze

    Table = Struct.new(:names, :v4, :v6, :size)

    @lock = Mutex.new
    @builtin_lists = nil
    @builtin_table = nil

    module_function

    # The operators in the built-in snapshot: id, number of published entries, and where the list is published.
    def operators
      IDS.map { |id| { id: id, entries: PUBLISHED[id], url: SPEC['src'][id] } }
    end

    def builtin_lists
      @lock.synchronize { @builtin_lists ||= SPEC['ops'].to_h { |id, _n, ranges| [id, ranges.split(' ').freeze] }.freeze }
    end

    def builtin_table
      lists = builtin_lists
      @lock.synchronize { @builtin_table ||= build_table(lists, nil) }
    end

    # One published prefix as [v4?, lowest, highest, bits], or nil when it is malformed, not public, or too broad.
    def range(text)
      raw = text.is_a?(String) ? text.strip : ''
      return nil if raw.empty? || raw.length > 49 || raw.include?('%')

      slash = raw.index('/')
      host = slash ? raw[0, slash] : raw
      v4 = Net.v4?(host)
      big = v4 ? Net.ipv4_to_int(host) : (/\A[0-9a-fA-F:.]+\z/.match?(host) ? Net.ipv6_to_big(host.downcase) : nil)
      return nil if big.nil?

      bits = v4 ? 32 : 128
      if slash
        b = raw[(slash + 1)..]
        return nil unless /\A\d{1,3}\z/.match?(b)

        bits = b.to_i
      end
      return nil if bits > (v4 ? 32 : 128) || bits < (v4 ? MIN_V4 : MIN_V6)

      span = 1 << ((v4 ? 32 : 128) - bits)
      lo = (big / span) * span
      hi = lo + span - 1
      if v4
        return nil if V4_RESERVED.any? { |a, z| lo <= z && hi >= a }
      elsif (lo >> 125) != 1
        return nil # global unicast (2000::/3) only
      end
      [v4, lo, hi, bits]
    end

    # Disjoint, sorted ranges with the operator each belongs to. Where two lists overlap, the range that starts first
    # (then the operator listed first) names the address. Looked up by binary search.
    def build_table(lists, skip)
      names = []
      r4 = []
      r6 = []
      lists.each do |id, list|
        next if skip&.key?(id)

        k = names.length
        names << id
        list.each do |c|
          r = range(c)
          (r[0] ? r4 : r6) << [r[1], r[2], k] if r
        end
      end
      flat = lambda do |rows|
        rows.sort_by! { |a, _b, k| [a, k] }
        lo = []
        hi = []
        op = []
        last = nil
        rows.each do |a, b, k|
          if last.nil? || a > last
            lo << a
            hi << b
            op << k
            last = b
          elsif b > last
            lo << (last + 1)
            hi << b
            op << k
            last = b
          end
        end
        [lo.freeze, hi.freeze, op.freeze].freeze
      end
      size = r4.length + r6.length
      Table.new(names.freeze, flat.call(r4), flat.call(r6), size).freeze
    end

    def find(table, ip)
      six = ip.include?(':')
      key = six ? Net.ipv6_to_big(ip) : Net.ipv4_to_int(ip)
      return '' if key.nil?

      lo, hi, op = six ? table.v6 : table.v4
      at = lo.bsearch_index { |x| x > key }
      at = at.nil? ? lo.length - 1 : at - 1
      at >= 0 && key <= hi[at] ? table.names[op[at]] : ''
    end

    # A list as an operator publishes it. Any entry that is malformed, not public or too broad rejects the whole list.
    def check_list(list)
      raise ArgumentError, 'empty list' if !list.is_a?(Array) || list.empty?
      raise ArgumentError, 'too many entries' if list.length > MAX_ENTRIES
      raise ArgumentError, 'an entry is malformed, not public or too broad' unless list.all? { |c| range(c) }

      list
    end

    # How much address space a list covers: IPv4 addresses and IPv6 /64s (a /48 is 65,536 of them).
    def space(list)
      v4 = 0
      v6 = 0r
      list.each do |c|
        r = range(c)
        next unless r

        if r[0]
          v4 += 2**(32 - r[3])
        else
          v6 += 2r**(64 - r[3])
        end
      end
      [v4, v6]
    end

    # Why a reverse-DNS domain cannot be used ('' when it can). `d` is lower-case, without "*." and surrounding dots.
    def domain_fault(d)
      labels = d.split('.', -1)
      tld = labels[-1].to_s
      return 'not a domain name (at least two labels needed)' if d.length < 4 || d.length > 253 || labels.length < 2

      labels.each do |l|
        return 'not a valid domain name' if l.empty? || l.length > 63 || l.start_with?('-') || l.end_with?('-') || !/\A[a-z0-9-]+\z/.match?(l)
      end
      return 'not a valid domain name' if /\A[0-9]+\z/.match?(tld)
      return 'a public suffix, shared by unrelated sites' if labels.length == 2 && tld.length == 2 && (PUBLIC_SLD.key?(labels[0]) || PUBLIC_SLD_CC.key?(d))

      RENTED_PTR.each do |r|
        return "at or under #{r}, where names go to every customer or to anyone who registers one" if d == r || d.end_with?(".#{r}")
      end
      DNS_PREFIXED.each do |r|
        return "#{r} is recognised only by the host-name form its operator documents, which is built in" if d == r || d.end_with?(".#{r}")
      end
      numeric = 0
      labels.each do |l|
        groups = l.split('-', -1).count { |g| /\A[0-9]+\z/.match?(g) }
        return 'a name derived from an IP address' if groups >= 4 || (groups >= 3 && l.start_with?('ip-'))

        numeric = /\A[0-9]+\z/.match?(l) ? numeric + 1 : 0
        return 'a name derived from an IP address' if numeric >= 4
      end
      ''
    end

    # True when the first label of `host` (ending at `stop`) starts with `pre` and continues with digits, a-f and "-" only.
    def label_fits?(host, stop, pre)
      return false if stop <= pre.length || !host.start_with?(pre)

      /\A[0-9a-f-]+\z/.match?(host[pre.length...stop])
    end

    # {"prefixes":[{"ipv4Prefix":…}|{"ipv6Prefix":…}]} or one prefix per line.
    def parse_list(text)
      out = []
      t = text.to_s
      if t.lstrip.start_with?('{')
        doc = JSON.parse(t)
        raise ArgumentError, 'no prefixes' unless doc.is_a?(Hash) && doc['prefixes'].is_a?(Array)

        doc['prefixes'].first(MAX_ENTRIES + 1).each do |item|
          c = item.is_a?(Hash) ? (item['ipv4Prefix'] || item['ipv6Prefix']) : nil
          raise ArgumentError, 'an entry has no prefix' unless c.is_a?(String)

          out << c.strip
        end
      else
        t.each_line do |line|
          c = line.strip
          out << c unless c.empty? || c.start_with?('#')
        end
      end
      check_list(out)
    end

    # Downloads the lists the operators publish (fixed https URLs, no redirects, 1 MB and `timeout_ms` per list).
    # Never raises: an operator whose list could not be fetched or did not validate is named in 'failed'.
    # This is the only function that contacts those hosts, and nothing calls it unless you do.
    def fetch_ranges(timeout_ms: 5000, transport: nil)
      wait = [[timeout_ms.to_i, 500].max, 30_000].min
      transport ||= Http.method(:request)
      ops = {}
      failed = {}
      threads = IDS.select { |id| SPEC['src'][id] }.map do |id|
        Thread.new do
          url = SPEC['src'][id]
          raise ArgumentError, 'https only' unless url.start_with?('https://')

          r = transport.call('GET', url, { 'accept' => 'application/json, text/plain', 'user-agent' => "redme-shield/#{SDK_VERSION} (crawler range update)" }, '', wait, MAX_BYTES)
          raise ArgumentError, (r[:status].to_i.zero? ? r[:error].to_s : "HTTP #{r[:status]}") unless r[:status] == 200

          [id, parse_list(r[:body]), nil]
        rescue StandardError => e
          [id, nil, e.message.to_s[0, 80]]
        end
      end
      threads.each do |t|
        id, list, err = t.value
        list ? ops[id] = list : failed[id] = err
      end
      { 'format' => 1, 'updated' => Time.now.utc.strftime('%Y-%m-%dT%H:%M:%S.%LZ'), 'ops' => ops, 'failed' => failed }
    end
  end
end
