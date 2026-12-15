# frozen_string_literal: true

module RedmeShield
  # Address parsing shared by every rule. An address is always compared in one canonical spelling: dotted quad for
  # IPv4 (also when it arrived IPv4-mapped), RFC 5952 for IPv6 — the same spelling the other engines use.
  module Net
    V4_RX = /\A(?:(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9][0-9]|[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9][0-9]|[0-9])\z/
    HEX_GROUP = /\A[0-9a-f]{1,4}\z/i
    PRIVATE_172 = /\A172\.(1[6-9]|2\d|3[01])\./
    CGNAT = /\A100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./
    V6_LOCAL = /\A(?:f[cd]|fe[89ab]|ff)/
    V4_MULTICAST = /\A(?:22[4-9]|23\d)\./

    module_function

    def v4?(str)
      str.length <= 15 && V4_RX.match?(str)
    end

    def ipv4_to_int(ip)
      p = ip.split('.', -1)
      return nil unless p.length == 4

      (p[0].to_i << 24) | (p[1].to_i << 16) | (p[2].to_i << 8) | p[3].to_i
    end

    # 128-bit integer of an IPv6 literal (lower or upper case, optional embedded IPv4), or nil.
    def ipv6_to_big(ip)
      s = ip
      return nil if s.length > 45 || !s.include?(':') || s.include?(':::')

      if s.include?('.')
        cut = s.rindex(':')
        tail = s[(cut + 1)..]
        return nil unless v4?(tail)

        v4 = ipv4_to_int(tail)
        s = "#{s[0..cut]}#{(v4 >> 16).to_s(16)}:#{(v4 & 0xffff).to_s(16)}"
      end
      halves = s.split('::', -1)
      return nil if halves.length > 2

      head = halves[0].empty? ? [] : halves[0].split(':', -1)
      tail = halves.length == 2 && !halves[1].empty? ? halves[1].split(':', -1) : []
      fill = halves.length == 2 ? 8 - head.length - tail.length : 0
      return nil if fill.negative? || head.length + tail.length + fill != 8
      return nil if halves.length == 2 && fill.zero?

      out = 0
      (head + Array.new(fill, '0') + tail).each do |g|
        return nil unless HEX_GROUP.match?(g)

        out = (out << 16) | g.to_i(16)
      end
      out
    end

    def big_to_ipv6(big)
      g = (0..7).map { |i| (big >> ((7 - i) * 16)) & 0xffff }
      best_start = -1
      best_len = 0
      cur_start = -1
      cur_len = 0
      g.each_with_index do |x, i|
        if x.zero?
          if cur_start.negative?
            cur_start = i
            cur_len = 0
          end
          cur_len += 1
          if cur_len > best_len
            best_start = cur_start
            best_len = cur_len
          end
        else
          cur_start = -1
        end
      end
      hex = g.map { |x| x.to_s(16) }
      return hex.join(':') if best_len < 2

      "#{hex[0, best_start].join(':')}::#{hex[(best_start + best_len)..].join(':')}"
    end

    # The canonical spelling of whatever a socket, a header or a list gave us; '' when it is not an address.
    def clean_ip(raw)
      return '' if raw.nil?

      s = raw.is_a?(String) ? raw : raw.to_s
      return '' if s.empty?

      s = s[0, 256] if s.length > 256
      s = s.b.force_encoding(Encoding::UTF_8)
      return '' unless s.valid_encoding?

      s = (s.split(',', 2)[0] || '').strip
      return '' if s.empty?

      if s.start_with?('[') && s.include?(']')
        s = s[1...s.index(']')]
      elsif s.include?('.') && s.include?(':') && s.index(':') == s.rindex(':')
        s = s.split(':', 2)[0]
      end
      zone = s.index('%')
      if zone&.positive?
        return '' unless s.include?(':') # a zone identifier exists only on IPv6 addresses

        s = s[0, zone]
      end
      return v4?(s) ? s : '' unless s.include?(':')
      return '' unless /\A[0-9a-fA-F:.]+\z/.match?(s)

      big = ipv6_to_big(s.downcase)
      return '' if big.nil?

      if (big >> 32) == 0xffff
        v = big & 0xffffffff
        return "#{v >> 24}.#{(v >> 16) & 255}.#{(v >> 8) & 255}.#{v & 255}"
      end
      big_to_ipv6(big)
    end

    V6_NET64 = ((1 << 64) - 1) << 64
    V6_NET56 = ((1 << 56) - 1) << 72
    V6_NET48 = ((1 << 48) - 1) << 80

    # The name an address is quarantined under. A client in global unicast IPv6 space (2000::/3) holds a whole /64, so
    # the quarantine names that network: `2001:db8:1:2::/64`. A Teredo address (2001:0::/32) stands for one IPv4 client
    # and is named by itself, like every IPv4 address and every IPv6 address outside 2000::/3. `ip` is in the canonical
    # spelling (see clean_ip).
    def quarantine_key(ip)
      c = ip.getbyte(0)
      return ip unless (c == 0x32 || c == 0x33) && ip.getbyte(4) == 0x3a # canonical text: four hex digits, the first 2 or 3

      big = ipv6_to_big(ip)
      return ip if big.nil? || (big >> 96) == 0x20010000

      "#{big_to_ipv6(big & V6_NET64)}/64"
    end

    # What the quarantines of one neighbourhood are counted under: the /24 of an IPv4 address, the /48 of a quarantined
    # IPv6 /64. nil for a name that is not counted.
    def quarantine_subnet(key)
      unless key.include?(':')
        dot = key.rindex('.')
        return dot ? key[0..dot] : nil
      end
      return nil unless key.end_with?('/64')

      big = ipv6_to_big(key[0, key.length - 3])
      big.nil? ? nil : "#{big_to_ipv6(big & V6_NET48)}/48"
    end

    # The two wider networks of a quarantined IPv6 /64, as the names they are counted and quarantined under:
    # [`2001:db8:1:200::/56`, `2001:db8:1::/48`]. nil for a name that is not a /64.
    def quarantine_wider(key)
      return nil unless key.end_with?('/64') && key.include?(':')

      big = ipv6_to_big(key[0, key.length - 3])
      big.nil? ? nil : ["#{big_to_ipv6(big & V6_NET56)}/56", "#{big_to_ipv6(big & V6_NET48)}/48"]
    end

    # Loopback, private, link-local, carrier-grade NAT, multicast and the like: never blocked, never quarantined.
    def protected_ip?(ip)
      return true if ip.nil? || ip.empty?
      return true if ['127.0.0.1', '::1', '0.0.0.0', '::'].include?(ip)
      return true if ip.start_with?('10.', '127.', '192.168.', '169.254.')
      return true if PRIVATE_172.match?(ip) || CGNAT.match?(ip)
      return V6_LOCAL.match?(ip) if ip.include?(':')

      V4_MULTICAST.match?(ip)
    end
  end

  # Address set: exact addresses in a hash, IPv4 ranges bucketed by prefix length (at most 33 hash lookups per query
  # however many ranges are loaded), IPv6 ranges in a short list. Built once, then only read.
  class IpSet
    attr_reader :exact

    def initialize
      @exact = {}
      @v4 = {}
      @v6 = []
      @cidr_count = 0
    end

    def self.build(list, **opts)
      set = new
      (list.is_a?(Array) ? list.first(4096) : []).each { |item| set.add(item, **opts) }
      set
    end

    def size
      @exact.size + @cidr_count
    end

    def add(spec, min_v4: 0, min_v6: 0, skip_protected: false)
      raw = spec.to_s.strip[0, 64].to_s
      return false if raw.empty?

      slash = raw.index('/')
      ip = Net.clean_ip(slash ? raw[0, slash] : raw)
      return false if ip.empty? || (skip_protected && Net.protected_ip?(ip))

      unless slash
        @exact[ip] = true
        return true
      end
      bits_str = raw[(slash + 1)..]
      return false unless /\A\d{1,3}\z/.match?(bits_str)

      bits = bits_str.to_i
      if ip.include?(':')
        return false if bits > 128 || bits < min_v6

        big = Net.ipv6_to_big(ip)
        return false if big.nil?
        # A range of a block list lies in global unicast space (2000::/3): nothing else is a client on the internet.
        return false if skip_protected && (big >> 125) != 1

        shift = 128 - bits
        @v6 << [big >> shift, shift]
      else
        return false if bits > 32 || bits < min_v4

        shift = 32 - bits
        (@v4[shift] ||= {})[Net.ipv4_to_int(ip) >> shift] = true
      end
      @cidr_count += 1
      true
    end

    def include?(ip)
      return false if ip.nil? || ip.empty?
      return true if @exact.key?(ip)
      return false if @cidr_count.zero?

      if ip.include?(':')
        return false if @v6.empty?

        big = Net.ipv6_to_big(ip)
        return false if big.nil?

        @v6.any? { |net, shift| (big >> shift) == net }
      else
        return false if @v4.empty?

        n = Net.ipv4_to_int(ip)
        @v4.any? { |shift, nets| nets.key?(n >> shift) }
      end
    end
  end
end
