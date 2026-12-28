# frozen_string_literal: true

# Redme Shield — open-source AI hacking shield (Ruby 3.1+, zero dependencies, MIT License).
# Security & Responsible Disclosure: support@redme.ai (https://redme.ai/.well-known/security.txt)
#
# The same engine as the Node.js, Python and Go ones: same decoys, canaries, quarantine, client-address rules and
# known-crawler table (the shared vectors in tests/ run against all of them).
#
#   bundle add redme-shield && bundle exec redme-shield init
#
#   use RedmeShield::Middleware                      # Rack, Sinatra (config.ru)
#   config.middleware.insert_before 0, RedmeShield::Middleware   # Rails (done for you by the Railtie)
#
# Connect Redme Shield Pro / Ultra (https://redme.ai/app?tab=shield):
#
#   REDME_SHIELD_URL=https://redme.ai
#   REDME_SHIELD_KEY_ID=sk_...
#   REDME_SHIELD_SECRET=shs_...

require 'json'
require 'openssl'
require 'securerandom'
require 'monitor'
require 'time'

require_relative 'redme_shield/version'
require_relative 'redme_shield/net'
require_relative 'redme_shield/crawlers'

module RedmeShield
  DATA_DIR = File.join(__dir__, 'redme_shield', 'data')
  # Decoy table: the JSON text the other engines embed (one generated source, so they cannot drift). `paths` maps a
  # request path to a kind, `kinds` holds the content type and one or more bodies for that kind. Placeholders:
  # {T} canary, {B} base64("ci:" + canary), {H} 40 hex characters, {N} operator notice.
  DECOY_SPEC = JSON.parse(File.read(File.join(DATA_DIR, 'decoys.json'), encoding: 'UTF-8')).freeze
  EDGE_DECOYS = DECOY_SPEC['paths'].freeze
  DECOY_KINDS = DECOY_SPEC['kinds'].freeze
  DECOY_WORLD = DECOY_SPEC['world'].freeze
  # Paths nobody who uses an application asks for, besides the exact ones in the table above: a copy of a secret file under
  # another name or in another folder, a path that climbs out of the web root, a system file, the cloud metadata address.
  # A request a browser assembled is left to the application (an image link on any page can make a browser ask), and so are the
  # pages of a file browser or a code host, which show such files on purpose, and a published template (.env.example).
  NEVER_SHOWN_RX = %r~\A/_next/data/[^/]+/(?:[^/.][^/]*/)*[^/.][^/]*\.json\z|\A/(?:[^/]+/){0,3}(?:api/contents|files|edit|tree|lab|view|notebooks|raw|download|dav|webdav|vscode-remote-resource)/|\A/[^/]+/[^/]+/(?:-/)?(?:raw|blob|src|browse|edit|tree|commits?)/|/-/(?:raw|blob|blame|edit|tree|commits?)/|/repos/[^/]+/[^/]+/(?:raw|media|contents|archive)/|/(?:contents|repository/files)/|/v[0-9]+/objects?/|/\.env\.(?:example|sample|dist|template)\z|/\.env[a-z0-9_.-]*\.(?:[cm]?[jt]s|html?|md)\z~.freeze
  NEVER_FILES = [
    ['env', %r~/\.env(?:[0-9]+|[._-][a-z0-9_.-]*)?\~?(?:;[^/]*)?(?:/|%20|[ \t])*\z|/[a-z0-9_-]+\.env(?:[._-](?:bak|backup|old|orig|save|swp|tmp|local|dev|prod|production|staging|example|sample|dist|[0-9]+))?\~?(?:;[^/]*)?(?:/|%20|[ \t])*\z~],
    ['git_config', %r~/\.git/?\z|/\.git/(?:config|index|logs|commit_editmsg|orig_head|description|hooks)(?:/|\z)|\A/\.git/(?:head|objects|packed-refs|fetch_head|refs)(?:/|\z)~],
    ['ssh', %r~/\.ssh/|/id_(?:rsa|dsa|ecdsa|ed25519)\z~],
    ['aws_credentials', %r~/\.aws/~],
    ['kube', %r~/\.kube/~],
    ['docker', %r~/\.docker/~],
    ['svn', %r~/\.(?:svn|hg)/~],
    ['npmrc', %r~/\.npmrc\z~],
    ['htpasswd', %r~/\.htpasswd\z~],
    ['php', %r~/wp-config\.php(?:[._-](?:bak|backup|old|orig|save|swp|txt|new|tmp|copy|dist|[0-9]+))?\~?\z~],
    ['sql', %r~\A/(?:(?:backups?|sql|db|database|dumps?|old|tmp|www|public|admin|data|\.\.)/)?(?:backup|database|db|dump)\.sql(?:\.(?:gz|zip|bz2|xz|tgz|tar|7z|rar|old|bak))?\z~],
    ['sftp', %r~/(?:\.vscode/sftp|sftp-config)\.json\z~],
    ['env', %r~/\.(?:pgpass|netrc|git-credentials|bash_history)\z|/\.gnupg/~],
    # key files of cloud and AI tools
    ['env', %r~/\.config/gcloud/|/application_default_credentials\.json\z|/\.composer/auth\.json\z|/\.(?:s3cfg|boto)\z|/\.env[0-9]{1,2}\z|/\.claude/\.credentials\.json\z|/\.codex/auth\.json\z|\A/(?:gcp|gcloud|google|aws|azure|firebase|vertex(?:-?ai)?|gemini|openai|anthropic)[-_](?:cloud[-_])?(?:credentials?|service[-_]?account|adminsdk)(?:[-_]key)?\.json\z~]
  ].freeze
  NEVER_ANYWHERE_RX = %r~\A/etc/(?:passwd|shadow)-?\z|\A/proc/(?:self/|[0-9]+/(?:environ|cmdline|maps)\z)|\A/(?:c:/)?(?:windows/)?(?:win|boot)\.ini\z|\A/run/secrets/|(?:169\.254\.169\.254|metadata\.google\.internal)/(?:latest|computemetadata|metadata|opc|openstack)(?:/|\z)|%(?:c0%(?:af|ae|2f|5c)|e0%80%(?:af|ae|2f)|c1%(?:9c|1c|af)|ef%bc%8e%ef%bc%8e)|\uFF0E\uFF0E|(?:'|%27)(?:%20|\+|[ \t])*(?:or|and)(?:%20|\+|[ \t])*(?:'|%27)?[0-9]+(?:'|%27)?(?:%20|\+|[ \t])*(?:=|%3d)(?:%20|\+|[ \t])*(?:'|%27)?[0-9]+|(?:\A|[^a-z0-9_]|%20)union(?:%20|\+|[ \t])+(?:all(?:%20|\+|[ \t])+)?select(?:%20|\+|[ \t]|/)|(?:\A|[^a-z0-9_]|%20)(?:pg_sleep|benchmark|extractvalue|updatexml)(?:%20|\+|[ \t])*(?:\(|%28)|(?:%7b|\{){2}(?:%20|\+|[ \t])*[0-9]+(?:%20|\+|[ \t])*(?:\*|%2a|[+\-/])(?:%20|\+|[ \t])*[0-9]+(?:%20|\+|[ \t])*(?:%7d|\}){2}|(?:\$|%24)(?:%7b|\{)(?:%20|\+|[ \t])*(?:jndi:|[0-9]+(?:%20|\+|[ \t])*(?:\*|%2a|[+\-/])(?:%20|\+|[ \t])*[0-9]+(?:%20|\+|[ \t])*(?:%7d|\}))~.freeze
  # What a path that leads above the web root is after. Without one of these it is a wrong link (`/../img/a.png`), which some
  # HTTP clients send as it stands.
  NEVER_CLIMB_RX = %r~\.\.(?:\\|%2f|%5c)|/etc/(?:passwd|shadow|group|hosts|hostname|issue|crontab)-?\z|/etc/(?:nginx|apache2|ssh|mysql)/|/proc/(?:self/|(?:version|cpuinfo|[0-9]+/(?:environ|cmdline|maps))\z)|/run/secrets/|(?:win|boot)\.ini\z~.freeze
  # Traversal inside a deep application prefix targeting a system file (even when the prefix keeps depth >= 0).
  NEVER_DOTDOT_SEG_RX = %r~(?:\A|[/\\]|%2f|%5c)\.\.(?:[/\\;]|%2f|%5c|%3b|\z)~.freeze
  NEVER_SYS_TARGET_RX = %r~(?:[/\\]|%2f|%5c)(?:etc(?:[/\\]|%2f|%5c)(?:passwd|shadow|group|hosts|hostname|issue|crontab)-?\z|etc(?:[/\\]|%2f|%5c)(?:nginx|apache2|ssh|mysql)(?:[/\\]|%2f|%5c)|proc(?:[/\\]|%2f|%5c)(?:self(?:[/\\]|%2f|%5c)|(?:version|cpuinfo|[0-9]+(?:[/\\]|%2f|%5c)(?:environ|cmdline|maps))\z)|run(?:[/\\]|%2f|%5c)secrets(?:[/\\]|%2f|%5c)|(?:win|boot)\.ini\z)~.freeze
  # Link previews and search engines fetch whatever address somebody posted.
  NEVER_PREVIEW_RX = %r~facebookexternalhit|slackbot|slack-imgproxy|kakaotalk-scrap|telegrambot|twitterbot|discordbot|linkedinbot|whatsapp|googlebot|bingbot|yeti/|naverbot|daum|applebot~i.freeze
  LEGACY_KINDS = { 'git' => 'git_config', 'aws' => 'aws_credentials', 'backup' => 'env', 'actuator' => 'actuator_env' }.freeze
  NOTICE_PREFIX = { 'env' => '# ', 'aws_credentials' => '# ', 'php' => '// ', 'sql' => '-- ' }.freeze
  # Default User-Agent strings of public scanning tools. Observed and reported by default; refusing is opt-in.
  SCANNER_UAS = ['feroxbuster', 'gobuster', 'wpscan', 'whatweb', 'fuzz faster u fool', 'nikto', 'sqlmap', 'nuclei', 'dirbuster', 'wfuzz', 'masscan', 'zgrab', 'nmap scripting engine', '() { :;'].freeze
  SCANNER_UA_RX = Regexp.new(SCANNER_UAS.map { |x| Regexp.escape(x) }.join('|'), Regexp::IGNORECASE)
  HEADLESS_UAS = %w[headlesschrome playwright puppeteer selenium phantomjs chromedp cypress webdriver].freeze
  HEADLESS_UA_RX = Regexp.new(HEADLESS_UAS.map { |x| Regexp.escape(x) }.join('|'), Regexp::IGNORECASE)

  def self.mint_headless_bypass(secret, now_s: nil)
    s = secret.to_s.strip
    raise ArgumentError, 'bypass_token must be at least 16 characters' if s.bytesize < 16

    ts = (now_s.nil? ? Time.now.to_i : now_s.to_i).to_s
    key = OpenSSL::Digest::SHA256.digest(s)
    mac = OpenSSL::HMAC.hexdigest('SHA256', key, "shield-bypass:#{ts}")
    "v1.#{ts}.#{mac}"
  end
  SENSITIVE_QKEY_RX = /(?:\A(?:code|state|nonce|sig|signature|auth|authorization|jwt|sid|session|key|apikey|api_key|pwd|passwd)\z|token|secret|password|apikey|api_key)/i
  SUBADDRESS_HOSTS = %w[outlook.com hotmail.com live.com icloud.com me.com proton.me protonmail.com fastmail.com yahoo.com naver.com kakao.com daum.net].freeze
  FULL_STOP_LOOKALIKES = /[。‧·・܁܂]/
  JS_SPACE = /[\s   -     　﻿]/

  # Input bounds (identical in every engine).
  MAX_PATH = 2048
  MAX_UA = 512
  MAX_AUTH = 4096
  MAX_EMAIL = 320
  MAX_XFF = 1024
  MAX_RESP_BYTES = 4 * 1024 * 1024
  CANARY_SCAN_BYTES = 65_536
  CANARY_MAX_WINDOWS = 32
  CANARY_MAX_CHECKS = 8 # candidates verified per request, over all headers, query and path together
  CANARY_MAX_HEADERS = 64
  CANARY_MAX_PREFIXES = 256 # places per request where the canary prefix stands without a canary after it
  CANARY_STUFFED = '000000000000' # stands for the nonce when a request was filled with look-alike tokens
  EVENT_RESERVE = 5 # of the 20 automatic reports in a burst, kept for a replayed canary
  MAX_PER_SUBNET = 64 # quarantined addresses in one IPv4 /24, quarantined /64s in one IPv6 /48
  QUARANTINE_WIDE_56_AFTER = 8 # quarantined /64s of one IPv6 /56 after which the whole /56 is quarantined
  MAX_QUARANTINE_MS = 86_400_000 # the longest any quarantine lasts, here and in a shared state directory
  OFF_WORDS = %w[off 0 false no].freeze
  # A path with a `.` or `..` segment (also when something follows a `;` in it), a doubled slash, a backslash, a control
  # character, or one of them percent-encoded (lower case).
  UNSETTLED_PATH_RX = %r{/\.{1,2}(?:[/;]|\z)|//|\\|[\x00-\x1f\x7f]|%2f|%5c|%2e|%[01][0-9a-f]|%7f|%c0%(?:af|ae|2f)|%e0%80%(?:af|ae)|%c1%9c|%ef%bc%8f|\uff0f}
  ETAG_RX = /\A[\x21-\x7e]{1,128}\z/
  CREDENTIAL_HEADER_RX = /auth|key|token|secret|passw|credential/
  CDN_MARKER_HEADERS = %w[cf-ray cf-connecting-ip cdn-loop x-amz-cf-id x-vercel-id fastly-client-ip true-client-ip x-azure-fdid x-akamai-edgescape].freeze

  # Server-pushed rules are refused when they are generic enough to match ordinary traffic.
  BENIGN_UAS = [
    'mozilla/5.0 (windows nt 10.0; win64; x64) applewebkit/537.36 (khtml, like gecko) chrome/131.0.0.0 safari/537.36 edg/131.0.0.0',
    'mozilla/5.0 (macintosh; intel mac os x 10_15_7) applewebkit/605.1.15 (khtml, like gecko) version/18.1 safari/605.1.15',
    'mozilla/5.0 (x11; linux x86_64; rv:133.0) gecko/20100101 firefox/133.0',
    'mozilla/5.0 (iphone; cpu iphone os 18_1 like mac os x) applewebkit/605.1.15 (khtml, like gecko) version/18.1 mobile/15e148 safari/604.1',
    'mozilla/5.0 (linux; android 14; sm-s928n) applewebkit/537.36 (khtml, like gecko) chrome/131.0.0.0 mobile safari/537.36 samsungbrowser/27.0',
    'mozilla/5.0 (compatible; googlebot/2.1; +http://www.google.com/bot.html)',
    'mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)',
    'mozilla/5.0 (compatible; yeti/1.1; +https://naver.me/spd)',
    'stripe/1.0 (+https://stripe.com/docs/webhooks)',
    'mozilla/5.0+(compatible; uptimerobot/2.0; http://www.uptimerobot.com/)',
    'facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)',
    'slackbot-linkexpanding 1.0 (+https://api.slack.com/robots)',
    'kube-probe/1.31', 'elb-healthchecker/2.0', 'googlehc/1.0'
  ].freeze
  BENIGN_PATHS = %w[
    / /index.html /favicon.ico /robots.txt /sitemap.xml /manifest.json /api/ /static/ /assets/
    /_next/ /public/ /images/ /css/ /js/ /health /healthz /login /logout /signup /auth/
    /oauth/ /webhook /webhooks/ /graphql /.well-known/ /admin/ /app/ /docs/ /v1/ /v2/
    /home /about /contact /pricing /blog/ /search /products/ /product/ /cart /checkout
    /orders/ /account/ /accounts/ /profile /settings /dashboard /users/ /user/ /register
    /password/ /media/ /uploads/ /files/ /download/ /img/ /fonts/ /dist/ /build/ /v3/
  ].freeze
  # Folders nearly every application serves from. A path rule inside one of them must name at least four characters
  # of what follows, so that a rule cannot cover a whole folder with one or two letters.
  BENIGN_DIRS = BENIGN_PATHS.select { |p| p.length > 1 && p.end_with?('/') }.freeze
  BENIGN_UAS_FOLDED = BENIGN_UAS.map { |u| u.gsub(/[0-9]+/, '0') }.freeze
  BENIGN_PATHS_BARE = BENIGN_PATHS.to_h { |p| [p.length > 1 && p.end_with?('/') ? p[0..-2] : p, true] }.freeze

  NO_STORE = { 'cache-control' => 'private, no-store' }.freeze
  PATH_WORD_RX = /\A\.?[a-z][a-z0-9._-]{0,23}\z/
  # A planted canary: a value the operator stores where no honest client reads it (a made-up admin row, an unused
  # entry of a secret store). It is a canary followed by its own name in hex, so every worker that shares the seed can
  # say which one came back, without a table (the name is not readable in it).
  PLANTED_KINDS = { 'key' => 'k', 'bearer' => 'b', 'session' => 's', 'reset' => 'r' }.freeze
  PLANTED_LABEL_RX = /\A[a-z0-9][a-z0-9_.-]{0,23}\z/
  PLANTED_TAIL_RX = /\A(?:[0-9a-f]{2}){2,25}/

  # What to answer instead of running the application: a decoy (200) or a refusal (403 unless configured otherwise).
  Decision = Struct.new(:status, :content_type, :body, :headers)

  module_function

  def rule_too_broad?(kind, value)
    v = value.to_s.downcase
    case kind.to_s
    when 'ua'
      return true if v.length < 4 || v.length > 128 || BENIGN_UAS.any? { |u| u.include?(v) }

      # The same test with every run of digits folded to one: a rule that names a browser by a version number
      # (`chrome/14`) matches ordinary traffic as much as one that names the browser.
      folded = v.gsub(/[0-9]+/, '0')
      BENIGN_UAS_FOLDED.any? { |u| u.include?(folded) }
    when 'prefix' then v.length < 4 || v.length > 256 || !v.start_with?('/') || BENIGN_PATHS.any? { |p| p.start_with?(v) } || under_benign_dir?(v)
    when 'decoy'
      return true if v.length < 2 || v.length > 256 || !v.start_with?('/')

      bare = v.length > 1 && v.end_with?('/') ? v[0..-2] : v
      BENIGN_PATHS.include?(v) || BENIGN_PATHS_BARE.key?(bare) || under_benign_dir?(v)
    else true
    end
  end

  def under_benign_dir?(v)
    BENIGN_DIRS.each do |d|
      next unless v.start_with?(d)

      rest = v[d.length..]
      # one level of a version or language folder (`/api/v1/`, `/docs/en/`) is still the same folder
      cut = rest.index('/')
      rest = rest[(cut + 1)..] if cut && cut <= 3
      rest = rest.sub(%r{/+\z}, '')
      # ... and so is a common route below it (`/api/login`, `/app/settings`)
      return true if rest.length < 4 || BENIGN_PATHS_BARE.key?("/#{rest}")
    end
    false
  end

  # What must not reach a terminal or a log viewer from a request: C0 and C1 control characters, line and paragraph
  # separators, and the marks that turn the reading direction.
  UNSAFE_LOG_RX = /[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/.freeze
  private_constant :UNSAFE_LOG_RX

  # What each event becomes in a SIEM: [severity, category, type]. Categories and types are pairs that the Elastic
  # Common Schema 8.11 allows together. An event that is not listed is a notice (3, configuration, info).
  ECS_KINDS = {
    'canary_trip' => [12, 'intrusion_detection', 'info'],
    'quarantine' => [10, 'intrusion_detection', 'info'],
    'quarantine_evicted' => [10, 'intrusion_detection', 'info'],
    'decoy_hit' => [8, 'intrusion_detection', 'info'],
    'canary_seen' => [8, 'intrusion_detection', 'info'],
    'burst' => [8, 'intrusion_detection', 'info'],
    'refused' => [6, 'intrusion_detection', 'denied'],
    'scanner_ua' => [6, 'intrusion_detection', 'info'],
    'headless_ua' => [6, 'intrusion_detection', 'info'],
    'protected_hit' => [6, 'intrusion_detection', 'info'],
    'policy_rejected' => [6, 'configuration', 'info'],
    'lists_expired' => [6, 'configuration', 'info'],
    'cloud_degraded' => [6, 'configuration', 'info'],
    'crawler_pass' => [3, 'web', 'access'],
    'crawler_verified' => [3, 'web', 'access']
  }.freeze
  private_constant :ECS_KINDS

  # The first `max` characters of a path or a text, safe to show: UTF-8, with every character of UNSAFE_LOG_RX and every
  # byte that is not UTF-8 replaced by `?` (Rack hands over binary strings: they are read as UTF-8 first).
  def plain_path(str, max = 120)
    utf8(str.to_s.byteslice(0, max * 4))[0, max].gsub(UNSAFE_LOG_RX, '?')
  end

  # An `on_event` / `stats[:recent]` entry as an Elastic Common Schema (ECS 8.11.0) document with a Wazuh level.
  # Nothing is sent or written: hand the result to the log shipper you already have.
  def format_ecs(event, host: nil, service: nil, at: nil)
    ev = event.is_a?(Hash) ? event : {}
    get = ->(k) { ev.key?(k) ? ev[k] : ev[k.to_s] }
    clean = ->(v, max = 120) { v.is_a?(String) ? plain_path(v, max).gsub(/\A +| +\z/, '') : '' }
    first = ->(*all) { all.find { |s| !s.empty? } }
    action = first.call(clean.call(get.call(:type), 64).downcase.gsub(/[^a-z0-9_.-]/, ''), 'log')
    severity, category, type = ECS_KINDS.fetch(action, [3, 'configuration', 'info'])
    doc = {
      '@timestamp' => first.call(clean.call(at, 64), clean.call(get.call(:at), 64), Time.now.utc.strftime('%Y-%m-%dT%H:%M:%SZ')),
      'ecs' => { 'version' => '8.11.0' },
      'event' => {
        'kind' => category == 'intrusion_detection' ? 'alert' : 'event',
        'category' => [category],
        'type' => [type],
        'module' => 'redme_shield',
        'dataset' => 'redme_shield.event',
        'action' => action,
        'severity' => severity
      },
      'rule' => { 'id' => first.call(clean.call(get.call(:rule)), clean.call(get.call(:code)), action), 'ruleset' => 'redme-shield' }
    }
    # `source.ip` only takes an address; a masked one goes to `source.address` alone.
    address = clean.call(get.call(:ip), 64)
    unless address.empty?
      doc['source'] = { 'address' => address }
      doc['source']['ip'] = address if /\A[0-9a-fA-F:.]+\z/.match?(address) && address.count(':') != 1 && !Net.clean_ip(address).empty?
    end
    path = clean.call(get.call(:path))
    doc['url'] = { 'path' => path } unless path.empty?
    { 'host' => host, 'service' => service }.each do |k, v|
      name = clean.call(v, 128)
      doc[k] = { 'name' => name } unless name.empty?
    end
    message = clean.call(get.call(:message), 240)
    doc['message'] = message unless message.empty?
    own = { 'edition' => EDITION, 'sdk_version' => SDK_VERSION }
    count = get.call(:count)
    own['count'] = count if count.is_a?(Integer) && count.positive?
    { crawler: 64, table: 32, section: 64, reason: 120 }.each do |k, max|
      v = clean.call(get.call(k), max)
      own[k.to_s] = v unless v.empty?
    end
    doc['redme_shield'] = own
    doc['wazuh_rule_level'] = severity
    doc['tags'] = ['redme-shield', "redme-shield-#{action}"]
    doc
  end

  # A copy that is valid UTF-8 whatever the bytes were (Rack hands over binary strings): invalid bytes become "?".
  def utf8(str)
    s = str.to_s
    return s if s.encoding == Encoding::UTF_8 && s.valid_encoding?

    s.dup.force_encoding(Encoding::UTF_8).scrub('?')
  end

  # A request string whose bytes cannot be read in the encoding it is tagged with (UTF-8 with an invalid byte) is
  # looked at as binary, the form web servers hand over. Pattern matching, splitting and comparing raise on such a
  # string, and an engine that fails open would let that request through unchecked: an invalid byte would switch
  # every rule off. A string that is valid as it is stays as it is.
  def bin(str)
    s = str.is_a?(String) ? str : str.to_s
    s.valid_encoding? ? s : s.b
  end

  # Length as the other engines count it (UTF-16 code units).
  def utf16_length(str)
    str.ascii_only? ? str.length : str.each_char.sum { |ch| ch.ord > 0xffff ? 2 : 1 }
  end

  # The headers of a request as the engine reads them (lower-case name, one text per name), from whatever an
  # application holds: a Hash (any letter case, a value or a list of values), or anything that can be turned into
  # one or walked as pairs. nil when it is none of these: "could not be read" is not "has no headers".
  def plain_headers(raw)
    return nil if raw.nil?

    pairs = if raw.is_a?(Hash) then raw
            elsif raw.respond_to?(:to_h) then raw.to_h
            elsif raw.respond_to?(:each) then raw
            else return nil
            end
    out = {}
    n = 0
    pairs.each do |k, v|
      break if (n += 1) > 256

      v = v.select { |x| x.is_a?(String) }.join(', ') if v.is_a?(Array)
      next unless (k.is_a?(String) || k.is_a?(Symbol)) && (v.is_a?(String) || v.is_a?(Integer))

      name = bin(k.to_s).downcase.tr('_', '-').delete_prefix('http-')
      out[name] = out.key?(name) ? "#{out[name]}, #{v}" : bin(v.to_s)
    end
    out
  rescue StandardError
    nil
  end

  # True when a GET or HEAD request for a decoy says it already holds this very file: its If-None-Match names the
  # validator (in a list, or as a weak one, or `*`), or, without If-None-Match, its If-Modified-Since is the date of
  # the file as it was sent. A static file server answers such a request with 304.
  def decoy_held?(method, headers, decoy_headers)
    etag = decoy_headers['etag']
    return false if etag.nil? || !%w[GET HEAD].include?(method.to_s)

    inm = headers['if-none-match'].to_s
    unless inm.empty?
      return false if inm.bytesize > 1024

      return inm.b.split(',', 17).first(16).any? do |part|
        v = part.strip
        v == '*' || v.delete_prefix('W/') == etag
      end
    end
    ims = headers['if-modified-since'].to_s
    !ims.empty? && ims.strip == decoy_headers['last-modified']
  end

  # What a path looks like, without what it says. Segments that read like a dictionary word of a URL scheme are kept;
  # anything else (tokens, ids, e-mail addresses, file names, non-ASCII text) is replaced with `~<length>`.
  def shape_path(path, words = true)
    p = path.to_s
    p = '/' if p.empty?
    p = p.dup.force_encoding(Encoding::UTF_8).scrub('?')
    segs = p[0, 512].split('/', -1)
    out = []
    segs.each_with_index do |seg, k|
      break if k >= 12

      if seg.empty?
        out << ''
        next
      end
      digits = seg.count('0-9')
      out << (words && digits <= 3 && PATH_WORD_RX.match?(seg) ? seg : "~#{utf16_length(seg)}")
    end
    s = out.join('/')[0, 180]
    s.empty? ? '/' : s
  end

  # One spelling per mailbox, so that a blocklist entry matches however the address was typed: Unicode NFKC,
  # look-alike full stops, no white space, lower case; dots around the host removed; `+tag` dropped where the
  # provider ignores it; Gmail's dots dropped and googlemail.com read as gmail.com.
  def canonical_email(address)
    typed = address.to_s.dup.force_encoding(Encoding::UTF_8).scrub('')[0, MAX_EMAIL * 4]
    text = begin
      typed.unicode_normalize(:nfkc)
    rescue StandardError
      typed
    end
    text = text.sub(/\A#{JS_SPACE.source}+/, '').sub(/#{JS_SPACE.source}+\z/, '')[0, MAX_EMAIL]
    text = text.gsub(FULL_STOP_LOOKALIKES, '.').gsub(JS_SPACE, '').downcase
    split = text.rindex('@')
    return text if split.nil?

    mailbox = text[0, split]
    host = text[(split + 1)..].sub(/\A\.+/, '').sub(/\.+\z/, '')
    gmail = %w[gmail.com googlemail.com].include?(host)
    tag = mailbox.index('+')
    mailbox = mailbox[0, tag] if tag && (gmail || SUBADDRESS_HOSTS.include?(host))
    if gmail
      mailbox = mailbox.delete('.')
      host = 'gmail.com'
    end
    "#{mailbox}@#{host}"
  end

  # SHA-256 of the canonical spelling, as lower-case hex: the form in which addresses appear in a blocklist.
  def email_hash(address)
    OpenSSL::Digest::SHA256.hexdigest(canonical_email(address))
  end

  def env_flag(value)
    %w[1 true on yes].include?(value.to_s.strip.downcase)
  end

  def env_list(value)
    value.to_s.split(',').map(&:strip).reject(&:empty?)
  end

  # Reads REDME_SHIELD_* lines (and nothing else) from a .env file into ENV, without replacing what is already set.
  # Returns the number of values taken. `redme-shield init` writes that file; apps that already use dotenv need not call this.
  def load_env(path = '.env')
    got = read_regular(path, 1024 * 1024)
    return 0 unless got.is_a?(Array)

    st, text = got
    return 0 if File::ALT_SEPARATOR.nil? && (st.mode & 0o002).positive? # a file anyone on the machine can write is not read

    n = 0
    text.each_line do |ln|
      m = /\A\s*(?:export\s+)?(REDME_SHIELD_[A-Z0-9_]+)\s*=\s*(.*?)\s*\z/.match(ln.chomp)
      next unless m

      v = m[2]
      v = v[1..-2] if v.length >= 2 && ['"', "'"].include?(v[0]) && v[-1] == v[0]
      next if v.empty? || !ENV[m[1]].to_s.empty?

      ENV[m[1]] = v
      n += 1
    end
    n
  rescue StandardError
    0
  end

  # Opening a file for reading: a pipe is not waited for, and a symbolic link is not followed (where the system has
  # the flag; the check of the name just before the open covers a system that has not).
  OPEN_READ = File::RDONLY | (File.const_defined?(:NOFOLLOW) ? File::NOFOLLOW : 0) | (File.const_defined?(:NONBLOCK) ? File::NONBLOCK : 0)

  # The details and the text of an ordinary file, taken through one open descriptor that does not follow a symbolic
  # link: what is checked is what is read, and the path is not looked at a second time. Returns [stat, text] (text is
  # '' with `bytes: false`), nil when there is no such file, :link for a symbolic link, and :other for anything else
  # that is not an ordinary file of at most `max` bytes (a pipe, a directory, a device).
  def read_regular(path, max = nil, bytes: true)
    return :link if File.symlink?(path)

    f = File.open(path, OPEN_READ)
    begin
      st = f.stat
      return :other unless st.file? && (max.nil? || st.size <= max)
      return [st, +''] unless bytes

      f.binmode
      text = (f.read(max.nil? ? nil : max + 1) || +'').force_encoding(Encoding::UTF_8)
      max && text.bytesize > max ? :other : [st, text]
    ensure
      f.close
    end
  rescue Errno::ENOENT, Errno::ENOTDIR
    nil
  rescue Errno::ELOOP, Errno::EMLINK
    :link
  end

  # The same view of the path as the other engines: /%2eenv is /.env; a malformed escape leaves the path as it came.
  def decode_path(pathname)
    pathname = bin(pathname)
    return pathname unless pathname.include?('%')

    p = pathname.length > MAX_PATH ? pathname[0, MAX_PATH] : pathname
    return pathname if /%(?![0-9a-fA-F]{2})/.match?(p)

    d = p.b.gsub(/%([0-9a-fA-F]{2})/) { Regexp.last_match(1).hex.chr }.force_encoding(Encoding::UTF_8)
    d.valid_encoding? ? d : pathname
  end

  # The text rules of Shield#signup_risk. The same rules, in the same order, in every engine: tests/signup_vectors.json
  # is run by all five. Text is looked at as ASCII characters, one at a time and without a pattern that can backtrack,
  # so the work is bounded by the lengths below.
  module Signup
    MAX_TEXT = 200 # characters of a name or an organisation that are looked at (an e-mail: MAX_EMAIL)
    MAX_ENTRIES = 4096 # networks, and counters, remembered at a time; the oldest goes first
    WINDOW_S = 86_400 # how long a sign-up is remembered
    STAMP_S = 6 * 3600 # a time this close to now is a stamp made for this sign-up
    OLD_STAMP_S = 30 * 86_400 # further away than this a number of 10 or 13 digits is not read as a time
    MAX_COUNTERS = 4 # counters of one mailbox that are looked at
    # Words that say what is being tested. Left out on purpose, because people and organisations are called so or write
    # so: test, tester, qa, demo, hacker, exploit, pentest and its forms, and every short form that is also somebody's
    # initials.
    WORDS = { 'privesc' => true }.freeze
    ROLES = { 'victim' => true, 'attacker' => true }.freeze # count only with a number after them
    CONSUMER_ROOTS = %w[
      gmail.com googlemail.com outlook.com hotmail.com live.com msn.com naver.com daum.net hanmail.net kakao.com nate.com
      proton.me protonmail.com pm.me icloud.com me.com mac.com yahoo.com ymail.com aol.com gmx.com gmx.net gmx.de
      qq.com 163.com 126.com mail.ru yandex.ru yandex.com mail.com zohomail.com fastmail.com
    ].to_h { |d| [d, true] }.freeze
    ORDINARY_3D = %w[100 200 247 300 360 365 400 500 600 700 800 900].to_h { |d| [d, true] }.freeze
    SEQS = '0123456789012345678909876543210'
    UPPER = (0x41..0x5a).freeze
    LOWER = (0x61..0x7a).freeze

    module_function

    # The first `limit` characters as ASCII: a Latin letter with a mark (U+00C0 to U+023F) becomes "z", so that it
    # still belongs to its word, and any other character a space. '' for anything that is not a string. The second
    # value is the text those characters take up (as bytes).
    def text(value, limit)
      return ['', ''] unless value.is_a?(String)

      raw = value.byteslice(0, limit * 4).b
      out = []
      raw.each_byte.with_index do |c, i|
        next if c >= 0x80 && c < 0xc0 # belongs to the character before it
        return [out.pack('C*'), raw.byteslice(0, i)] if out.length == limit

        out << (if c < 0x80 then c
                elsif c.between?(0xc3, 0xc8) then 0x7a
                else 0x20
                end)
      end
      [out.pack('C*'), raw]
    end

    # Every run of digits in `str`, whole.
    def runs(str)
      str.scan(/[0-9]+/)
    end

    # True for a run of 5 to 8 digits that people write for other reasons than counting: a repeated group (88888,
    # 2525, 606606), a sequence (23456, 87654, 90123), a date in any common order, or a number that starts with a year
    # (a student number).
    def ordinary?(run)
      n = run.length
      return true if (1..(n / 2)).any? { |p| run[p..] == run[0, n - p] }

      steps = run.bytes.each_cons(2).map { |a, b| (b - a) % 10 }.uniq
      return true if [[1], [9]].include?(steps)

      month = ->(x) { x.between?('01', '12') }
      day = ->(x) { x.between?('01', '31') }
      year = ->(x) { %w[19 20].include?(x) }
      a = run[0, 2]
      b = run[2, 2]
      c = run[4, 2]
      if n == 6
        return (month.call(b) && (day.call(c) || day.call(a))) || (month.call(a) && day.call(b)) || (year.call(a) && month.call(c))
      end
      return true if n >= 7 && year.call(a)

      n == 8 && year.call(c) && ((month.call(a) && day.call(b)) || (day.call(a) && month.call(b)))
    end

    # Letters and digits only, lower case.
    def plain(str)
      str.delete('^0-9A-Za-z').downcase(:ascii)
    end

    # `str` (bytes) without the characters U+0000 to U+0020 at both ends.
    def trim(str)
      a = 0
      b = str.bytesize
      a += 1 while a < b && str.getbyte(a) <= 0x20
      b -= 1 while b > a && str.getbyte(b - 1) <= 0x20
      str.byteslice(a, b - a)
    end

    # One person's spellings of one mailbox (A to Z in either case, dots, +tag, spaces around it) as one text (bytes).
    def mailbox(typed)
      typed = trim(typed)
      at = typed.rindex('@') || 0
      (typed[0, at].split('+', 2)[0].to_s.delete('.') + typed[at..]).downcase(:ascii)
    end

    # The address as text for the parser. '' when it holds anything but printable ASCII.
    def ip(value)
      s = value.is_a?(String) ? trim(value.byteslice(0, 256).b) : ''
      s.each_byte.all? { |c| c.between?(0x20, 0x7e) } ? s : ''
    end

    # What in `str` is test wording: '' for one of the words above, the number for a role with a number. A whole word
    # counts. A word ends where the letters end, or where a new
    # one starts inside them (MOSSPrivEsc is MOSS, Priv, Esc); two such parts are also read together (PrivEsc).
    def wording(str)
      out = []
      b = str.bytes
      n = b.length
      i = 0
      while i < n
        unless UPPER.cover?(b[i]) || LOWER.cover?(b[i])
          i += 1
          next
        end
        cuts = [i]
        e = i + 1
        while e < n && (UPPER.cover?(b[e]) || LOWER.cover?(b[e]))
          cuts << e if UPPER.cover?(b[e]) && (LOWER.cover?(b[e - 1]) || (e + 1 < n && LOWER.cover?(b[e + 1])))
          e += 1
        end
        cuts << e
        number = str[e..][/\A[^0-9]?([0-9]+)/mn, 1]
        word = str[i...e].downcase(:ascii)
        hit = lambda do |from, to|
          part = word[(from - i)...(to - i)]
          if WORDS.key?(part) then out << ''
          elsif number && to == e && ROLES.key?(part) then out << number
          end
        end
        hit.call(i, e)
        cuts.each_index do |k|
          hit.call(cuts[k], cuts[k + 1]) if k + 1 < cuts.length
          hit.call(cuts[k], cuts[k + 2]) if k + 2 < cuts.length
        end
        i = e
      end
      out
    end

    # Notes that the mailbox `me` was seen under `key` in `table` (newest last), and returns how many other mailboxes
    # were within the window (counted up to `keep`, the number of latest mailboxes that are kept).
    def others(table, key, me, now, keep)
      seen = (table.delete(key) || []).select { |who, at| who != me && (now - at).abs < WINDOW_S }
      until table.empty?
        oldest, latest = table.first
        break if table.size < MAX_ENTRIES && (now - latest[0][1]).abs < WINDOW_S

        table.delete(oldest)
      end
      table[key] = [[me, now], *seen.first(keep - 1)]
      seen.length
    end

    def alnum_words(str)
      str.scan(/[0-9A-Za-z]+/).map { |w| w.downcase(:ascii) }
    end

    def has_digit_letter?(str)
      str.match?(/[0-9][a-z]/)
    end

    def ordinary3?(d)
      return true if d.chars.uniq.length <= 2 || SEQS.include?(d) || ORDINARY_3D.key?(d)

      d.length == 4 && (d.start_with?('19') || d.start_with?('20'))
    end

    def random_token?(tok)
      return false if tok.length < 6 || !has_digit_letter?(tok)

      r = runs(tok)
      return false if r.any? { |x| x.length == 4 && (x.start_with?('19') || x.start_with?('20')) }

      letters = tok.delete('^a-z')
      return false if letters.length < 2
      return true if r.length >= 2

      vowels_y = vowels = cons = max_cons = 0
      letters.each_byte do |b|
        if b == 97 || b == 101 || b == 105 || b == 111 || b == 117
          vowels += 1
          vowels_y += 1
          cons = 0
        elsif b == 121
          vowels_y += 1
          cons = 0
        else
          cons += 1
          max_cons = cons if cons > max_cons
        end
      end
      (letters.length >= 5 && vowels_y.zero?) || max_cons >= 5 || (letters.length >= 7 && vowels <= 1 && max_cons >= 4)
    end

    def token_echo?(base, fields)
      lp = plain(base)
      return false if lp.length < 6 || runs(lp).empty? || !lp.match?(/[a-z]/)

      fields.each do |f|
        fws = alnum_words(f)
        next if fws.include?(lp)

        fws.each do |fw|
          next if fw.length < 6 || fw == lp || runs(fw).empty? || !fw.match?(/[a-z]/)

          i = 0
          while i <= lp.length - 6
            unless fw.include?(lp[i, 6])
              i += 1
              next
            end
            e = i + 6
            e += 1 while e < lp.length && fw.include?(lp[i, e - i + 1])
            tok = lp[i...e]
            return true if random_token?(tok)

            if tok.length >= 8 && lp.end_with?(tok) && fw.end_with?(tok) && lp.length > tok.length && fw.length > tok.length && has_digit_letter?(tok)
              lp_pref = lp[0, lp.length - tok.length]
              fw_pref = fw[0, fw.length - tok.length]
              if lp_pref != fw_pref && lp_pref.match?(/\A[a-z]+\z/) && fw_pref.match?(/\A[a-z]+\z/)
                return true if runs(tok).any? { |x| x.length >= 3 && !ordinary3?(x) }
              end
            end
            i = e - 5
          end
          m = /\A([a-z]([0-9]{4,6}))[a-z]+\z/.match(fw)
          next unless m

          pref = m[1]
          dig = m[2]
          if !ordinary3?(dig) && lp.start_with?(pref)
            tail = lp[pref.length..]
            return true if tail.length >= 5 && !runs(tail).empty? && has_digit_letter?(tail)
          end
        end
      end
      false
    end

    INJECTION_RX = %r~(?i)\{\{[^}]{0,120}\}\}|\$\{[^}]{0,120}\}|<%[^%]{0,120}%>|#\{[^}]{0,120}\}|(?:\A|[\s'"(\[])(?:or|and)\s+['"]?[0-9a-z]+['"]?\s*=\s*['"]?[0-9a-z]+['"]?|['"]\s*(?:or|and)\s+['"]?[0-9a-z]+['"]?\s*(?:=|!=|<>|<|>|like|is)\s*|\bunion\s+(?:all\s+)?select\b|\bselect\s+.{1,40}\s+from\b|\b(?:pg_sleep|waitfor\s+delay|benchmark|extractvalue|updatexml|sleep)\s*\(|['";]\s*--\s*\z|<\s*/?\s*(?:script|iframe|svg|img|object|embed)\b|\bon(?:error|load|click|mouseover|focus)\s*=|\bjavascript\s*:~.freeze

    def injection_payload?(text)
      !text.nil? && !text.empty? && INJECTION_RX.match?(text)
    end

    def spoofed_domain?(mail)
      at = mail.rindex('@')
      return false if at.nil?

      dom = trim(mail[(at + 1)..]).sub(/\.+\z/, '').downcase(:ascii)
      return false if dom.empty?
      return true if dom.length >= 2 && dom.start_with?('[') && dom.end_with?(']')

      parts = dom.split('.', -1)
      parts.length >= 3 && parts.none?(&:empty?) && CONSUMER_ROOTS.key?("#{parts[-2]}.#{parts[-1]}")
    end
  end
end

require_relative 'redme_shield/shield'
require_relative 'redme_shield/middleware'
require_relative 'redme_shield/railtie' if defined?(Rails::Railtie)
