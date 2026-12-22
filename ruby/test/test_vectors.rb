# frozen_string_literal: true

# The shared vectors (tests/vectors.json, tests/crawler_vectors.json, tests/crawler_policy.json): the same files the
# Node.js, Python and Go suites run. Scenarios go through the Rack middleware.

ENV['REDME_SHIELD_QUIET'] = '1'
ENV.keys.each { |k| ENV.delete(k) if k.start_with?('REDME_SHIELD_') && k != 'REDME_SHIELD_QUIET' }

require 'minitest/autorun'
require 'json'
require 'digest'
require_relative '../lib/redme_shield'

REPO = File.expand_path('../..', __dir__)
V = JSON.parse(File.read(File.join(REPO, 'tests/vectors.json'), encoding: 'UTF-8'))
CV = JSON.parse(File.read(File.join(REPO, 'tests/crawler_vectors.json'), encoding: 'UTF-8'))
CP = JSON.parse(File.read(File.join(REPO, 'tests/crawler_policy.json'), encoding: 'UTF-8'))
TOKEN_RX = /[a-z][a-z0-9]{3}_[0-9a-f]{32}/

def mk_shield(cfg = {}, **extra)
  o = { background: false }.merge(extra)
  { 'mode' => :mode, 'mirage_mode' => :mirage_mode, 'trust_proxy_hops' => :trust_proxy_hops, 'trusted_proxies' => :trusted_proxies, 'client_ip_header' => :client_ip_header,
    'allow_paths' => :allow_paths, 'allow_ips' => :allow_ips, 'test_token' => :test_token, 'seed' => :seed, 'decoy_notice' => :decoy_notice, 'scanner_ua' => :scanner_ua, 'never_paths' => :never_paths,
    'quarantine_scope' => :quarantine_scope }.each { |from, to| o[to] = cfg[from] if cfg[from] }
  o[:trust_proxy] = false if cfg['trust_proxy'] == false
  o[:disabled] = true if cfg['disabled']
  if cfg['block_status']
    o[:block_response] = { status: cfg['block_status'] }
    o[:block_response][:body] = cfg['block_body'] if cfg['block_body']
  end
  if cfg['protected_header']
    name = "HTTP_#{cfg['protected_header'].upcase.tr('-', '_')}"
    o[:is_protected] = ->(env) { !env[name].to_s.empty? }
  end
  RedmeShield::Shield.new(**o)
end

def call_step(mw, step, bodies, shield = nil)
  headers = { 'host' => 'app.example.com' }
  (step['headers'] || {}).each { |k, v| headers[k.downcase] = v }
  pad = 'x' * (step['canary_pad'] || 0)
  query = step['query'].to_s
  path = step['path']
  if step.key?('canary_from') || step['planted']
    tok = step['planted'] ? shield.plant_canary(*step['planted']) : TOKEN_RX.match(bodies[step['canary_from']])[0]
    case step['canary_in']
    when 'basic' then headers['authorization'] = "Basic #{["ci:#{tok}"].pack('m0')}"
    when 'bearer_after_basic', 'bearer_after_basic_lines' then headers['authorization'] = "Basic #{['ci:pw'].pack('m0')}, Bearer #{tok}"
    when 'basic_after_basic' then headers['authorization'] = "Basic #{['ci:pw'].pack('m0')}, Basic #{["ci:#{tok}"].pack('m0')}"
    when 'basic_before_bearer' then headers['authorization'] = "Basic #{["ci:#{tok}"].pack('m0')}, Bearer abc"
    when 'cookie' then headers['cookie'] = "theme=dark; session=#{tok}; x=1"
    when 'header' then headers['x-internal-token'] = tok
    when 'query_encoded' then query = "next=%2Fhome&key=#{tok.sub('_', '%5F')}"
    when 'referer' then headers['referer'] = "https://forum.example/t?x=#{tok}"
    when 'plain_header' then headers['x-request-note'] = tok
    when 'path' then path = "#{path}/#{tok}.png"
    else headers['authorization'] = "Bearer #{pad} #{tok}"
    end
    # canary_stuff: N look-alikes (the first 5 characters of the token and one hex digit 32 times) joined by spaces, in
    # an X-Pad header that comes before the rest, or with canary_stuff_in 'same' in front of the token in Authorization.
    if step['canary_stuff']
      fakes = Array.new(step['canary_stuff']) { |i| "#{tok[0, 5]}#{i.to_s(16) * 32}" }.join(' ')
      if step['canary_stuff_in'] == 'same'
        headers['authorization'] = "Bearer #{fakes} #{tok}"
      else
        headers = { 'x-pad' => fakes }.merge(headers)
      end
    end
    # canary_junk: N headers 'x-junk-<i>: 1' before every other header (the env hash keeps the order they are put in).
    headers = Array.new(step['canary_junk']) { |i| ["x-junk-#{i}", '1'] }.to_h.merge(headers) if step['canary_junk']
    headers['x-request-note'] = tok if step['canary_also'] == 'plain_header'
    query = "next=#{tok}" if step['canary_also'] == 'query'
  end
  query = "q=#{pad}&k=#{TOKEN_RX.match(bodies[step['canary_query_from']])[0]}" if step.key?('canary_query_from')
  env = { 'REQUEST_METHOD' => 'GET', 'SCRIPT_NAME' => '', 'PATH_INFO' => path, 'QUERY_STRING' => query, 'REMOTE_ADDR' => step['peer'] }
  headers.each { |k, v| env["HTTP_#{k.upcase.tr('-', '_')}"] = v }
  status, hdr, body = mw.call(env)
  return { got: 'pass', body: '', hdr: {} } if hdr['x-app'] == '1'

  { got: status, body: body.join, hdr: hdr }
end

# The rule server of these scenarios signs its rules documents with the pairing secret, as the real one does.
def lists_transport(lists)
  lambda do |method, url, headers, _body, _timeout, _max|
    if method == 'GET' && url.end_with?('/v1/lists')
      text = JSON.generate({ 'version' => 'v-test' }.merge(lists))
      sig = OpenSSL::HMAC.hexdigest('SHA256', 'shs_test', "resp\n#{headers['x-shield-nonce']}\n200\n#{OpenSSL::Digest::SHA256.hexdigest(text)}")
      { status: 200, headers: { 'x-shield-resp-sig' => sig }, body: text, error: '' }
    else
      { status: 200, headers: {}, body: '{}', error: '' }
    end
  end
end

class Resolver
  class NotFound < StandardError
    def code
      'ENOTFOUND'
    end
  end

  def initialize(ptr, fwd)
    @ptr = ptr
    @fwd = fwd
  end

  def reverse(ip)
    @ptr.fetch(ip) { raise NotFound }
  end

  def resolve(host, _family)
    @fwd.fetch(host) { raise NotFound }
  end
end

class SharedVectorsTest < Minitest::Test
  APP = ->(_env) { [200, { 'x-app' => '1' }, ['ok']] }

  def test_canonical_email
    V['canonical_email'].each do |c|
      assert_equal c['out'], RedmeShield.canonical_email(c['in']), c['in']
      assert_equal c['sha256'], RedmeShield.email_hash(c['in']), "hash of #{c['in']}"
    end
  end

  def test_rules_too_broad
    V['rules_too_broad'].each { |c| assert_equal c['broad'], RedmeShield.rule_too_broad?(c['kind'], c['value']), "#{c['kind']}:#{c['value']}" }
  end

  def test_client_address_trust_boundary
    V['client_ip'].each do |c|
      ip, scope = mk_shield(c['config']).resolve_client(c['peer'], c['headers'])
      assert_equal [c['ip'], c['scope']], [ip, scope], c['name']
    end
  end

  V['scenarios'].each_with_index do |sc, n|
    define_method("test_scenario_#{n}_#{sc['name'].gsub(/[^a-z0-9]+/i, '_')[0, 60]}") do
      extra = {}
      extra = { url: 'https://cloud.invalid', key_id: 'sk_test_000000000000', secret: 'shs_test', transport: lists_transport(sc['lists']) } if sc['lists']
      s = mk_shield(sc['config'] || {}, **extra)
      assert_equal true, s.refresh_now, 'lists fed through the real refresh path' if sc['lists'] && !(sc['config'] || {})['disabled']
      mw = RedmeShield::Middleware.new(APP, shield: s)
      bodies = []
      # Bounded work, counted: the keyed hashes one request may cost, whatever it carries. (A time limit says more
      # about how busy the machine is than about the engine.)
      hmacs = 0
      s.define_singleton_method(:h) do |label|
        hmacs += 1
        super(label)
      end
      sc['steps'].each_with_index do |step, i|
        before = hmacs
        t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        r = call_step(mw, step, bodies, s)
        ms = (Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0) * 1000
        bodies << r[:body]
        assert_equal step['want'], r[:got], "step #{i} #{step['peer']} #{step['path'].to_s[0, 40]}"
        if step['want'] == 200
          assert_match TOKEN_RX, r[:body] unless step['no_token']
          assert r[:hdr]['etag'] && r[:hdr]['last-modified'], 'a decoy is served like a static file'
          assert_equal 'private, no-cache', r[:hdr]['cache-control']
          assert_equal 'noindex, nofollow', r[:hdr]['x-robots-tag']
          refute r[:body].include?('rms1_') || r[:body].include?('83b4d270'), 'no installation-independent marker'
        end
        if step['want'] == 403
          assert_equal 'Forbidden', r[:body], 'a refusal never explains itself' unless step['custom_403']
          assert_equal 'private, no-store', r[:hdr]['cache-control']
        end
        refute_includes r[:body], step['body_not_contains'] if step['body_not_contains']
        assert_includes r[:body], step['body_contains'] if step['body_contains']
        assert_operator hmacs - before, :<=, 64, "step #{i} computed #{hmacs - before} keyed hashes" if sc['max_ms_per_step']
        # And a limit on the clock, for work that is no keyed hash: three times the limit of the other engines, which
        # is wide enough for a busy machine and narrow enough to notice a request that takes 200 ms.
        assert_operator ms, :<, 3 * sc['max_ms_per_step'], "step #{i} took #{ms.round}ms" if sc['max_ms_per_step']
      end
      st = s.stats
      want = sc['stats'] || {}
      assert_operator st[:observe][:would_block], :>=, want['would_block_min'] if want['would_block_min']
      assert_equal want['blocked'], st[:blocked] if want.key?('blocked')
      assert_operator st[:protected_hits], :>=, want['protected_hits_min'] if want['protected_hits_min']
      assert_equal want['test_requests'], st[:test_requests] if want.key?('test_requests')
      assert_operator st[:scanner_ua], :>=, want['scanner_ua_min'] if want['scanner_ua_min']
      assert_equal want['canary_seen'], st[:canary_seen] if want.key?('canary_seen')
      s.close
    end
  end

  def test_seeded_canaries_and_decoy_bodies_are_byte_identical_in_every_engine
    sv = V['seeded']
    assert_equal sv['prefix'], mk_shield({}, seed: sv['seed']).prefix
    sv['cases'].each do |c|
      # One engine per case: a quarantine (of a whole /64 for an IPv6 address) must not answer the next case.
      s = mk_shield({}, seed: sv['seed'])
      d = s.decide_request(path: c['path'], client_ip: c['ip'])
      assert_equal c['body_sha256'], Digest::SHA256.hexdigest(d.body), c['path']
      assert_equal c['content_type'], d.content_type
      assert_equal c['etag'], d.headers['etag']
      assert_equal c['last_modified'], d.headers['last-modified']
    end
    assert_equal sv['mint_env_203_0_113_10'], mk_shield({}, seed: sv['seed']).mint_canary('203.0.113.10', 'env')
  end

  def test_what_a_reported_path_looks_like
    V['shape_path'].each { |c| assert_equal c['out'], RedmeShield.shape_path(c['in'], c['words'] != false), c['in'] }
  end

  def test_one_client_finds_the_same_made_up_server_behind_every_decoy
    sv = V['seeded']
    oc = sv['one_client']
    # observe: the client is not refused after its first decoy, so it can read them all
    s = mk_shield({ 'mode' => 'observe' }, seed: sv['seed'])
    get = ->(path, ip = oc['ip'], sh = s) { sh.decide_request(path: path, client_ip: ip) }
    oc['files'].each do |f|
      d = get.call(f['path'])
      f['texts'].each { |t| assert_includes d.body, t, f['path'] }
      assert_equal f['body_sha256'], Digest::SHA256.hexdigest(d.body), f['path']
      assert_equal f['etag'], d.headers['etag']
      assert_equal f['last_modified'], d.headers['last-modified']
      # the same file again, and from another worker of the installation: the same bytes and validators
      [get.call(f['path']), get.call(f['path'], oc['ip'], mk_shield({ 'mode' => 'observe' }, seed: sv['seed']))].each do |again|
        assert_equal [d.body, d.headers], [again.body, again.headers], f['path']
      end
      assert_equal d.body.bytesize, d.headers['etag'].delete('"').split('-')[0].to_i(16), 'the validator names the size of the body'
    end
    oc['same_body'].each do |group|
      assert_equal 1, group.map { |p| [get.call(p).body, get.call(p).headers['etag']] }.uniq.length, group.join(' ')
    end
    assert_equal 1, oc['same_date'].map { |p| get.call(p).headers['last-modified'] }.uniq.length, 'the files of a clone carry one date'
    other = get.call('/.env', '198.51.100.45').body
    refute_equal other, get.call('/.env').body
    oc['files'][0]['texts'][1..].each { |t| assert_includes other, t }
    %w[/.env /wp-config.php /.aws/credentials].each do |p|
      toks = get.call(p).body.scan(TOKEN_RX)
      assert_equal toks.uniq.length, toks.length, "#{p}: no secret stands twice"
    end
  end

  def test_a_planted_canary_is_the_same_value_in_every_engine_and_says_which_one_it_is
    sv = V['seeded']
    s = mk_shield({}, seed: sv['seed'])
    other = mk_shield({}, seed: 'another-installation-seed-000000')
    sv['planted'].each do |c|
      assert_equal c['value'], s.plant_canary(c['label'], c['kind'])
      assert s.verify_canary(c['value'])
      assert s.decoy_credential?(c['value'])
      assert s.is_decoy_credential(c['value'])
      core = c['value'].delete_prefix('sk_')
      assert_equal "#{core[5, 12]}t#{c['label']}", s.canary_in(c['value'], [8])
      refute other.decoy_credential?(c['value'])
    end
    (sv['planted_refused'] + [[nil, 'key'], [7, 'key'], ['ok', nil]]).each do |label, kind|
      assert_raises(ArgumentError, "#{label.inspect}/#{kind.inspect}") { s.plant_canary(label, kind) }
    end
    assert_equal sv['planted'][0]['value'], s.plant_canary('crm-admin'), 'an API key is the default kind'
  end

  def test_one_snapshot_is_the_text_the_other_engines_embed
    src = File.read(File.join(REPO, 'node/redme-shield.mjs'), encoding: 'UTF-8')
    literal = lambda do |rx|
      line = rx.match(src)[0]
      JSON.parse(line[line.index('"')..line.rindex('"')])
    end
    node = literal.call(/^const CRAWLER_SPEC = JSON\.parse\(.*\);$/)
    assert_equal node, RedmeShield::Crawlers::SPEC_TEXT, 'data/crawlers.json is the snapshot embedded in the Node.js engine'
    assert_equal CV['spec_sha256'], Digest::SHA256.hexdigest(RedmeShield::Crawlers::SPEC_TEXT)
    assert_equal CV['date'], RedmeShield::Crawlers::SNAPSHOT
    assert_equal CV['operators'], RedmeShield::Crawlers.operators.map { |o| o[:id] }
    RedmeShield::Crawlers.operators.each { |o| assert o[:url].start_with?('https://') if o[:url] }
    decoys = literal.call(/^const DECOY_SPEC = JSON\.parse\(.*\);$/)
    assert_equal decoys, File.read(File.join(RedmeShield::DATA_DIR, 'decoys.json'), encoding: 'UTF-8'), 'data/decoys.json is the decoy table embedded in the Node.js engine'
    assert_equal 33, RedmeShield::EDGE_DECOYS.size
  end

  def test_which_operator_an_address_belongs_to
    s = mk_shield
    CV['lookup'].each { |c| assert_equal c['want'], s.crawler_of(c['ip']), c['ip'] }
    assert_operator CV['lookup'].count { |c| !c['want'].empty? }, :>, 100
  end

  def test_every_operator_is_let_through_and_reported
    CV['sample'].each do |id, ip|
      events = []
      s = mk_shield({}, on_event: ->(e) { events << e })
      hit = lambda do |p, h = {}|
        d = s.decide_request(path: p, client_ip: ip, headers: { 'host' => 'app.example.com' }.merge(h))
        d ? d.status : 'pass'
      end
      assert_equal 'pass', hit.call('/.env', { 'user-agent' => 'anything' }), id
      assert_equal 'pass', hit.call('/api/orders'), id
      assert_equal false, s.blocked(ip: ip)
      st = s.stats
      assert_equal 0, st[:quarantine][:ips]
      assert_equal 0, st[:deceived]
      assert_equal 1, st[:crawlers][:passed]
      assert_equal({ id => 1 }, st[:crawlers][:by_crawler])
      pass = events.select { |e| e[:type] == 'crawler_pass' }
      assert_equal 1, pass.length
      assert_equal id, pass[0][:crawler]
      assert_equal 'decoy', pass[0][:rule]
      s.close
    end
  end

  def test_a_crawler_user_agent_from_another_address_is_an_ordinary_client
    s = mk_shield
    ua = { 'user-agent' => 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)' }
    assert_equal 200, s.decide_request(path: '/.env', client_ip: '203.0.113.9', headers: ua).status
    assert_equal 403, s.decide_request(path: '/', client_ip: '203.0.113.9', headers: ua).status
  end

  def test_dns_host_name_rules_of_the_built_in_operators
    ptr = {}
    fwd = {}
    CP['hosts'].each_with_index do |c, i|
      ip = "198.51.100.#{100 + i}"
      ptr[ip] = ["#{c['host']}."]
      fwd[c['host']] = [ip]
    end
    s = mk_shield({}, crawler_dns: true, crawler_dns_resolver: Resolver.new(ptr, fwd))
    CP['hosts'].each_with_index do |c, i|
      s.instance_variable_get(:@crw)[:dns][:tokens] = 20.0
      assert_equal c['id'], s.verify_crawler("198.51.100.#{100 + i}"), c['host']
    end
  end

  def test_dns_allow_crawler_domains_takes_a_name_only_if_it_is_yours_to_vouch_for
    CP['domains'].each do |c|
      warnings = []
      s = mk_shield({}, allow_crawler_domains: [c['in']], on_event: ->(e) { warnings << e if e[:type] == 'log' && e[:code] == 'crawler_domain_refused' })
      st = s.stats[:crawlers][:dns]
      if c['ok']
        assert_equal true, st[:enabled], c['in']
        assert_includes st[:suffixes], c['suffix'], c['in']
        assert_equal [], st[:refused], c['in']
        assert_equal 0, warnings.length, c['in']
      else
        assert_equal false, st[:enabled], "#{c['in']}: naming only refused domains does not switch the lookups on"
        assert_equal 1, warnings.length, c['in']
        assert_includes warnings[0][:message], c['why'], c['in']
        assert warnings[0][:message].start_with?('Configuration error in allow_crawler_domains: ignored "')
        forced = mk_shield({}, crawler_dns: true, allow_crawler_domains: [c['in']]).stats[:crawlers][:dns]
        assert_equal true, forced[:enabled]
        assert_equal 1, forced[:refused].length, c['in']
        assert_includes forced[:refused][0], c['why'], c['in']
      end
    end
    mixed = mk_shield({}, allow_crawler_domains: ['compute-1.amazonaws.com', 'example-bot.com', 'co.uk']).stats[:crawlers][:dns]
    assert_equal true, mixed[:enabled]
    assert_equal 2, mixed[:refused].length
    sfx = mk_shield({}, crawler_dns: true).stats[:crawlers][:dns][:suffixes]
    assert sfx.include?('google-proxy-*.google.com') && sfx.include?('rate-limited-proxy-*.google.com') && sfx.include?('googlebot.com') && !sfx.include?('google.com') && sfx.include?('web.naver.com')
  end

  def test_address_spellings_a_zone_identifier_exists_only_on_ipv6
    s = mk_shield
    CP['ips'].each { |c| assert_equal c['id'], s.crawler_of(c['ip']), c['ip'] }
  end

  # signup_risk: what an application can ask about a registration (tests/signup_vectors.json).
  def test_signup_risk_answers_as_the_other_engines_do
    sv = JSON.parse(File.read(File.join(REPO, 'tests/signup_vectors.json'), encoding: 'UTF-8'))
    refute_empty sv['scenarios']
    sv['scenarios'].each do |sc|
      s = mk_shield({ 'seed' => 'unit-test-seed-0123456789abcdef' })
      sc['steps'].each_with_index do |st, i|
        s.instance_variable_set(:@signup_clock, -> { sv['now'] + st['dt'].to_i })
        got = s.signup_risk(email: st['email'], name: st['name'], org: st['org'], ip: st['ip'])
        assert_equal st['want'], { 'level' => got[:level], 'reasons' => got[:reasons] }, "#{sc['name']} [#{i}]"
      end
    end
  end
end
