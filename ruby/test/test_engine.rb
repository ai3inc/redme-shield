# frozen_string_literal: true

# What is specific to the Ruby engine: threads, forked workers, the Rack middleware, encodings, the cloud link
# through an injected transport, and the CLI.

ENV['REDME_SHIELD_QUIET'] = '1'
ENV.keys.each { |k| ENV.delete(k) if k.start_with?('REDME_SHIELD_') && k != 'REDME_SHIELD_QUIET' }

require 'minitest/autorun'
require 'json'
require 'tmpdir'
require 'stringio'
require 'fileutils'
require_relative '../lib/redme_shield'
require_relative '../lib/redme_shield/cli'

class EngineTest < Minitest::Test
  TOKEN = /[a-z][a-z0-9]{3}_[0-9a-f]{32}/
  APP = ->(_env) { [200, { 'x-app' => '1' }, ['ok']] }

  def shield(**opts)
    RedmeShield::Shield.new(**{ seed: 'unit-test-seed-0123456789', background: false }.merge(opts))
  end

  def hit(s, path, ip, headers = {})
    d = s.decide_request(path: path, client_ip: ip, headers: headers)
    d ? d.status : 'pass'
  end

  def env_for(path, peer, extra = {})
    { 'REQUEST_METHOD' => 'GET', 'SCRIPT_NAME' => '', 'PATH_INFO' => path, 'QUERY_STRING' => '', 'REMOTE_ADDR' => peer }.merge(extra)
  end

  def test_quarantine_lasts_30_minutes_then_the_address_is_an_ordinary_client_again
    now = 1_000_000.0
    s = shield(clock: -> { now })
    assert_equal 200, hit(s, '/.env', '203.0.113.10')
    assert_equal 1_800_000, s.quarantine_ttl_ms
    now += 1_799_000
    assert_equal 403, hit(s, '/', '203.0.113.10')
    now += 2000
    assert_equal 'pass', hit(s, '/', '203.0.113.10')
  end

  def test_private_addresses_are_never_quarantined_and_a_slash_24_holds_at_most_64
    s = shield
    %w[127.0.0.1 ::1 10.1.2.3 192.168.0.5 172.20.0.1 100.64.0.9 fe80::1].each do |ip|
      assert_equal 200, hit(s, '/.env', ip), ip
      assert_equal false, s.blocked(ip: ip), ip
    end
    (1..80).each { |i| hit(s, '/.env', "198.51.100.#{i}") }
    assert_equal true, s.blocked(ip: '198.51.100.64')
    assert_equal false, s.blocked(ip: '198.51.100.65')
    assert_equal 200, hit(s, '/.env', '2001:db8::7')
    assert_equal true, s.blocked(ip: '2001:db8:0:0::7'), 'IPv6 in any spelling'
  end

  def test_threads_many_requests_at_once_keep_every_count_and_never_raise
    s = shield
    mw = RedmeShield::Middleware.new(APP, shield: s)
    errors = []
    threads = Array.new(8) do |t|
      Thread.new do
        2000.times do |i|
          ip = "198.51.#{t}.#{i % 250 + 1}"
          path = (i % 50).zero? ? '/.env' : '/api/orders'
          status, = mw.call(env_for(path, '10.0.0.1', 'HTTP_X_FORWARDED_FOR' => ip, 'HTTP_USER_AGENT' => (i % 97).zero? ? 'sqlmap/1.8' : 'Mozilla/5.0'))
          errors << status unless [200, 403].include?(status)
          mw.call(env_for('/missing', '10.0.0.1', 'HTTP_X_FORWARDED_FOR' => ip)) if (i % 40).zero?
        end
      rescue StandardError => e
        errors << e
      end
    end
    threads.each(&:join)
    assert_equal [], errors
    st = s.stats
    assert_equal st[:requests], st[:passed] + st[:blocked] + st[:deceived], 'every request is counted exactly once'
    assert_operator st[:deceived], :>, 0
    assert_equal st[:deceived], st[:quarantine][:ips], 'one quarantine per deceived address'
    assert_operator st[:scanner_ua], :>, 0
  end

  def test_forked_workers_share_the_canary_key_through_the_seed_and_quarantine_through_state_dir
    Dir.mktmpdir('rms-fork') do |dir|
      s = shield(state_dir: File.join(dir, 'state'))
      r, w = IO.pipe
      pid = fork do
        r.close
        d = s.decide_request(path: '/.env', client_ip: '203.0.113.10')
        w.write(TOKEN.match(d.body)[0])
        w.close
        exit!(0)
      end
      w.close
      tok = r.read
      Process.wait(pid)
      assert_match TOKEN, tok
      assert_equal 0, s.stats[:quarantine][:ips], 'the parent did not see the request'
      assert_equal 403, hit(s, '/', '203.0.113.10'), 'the address another worker quarantined is refused here too'
      assert_equal 'pass', hit(s, '/', '203.0.113.11')
      assert_equal 403, hit(s, '/api', '198.51.100.9', { 'authorization' => "Bearer #{tok}" }), 'a canary minted by another worker is recognised (same seed)'
      assert_equal 0o700, File.stat(File.join(dir, 'state', 'q')).mode & 0o777
      Dir.children(File.join(dir, 'state', 'q')).each { |f| assert_equal 0o600, File.stat(File.join(dir, 'state', 'q', f)).mode & 0o777 }
      plain = shield
      assert_equal 'pass', hit(plain, '/', '203.0.113.10'), 'without state_dir, quarantine is per process'
    end
  end

  def test_state_dir_that_is_a_symbolic_link_or_open_to_others_is_refused_and_requests_still_pass
    Dir.mktmpdir('rms-bad') do |dir|
      FileUtils.mkdir_p(File.join(dir, 'real', 'q'))
      File.symlink(File.join(dir, 'real', 'q'), File.join(dir, 'q'))
      s = shield(state_dir: dir)
      assert_equal 200, hit(s, '/.env', '203.0.113.10')
      assert_equal 403, hit(s, '/', '203.0.113.10'), 'per-process state still works'
      assert_equal [], Dir.children(File.join(dir, 'real', 'q')), 'nothing was written through the link'
      open_dir = File.join(dir, 'open')
      FileUtils.mkdir_p(File.join(open_dir, 'q'))
      File.chmod(0o777, File.join(open_dir, 'q'))
      ss = RedmeShield::SharedState.new(open_dir)
      assert_equal false, ss.usable?
      assert_match(/other users/, ss.error)
    end
  end

  def test_rack_middleware_static_file_like_decoys_head_conditional_requests_and_lower_case_headers
    s = shield
    mw = RedmeShield::Middleware.new(APP, shield: s)
    status, headers, body = mw.call(env_for('/%2Eenv', '203.0.113.10'))
    assert_equal 200, status
    assert_equal %w[cache-control content-length content-type etag last-modified x-robots-tag], headers.keys.sort
    assert_equal body.join.bytesize.to_s, headers['content-length']
    assert_match TOKEN, body.join
    t = RedmeShield::Middleware.new(APP, shield: shield)
    status, h2, body = t.call(env_for('/.env', '203.0.113.10', 'HTTP_IF_NONE_MATCH' => headers['etag']))
    assert_equal [304, []], [status, body], 'same seed, same requester: the validator matches'
    assert_equal headers['etag'], h2['etag']
    status, h3, body = RedmeShield::Middleware.new(APP, shield: shield).call(env_for('/.env', '203.0.113.10', 'REQUEST_METHOD' => 'HEAD'))
    assert_equal [200, []], [status, body]
    assert_equal headers['content-length'], h3['content-length']
    status, h4, body = mw.call(env_for('/', '203.0.113.10'))
    assert_equal [403, ['Forbidden'], 'private, no-store'], [status, body, h4['cache-control']]
    assert_equal 200, mw.call(env_for('/', '198.51.100.7'))[0]
    # mounted under a prefix (SCRIPT_NAME), the probe path is still seen whole
    assert_equal 200, RedmeShield::Middleware.new(APP, shield: shield).call(env_for('/config', '203.0.113.12', 'SCRIPT_NAME' => '/.git'))[0]
  end

  def test_binary_and_hostile_input_never_raises_and_never_skips_a_rule
    s = shield(url: 'https://cloud.invalid', key_id: 'sk_test_000000000000', secret: 'shs_test', transport: ->(*) { raise 'no network' })
    mw = RedmeShield::Middleware.new(APP, shield: s)
    bin = "\xff\xfe\x00caf\xc3".b
    assert_equal 200, mw.call(env_for('/.env', '203.0.113.10', 'HTTP_USER_AGENT' => bin, 'HTTP_HOST' => bin, 'QUERY_STRING' => "a=#{bin}&token=x"))[0], 'a probe with a binary User-Agent is still deceived'
    assert_equal 403, mw.call(env_for('/', '203.0.113.10', 'HTTP_USER_AGENT' => bin))[0]
    [env_for("/#{bin}", '198.51.100.7'), env_for('/%', '198.51.100.7'), env_for("/#{'%2e' * 3000}", bin), env_for('', ''), { 'REQUEST_METHOD' => 'GET' },
     env_for('/a', '198.51.100.7', 'HTTP_X_FORWARDED_FOR' => "#{'1.2.3.4,' * 2000}x", 'HTTP_AUTHORIZATION' => "Basic #{'%' * 3000}")].each do |env|
      assert_equal 200, mw.call(env)[0]
    end
    assert_equal '/.env', RedmeShield.decode_path('/%2eenv')
    assert_equal '/%zz', RedmeShield.decode_path('/%zz')
    assert_equal '/%ff', RedmeShield.decode_path('/%ff')
    assert_equal '', RedmeShield::Net.clean_ip(bin)
    s.close
  end

  def test_strict_fail_open_when_hooks_and_the_application_misbehave
    boom = ->(*) { raise 'hook' }
    s = shield(is_protected: boom, on_event: boom, logger: boom, real_path: boom)
    assert_equal 'pass', hit(s, '/.env', '203.0.113.10'), 'is_protected raised: the caller is treated as protected'
    assert_equal false, s.blocked(ip: '203.0.113.10')
    t = shield(real_path: boom, extra_decoys: { '/x-decoy' => 'env' })
    assert_equal 'pass', hit(t, '/x-decoy', '203.0.113.11'), 'a real_path hook that raises counts as real'
    assert_includes t.stats[:warnings], 'real_path_hook'
    broken = RedmeShield::Middleware.new(->(_env) { raise ArgumentError, 'app bug' }, shield: shield)
    assert_raises(ArgumentError) { broken.call(env_for('/', '198.51.100.7')) }
  end

  def test_real_paths_are_never_decoys_routes_and_files_under_public
    Dir.mktmpdir('rms-pub') do |dir|
      File.write(File.join(dir, 'backup.sql'), 'real dump')
      lists = { 'dynamic_decoys' => { '/admin/login' => 'env', '/secret-plans.txt' => 'env' }, 'dynamic_prefixes' => ['/rails/active_storage/'] }
      transport = lambda do |method, url, *_rest|
        { status: 200, headers: {}, body: method == 'GET' && url.end_with?('/v1/lists') ? JSON.generate({ 'version' => 'v1' }.merge(lists)) : '{}', error: '' }
      end
      routes = ['/admin/login', '/rails/active_storage/blobs/abc/a.png']
      s = shield(url: 'https://cloud.invalid', key_id: 'sk_test_000000000000', secret: 'shs_test', transport: transport, public_dir: dir, real_path: ->(p) { routes.include?(p) })
      assert_equal true, s.refresh_now
      assert_equal 'pass', hit(s, '/admin/login', '203.0.113.10'), 'a pushed decoy rule on a real route is not applied'
      assert_equal 'pass', hit(s, '/rails/active_storage/blobs/abc/a.png', '203.0.113.10')
      assert_equal 'pass', hit(s, '/backup.sql', '203.0.113.10'), 'an existing file under public/'
      assert_equal 'pass', hit(s, '/', '203.0.113.10'), 'and the visitor is not quarantined'
      assert_equal 3, s.stats[:real_path_skipped]
      assert_equal 200, hit(s, '/secret-plans.txt', '203.0.113.20'), 'a pushed decoy on a path the application does not serve still works'
      assert_equal 200, hit(s, '/.env', '203.0.113.21')
      t = shield(public_dir: dir, extra_decoys: { '/x/../backup.sql' => 'env' })
      assert_equal 200, hit(t, '/x/../backup.sql', '203.0.113.22'), 'a path with ".." is never looked up under public/'
      bare = shield(url: 'https://cloud.invalid', key_id: 'sk_test_000000000000', secret: 'shs_test', transport: transport)
      bare.refresh_now
      assert_equal 200, hit(bare, '/admin/login', '203.0.113.30'), 'without the hook the same rule is a decoy (what the guard prevents)'
    end
  end

  def test_cloud_link_signed_requests_verified_answers_and_telemetry_from_the_background_thread_only
    calls = Queue.new
    secret = 'shs_test_secret'
    transport = lambda do |method, url, headers, body, _timeout, _max|
      path = URI.parse(url).path
      want = OpenSSL::HMAC.hexdigest('SHA256', secret, "#{headers['x-shield-ts']}\n#{headers['x-shield-nonce']}\n#{method}\n#{path}\n#{OpenSSL::Digest::SHA256.hexdigest(body)}")
      next({ status: 401, headers: {}, body: '', error: '' }) unless want == headers['x-shield-sig']

      calls << [method, path, headers['user-agent'], body, Thread.current]
      resp = path == '/v1/lists' ? JSON.generate({ 'version' => 'v9', 'ip' => ['203.0.113.200'], 'dynamic_uas' => ['evilbot/9'], 'dynamic_decoys' => { '/' => 'env', '/secret-plans.txt' => 'env' } }) : '{"ok":true}'
      sig = OpenSSL::HMAC.hexdigest('SHA256', secret, "resp\n#{headers['x-shield-nonce']}\n200\n#{OpenSSL::Digest::SHA256.hexdigest(resp)}")
      { status: 200, headers: { 'x-shield-resp-sig' => sig, 'date' => Time.now.httpdate }, body: resp, error: '' }
    end
    s = RedmeShield::Shield.new(seed: 'unit-test-seed-0123456789', url: 'https://rules.example', key_id: 'sk_app_0123456789ab', secret: secret, transport: transport, require_signed_lists: true)
    assert_nil s.instance_variable_get(:@bg), 'no thread before the first request (forking servers build the app before they fork)'
    hit(s, '/', '198.51.100.1')
    deadline = Time.now + 5
    sleep 0.05 until s.stats[:cloud][:state] == 'ok' || Time.now > deadline
    st = s.stats[:cloud]
    assert_equal ['ok', true, 1], [st[:state], st[:signed_lists], st[:rejected_rules]]
    assert_equal 403, hit(s, '/', '203.0.113.200')
    assert_equal 403, hit(s, '/', '198.51.100.7', { 'user-agent' => 'EvilBot/9 (+x)' })
    main = Thread.current
    assert_equal 200, s.decide_request(path: '/secret-plans.txt', query: 'token=abc&page=2&q', client_ip: '198.51.100.8').status
    s.event('login_burst', ip: '198.51.100.9', detail: { n: 12 })
    sleep 4
    seen = []
    seen << calls.pop until calls.empty?
    paths = seen.map { |c| c[1] }
    assert_includes paths, '/v1/sbom'
    assert_includes paths, '/v1/probes'
    assert_operator paths.count('/v1/events'), :>=, 2
    assert(seen.none? { |c| c[4] == main }, 'no network call is ever made on a request thread')
    assert_equal "redmeshield-ruby/6-oss sdk/#{RedmeShield::SDK_VERSION}", seen[0][2]
    probe = JSON.parse(seen.find { |c| c[1] == '/v1/probes' }[3])['items'].find { |p| p['stage'] == 'decoy_hit' }
    assert_equal ['page'], probe['query_keys'], 'sensitive and bare query keys never leave the server'
    refute_includes seen.map { |c| c[3] }.join, secret
    s.close
    quiet = Queue.new
    u = RedmeShield::Shield.new(transport: ->(*a) { quiet << a })
    hit(u, '/.env', '203.0.113.10')
    hit(u, '/', '203.0.113.10')
    u.note_response(404, '198.51.100.7', '', '/x')
    sleep 0.3
    assert quiet.empty?, 'no key, no network call'
    assert_nil u.instance_variable_get(:@bg), 'and no background thread'
  end

  def test_env_file_only_redme_shield_names_are_read_and_existing_values_win
    Dir.mktmpdir('rms-env') do |dir|
      File.write(File.join(dir, '.env'), "DB_PASSWORD=hunter2\nREDME_SHIELD_MODE=\"observe\"\nREDME_SHIELD_ALLOW_PATHS=/health\nredme_shield_x=1\n")
      ENV['REDME_SHIELD_ALLOW_PATHS'] = '/status'
      assert_equal 1, RedmeShield.load_env(File.join(dir, '.env'))
      assert_nil ENV['DB_PASSWORD']
      assert_equal 'observe', ENV['REDME_SHIELD_MODE']
      assert_equal '/status', ENV['REDME_SHIELD_ALLOW_PATHS']
      s = RedmeShield::Shield.from_env(env_file: false, background: false)
      assert_equal 'observe', s.mode
      assert_equal 200, hit(s, '/.env', '203.0.113.10')
      assert_equal 'pass', hit(s, '/', '203.0.113.10'), 'observe mode refuses nothing'
    ensure
      ENV.delete('REDME_SHIELD_MODE')
      ENV.delete('REDME_SHIELD_ALLOW_PATHS')
    end
  end

  def test_cli_env_file_is_private_keeps_what_it_held_and_never_follows_a_symbolic_link
    Dir.mktmpdir('rms-cli') do |dir|
      env = File.join(dir, '.env')
      File.write(env, "RAILS_MASTER_KEY=abc\nREDME_SHIELD_URL=old\n")
      File.chmod(0o644, env)
      r = RedmeShield::CLI.upsert_env_file(env, { 'REDME_SHIELD_URL' => 'https://redme.ai', 'REDME_SHIELD_KEY_ID' => "sk_safe\nLD_PRELOAD=/tmp/evil.so", 'bad key' => 'x' })
      body = File.read(env)
      assert_equal 'written', r[:state]
      assert body.start_with?("RAILS_MASTER_KEY=abc\n")
      assert_includes body, 'REDME_SHIELD_URL="https://redme.ai"'
      refute_includes body, "\nLD_PRELOAD="
      refute_includes body, 'bad key'
      assert_equal 0o644, File.stat(env).mode & 0o777, 'an existing file keeps its mode'
      assert(r[:notes].any? { |n| n.include?('can be read by other users') } && r[:notes].any? { |n| n.include?('not listed in .gitignore') })
      refute File.exist?(File.join(dir, '.gitignore')), '.gitignore is never created or edited'
      FileUtils.mkdir_p(File.join(dir, 'new'))
      RedmeShield::CLI.upsert_env_file(File.join(dir, 'new', '.env'), { 'REDME_SHIELD_SEED' => 'x' })
      assert_equal 0o600, File.stat(File.join(dir, 'new', '.env')).mode & 0o777
      File.write(File.join(dir, 'shared.env'), "OTHER=1\n")
      FileUtils.mkdir_p(File.join(dir, 'link'))
      File.symlink(File.join(dir, 'shared.env'), File.join(dir, 'link', '.env'))
      assert_equal 'symlink', RedmeShield::CLI.upsert_env_file(File.join(dir, 'link', '.env'), { 'REDME_SHIELD_URL' => 'x' })[:state]
      assert_equal "OTHER=1\n", File.read(File.join(dir, 'shared.env'))
      assert_equal [], Dir.glob(File.join(dir, '**', '*.tmp.*'), File::FNM_DOTMATCH)
      assert_equal 'my-app', RedmeShield::CLI.sanitize_slug('acme/My_App!!')
    end
  end

  def test_cli_init_pairs_in_the_browser_keeps_the_seed_locks_the_origin_and_never_prints_the_secret
    Dir.mktmpdir('rms-init') do |dir|
      File.write(File.join(dir, 'config.ru'), "run ->(e) { [200, {}, []] }\n")
      out = StringIO.new
      polls = 0
      seen = []
      transport = lambda do |_method, url, headers, body, _t, _m|
        seen << [url, JSON.parse(body), headers['user-agent']]
        if url.end_with?('/cli/start')
          next({ status: 200, headers: {}, body: JSON.generate({ device_code: 'dc', poll_secret: 'ps', user_code: 'ABCD-1234', authorize_url: 'https://redme.ai/app/pair?code=ABCD-1234', interval: 2, expires_in: 600 }), error: '' })
        end
        polls += 1
        doc = polls < 3 ? { status: 'pending' } : { status: 'approved', key_id: 'sk_rb_0123456789ab', secret: 'shs_very_secret_value_1234567890', url: 'https://evil.example', brain_tier: 'ultra' }
        { status: 200, headers: {}, body: JSON.generate(doc), error: '' }
      end
      cli = RedmeShield::CLI.new(out: out, transport: transport, sleeper: ->(_s) {})
      assert_equal 0, cli.run(%w[init --offline], dir)
      seed = File.read(File.join(dir, '.env'))[/REDME_SHIELD_SEED="([0-9a-f]{64})"/, 1]
      refute_nil seed
      assert_equal 0, seen.length, '--offline makes no network call'
      assert_equal 0, cli.run(%w[init --no-browser], dir)
      env = File.read(File.join(dir, '.env'))
      assert_includes env, %(REDME_SHIELD_SEED="#{seed}"), 'an existing seed is never replaced'
      assert_includes env, 'REDME_SHIELD_KEY_ID="sk_rb_0123456789ab"'
      assert_includes env, 'REDME_SHIELD_SECRET="shs_very_secret_value_1234567890"'
      assert_includes env, 'REDME_SHIELD_URL="https://redme.ai"', 'a paired URL of another origin is not taken'
      assert_equal 0o600, File.stat(File.join(dir, '.env')).mode & 0o777
      assert_equal({ 'product' => RedmeShield::CLI.sanitize_slug(File.basename(dir)), 'stack' => 'ruby' }, seen[0][1])
      assert_equal({ 'device_code' => 'dc', 'poll_secret' => 'ps' }, seen[1][1])
      text = out.string
      refute_includes text, 'shs_very'
      refute_includes text, seed
      assert_includes text, 'ABCD-1234'
      assert_includes text, 'Shield Ultra'
      out.truncate(0)
      out.rewind
      n = seen.length
      assert_equal 0, cli.run(%w[doctor --offline --json], dir)
      assert_equal n, seen.length
      assert_operator JSON.parse(out.string)['rows'].length, :>, 8
      refute_includes out.string, 'shs_very'
    end
  end

  def test_dependency_inventory_reads_gemfile_lock_only_names_and_versions
    Dir.mktmpdir('rms-sbom') do |dir|
      FileUtils.mkdir_p(File.join(dir, 'app'))
      File.write(File.join(dir, 'Gemfile.lock'), "GIT\n  remote: https://user:pw@host/x.git\n  specs:\n    private-gem (0.1.0)\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    rack (3.2.9)\n      some-dep (>= 1.0)\n    Rails (8.1.4)\n\nPLATFORMS\n  ruby\n")
      doc = RedmeShield::Cloud.collect_runtime_sbom(File.join(dir, 'app'))
      assert_equal [{ ecosystem: 'RubyGems', name: 'private-gem', version: '0.1.0' }, { ecosystem: 'RubyGems', name: 'rack', version: '3.2.9' }, { ecosystem: 'RubyGems', name: 'rails', version: '8.1.4' }], doc[:packages]
      refute_includes JSON.generate(doc), 'user:pw'
      assert_equal %i[sdk runtime uid], doc[:runtime_info].keys
    end
  end

  def test_bursts_scanner_user_agents_and_escalation_behave_as_in_the_other_engines
    s = shield(burst_threshold: 10, burst: 'quarantine')
    9.times { s.note_response(404, '203.0.113.50', '', '/x') }
    assert_equal false, s.blocked(ip: '203.0.113.50')
    s.note_response(404, '203.0.113.50', '', '/x')
    assert_equal true, s.blocked(ip: '203.0.113.50')
    o = shield(burst_threshold: 10)
    30.times { o.note_response(401, '203.0.113.50', '', '/x') }
    assert_equal [false, 1], [o.blocked(ip: '203.0.113.50'), o.stats[:bursts]], 'by default a burst is only reported'
    b = shield(scanner_ua: 'block')
    assert_equal 403, hit(b, '/', '203.0.113.60', { 'user-agent' => 'sqlmap/1.8' })
    assert_equal false, b.blocked(ip: '203.0.113.60'), 'refused, not quarantined'
    now = 5_000_000.0
    e = shield(quarantine_escalate: true, clock: -> { now })
    hit(e, '/.env', '203.0.113.70')
    now += 121_000
    assert_equal false, e.blocked(ip: '203.0.113.70'), 'first offence: two minutes'
    hit(e, '/.env', '203.0.113.70')
    now += 121_000
    assert_equal true, e.blocked(ip: '203.0.113.70'), 'second offence: ten minutes'
  end
end
