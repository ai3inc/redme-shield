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
      lists = { 'dynamic_decoys' => { '/admin/billing' => 'env', '/secret-plans.txt' => 'env' }, 'dynamic_prefixes' => ['/rails/active_storage/'] }
      transport = lambda do |method, url, headers, *_rest|
        next({ status: 200, headers: {}, body: '{}', error: '' }) unless method == 'GET' && url.end_with?('/v1/lists')

        text = JSON.generate({ 'version' => 'v1' }.merge(lists))
        sig = OpenSSL::HMAC.hexdigest('SHA256', 'shs_test', "resp\n#{headers['x-shield-nonce']}\n200\n#{OpenSSL::Digest::SHA256.hexdigest(text)}")
        { status: 200, headers: { 'x-shield-resp-sig' => sig }, body: text, error: '' }
      end
      routes = ['/admin/billing', '/rails/active_storage/blobs/abc/a.png']
      s = shield(url: 'https://cloud.invalid', key_id: 'sk_test_000000000000', secret: 'shs_test', transport: transport, public_dir: dir, real_path: ->(p) { routes.include?(p) })
      assert_equal true, s.refresh_now
      assert_equal 'pass', hit(s, '/admin/billing', '203.0.113.10'), 'a pushed decoy rule on a real route is not applied'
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
      assert_equal 200, hit(bare, '/admin/billing', '203.0.113.30'), 'without the hook the same rule is a decoy (what the guard prevents)'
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

  # ---- request text that is not valid in the encoding it is tagged with ---------------------------------------------

  BAD = "\xff\xfe".b

  # The same bytes tagged as UTF-8 (what Rack::MockRequest, WEBrick or a test helper hands over) and as binary (what
  # Puma and Unicorn hand over).
  def both(str)
    [str.b, str.b.force_encoding(Encoding::UTF_8)]
  end

  def test_invalid_utf8_in_the_path_query_user_agent_authorization_or_forwarded_for_does_not_switch_the_rules_off
    long = 'A' * 40
    canary = ->(s) { s.mint_canary('198.51.100.1', 'env') }
    variants = {
      'a path with an escape and then invalid bytes' => ->(_s) { { path: "/x%41#{BAD}" } },
      'a path with invalid bytes' => ->(_s) { { path: "/x#{BAD}" } },
      'an escape that is not one, then invalid bytes' => ->(_s) { { path: "/x%#{BAD}" } },
      'the query' => ->(_s) { { query: "a=#{BAD}&b=%zz" } },
      'the User-Agent' => ->(_s) { { 'HTTP_USER_AGENT' => "Mozilla #{BAD}" } },
      'a Basic Authorization over 37 bytes' => ->(_s) { { 'HTTP_AUTHORIZATION' => "Basic #{long}#{BAD}" } },
      'a Bearer Authorization over 37 bytes' => ->(_s) { { 'HTTP_AUTHORIZATION' => "Bearer #{long} #{BAD}" } },
      'X-Forwarded-For' => ->(_s) { { 'HTTP_X_FORWARDED_FOR' => "1.2.3.4,#{BAD}" } },
      'a long cookie' => ->(_s) { { 'HTTP_COOKIE' => "a=#{long}#{BAD}" } },
      'another header that holds the canary prefix and an escaped underscore' => ->(s) { { 'HTTP_X_FOO' => "#{s.prefix}%5f#{long}#{BAD}" } },
      'the host' => ->(_s) { { 'HTTP_HOST' => "h#{BAD}" } }
    }
    variants.each do |name, make|
      results = [Encoding::BINARY, Encoding::UTF_8].map do |enc|
        s = shield
        mw = RedmeShield::Middleware.new(APP, shield: s)
        s.quarantine_ip('203.0.113.9')
        spec = make.call(s)
        tag = ->(v) { v.dup.b.force_encoding(enc) }
        env = env_for(tag.call(spec[:path] || '/x'), '203.0.113.9', 'QUERY_STRING' => tag.call(spec[:query] || ''))
        spec.each { |k, v| env[k] = tag.call(v) if k.is_a?(String) }
        status = mw.call(env)[0]
        # And the engine itself, without the middleware's own safety net.
        d = s.decide_request(path: tag.call(spec[:path] || '/x'), query: tag.call(spec[:query] || ''), client_ip: '203.0.113.9',
                             headers: spec.select { |k, _| k.is_a?(String) }.to_h { |k, v| [k.sub('HTTP_', '').downcase.tr('_', '-'), tag.call(v)] })
        [status, d&.status, s.last_error]
      end
      assert_equal [403, 403, nil], results[0], "#{name}: tagged binary"
      assert_equal results[0], results[1], "#{name}: tagged UTF-8 is judged like the same bytes tagged binary"
    end
  end

  def test_a_canary_is_found_in_text_that_is_not_valid_utf8_and_a_decoy_is_still_given
    both("Bearer #{'p' * 20} CANARY #{BAD}").each do |auth|
      s = shield
      tok = s.mint_canary('198.51.100.1', 'env')
      d = s.decide_request(path: '/api', client_ip: '203.0.113.9', headers: { 'authorization' => auth.sub('CANARY', tok) })
      assert_equal 403, d&.status
      assert_nil s.last_error
      assert_equal true, s.blocked(ip: '203.0.113.9'), 'a canary in a credential header quarantines, whatever follows it'
    end
    both("/.env#{BAD}").each do |path|
      s = shield
      assert_equal 'pass', hit(s, path, '203.0.113.20'), 'invalid bytes after the file name: not the decoy path, and not an error'
      assert_nil s.last_error
    end
    both("/.git/#{BAD}").each do |path|
      s = shield(extra_decoys: { '/.git/??' => 'git_config' })
      assert_equal 200, hit(s, path, '203.0.113.20'), 'invalid bytes are read as ?, in both taggings'
      assert_nil s.last_error
    end
    both("/%2eenv#{BAD}").each do |path|
      mw = RedmeShield::Middleware.new(APP, shield: shield)
      assert_equal '1', mw.call(env_for(path, '203.0.113.21'))[1]['x-app'], 'an escape followed by invalid bytes stays as it came: not a probe path'
    end
  end

  def test_forwarded_addresses_with_invalid_bytes_are_resolved_the_same_way_in_every_tagging
    configs = [{}, { trust_proxy_hops: 1 }, { trust_proxy_hops: 2 }, { trusted_proxies: ['private'] }, { trusted_proxies: ['198.51.100.0/24'], client_ip_header: 'x-real-ip' }, { client_ip_header: 'x-real-ip' }]
    texts = ["203.0.113.5,#{BAD}", "#{BAD},203.0.113.5", "203.0.113.5, 198.51.100.9,#{BAD}", "#{BAD}", "[2001:db8::1]#{BAD}"]
    configs.each do |cfg|
      %w[10.0.0.5 198.51.100.7 203.0.113.9].each do |peer|
        texts.each do |xff|
          got = [Encoding::BINARY, Encoding::UTF_8].map do |enc|
            s = shield(**cfg)
            h = { 'x-forwarded-for' => xff.dup.b.force_encoding(enc), 'x-real-ip' => xff.dup.b.force_encoding(enc) }
            s.resolve_client(peer, h)
          end
          assert_equal got[0], got[1], "#{cfg} #{peer} #{xff.inspect}"
        end
      end
    end
  end

  def test_random_bytes_in_every_place_give_the_same_answer_tagged_utf8_or_binary_and_never_raise
    srand(41)
    atoms = ["\xff", "\x00", '%', '%5f', '%zz', '%ff', '%2e', ',', ':', '.', '/', '..', ' ', '1.2.3.4', '10.0.0.1', 'basic ', 'Bearer ', "\xc3\xa9", 'a' * 50, '=', '&', '?', "\xf0\x9f", 'sqlmap'].map(&:b)
    gen = -> { Array.new(rand(0..6)) { atoms.sample }.join.b }
    cfgs = [{}, { trust_proxy_hops: 1 }, { trusted_proxies: ['private'], client_ip_header: 'x-real-ip' }, { quarantine_scope: 'ip+ua', scanner_ua: 'block', allow_paths: ['/ok'] }]
    cfgs.each do |cfg|
      pair = [shield(**cfg), shield(**cfg)]
      mws = pair.map { |sh| RedmeShield::Middleware.new(->(_e) { [[200, 404, 401].sample, { 'x-app' => '1' }, ['ok']] }, shield: sh) }
      400.times do
        parts = { 'p' => ['/', '/.env', '/x', '/ok/'].sample.b + gen.call, 'q' => gen.call, 'ua' => gen.call + ['Mozilla', 'sqlmap'].sample.b, 'xff' => gen.call, 'auth' => gen.call + pair[0].prefix.b + gen.call,
                  'ip' => ['10.0.0.1', '203.0.113.5', '198.51.100.3'].sample, 'cookie' => gen.call, 'real' => gen.call }
        srand_state = Random.rand(1 << 30)
        answers = [Encoding::BINARY, Encoding::UTF_8].each_with_index.map do |enc, i|
          t = ->(str) { str.dup.b.force_encoding(enc) }
          env = env_for(t.call(parts['p']), parts['ip'], 'QUERY_STRING' => t.call(parts['q']), 'HTTP_USER_AGENT' => t.call(parts['ua']), 'HTTP_X_FORWARDED_FOR' => t.call(parts['xff']),
                                                         'HTTP_AUTHORIZATION' => t.call(parts['auth']), 'HTTP_COOKIE' => t.call(parts['cookie']), 'HTTP_X_REAL_IP' => t.call(parts['real']))
          srand(srand_state)
          pair[i].last_error = nil
          status, _, body = mws[i].call(env)
          [status, body.join, pair[i].last_error]
        end
        assert_equal answers[0], answers[1], parts.inspect
        assert_nil answers[1][2], "an internal error for #{parts.inspect}"
      end
    end
  end

  # ---- the shared state directory --------------------------------------------------------------------------------

  def test_a_state_directory_that_group_or_others_can_write_to_or_that_is_a_link_is_refused
    Dir.mktmpdir('rms-root') do |base|
      good = File.join(base, 'good')
      Dir.mkdir(good, 0o755)
      ss = RedmeShield::SharedState.new(good)
      assert_equal true, ss.usable?, 'an ordinary 0755 directory of this user'
      [0o777, 0o775, 0o757, 0o1777].each do |mode|
        dir = File.join(base, format('m%o', mode))
        Dir.mkdir(dir, 0o700)
        File.chmod(mode, dir)
        r = RedmeShield::SharedState.new(dir)
        assert_equal false, r.usable?, format('mode %o', mode)
        assert_match(/written to by other users/, r.error)
        assert_equal :writable, r.peek[0]
        refute File.exist?(File.join(dir, 'q')), 'nothing is made inside a directory that is refused... or it is left alone'
      end
      File.symlink(good, File.join(base, 'link'))
      r = RedmeShield::SharedState.new(File.join(base, 'link'))
      assert_equal false, r.usable?, 'a link to a good directory'
      assert_match(/symbolic link/, r.error)
      assert_equal :rootlink, r.peek[0]
      # The engine with a refused directory still answers, with per-process quarantine.
      open_dir = File.join(base, 'open')
      Dir.mkdir(open_dir, 0o700)
      File.chmod(0o777, open_dir)
      s = shield(state_dir: open_dir)
      assert_equal 200, hit(s, '/.env', '203.0.113.10')
      assert_equal 403, hit(s, '/', '203.0.113.10')
      assert_equal false, s.stats[:quarantine][:shared] && Dir.exist?(File.join(open_dir, 'q')) && !Dir.children(File.join(open_dir, 'q')).empty?
      # A directory that was good is looked at again after a while.
      t = RedmeShield::SharedState.new(File.join(base, 'good'))
      assert_equal true, t.usable?
      File.chmod(0o777, good)
      assert_equal true, t.usable?, 'not looked at on every call'
      t.instance_variable_set(:@checked, -1000.0)
      assert_equal false, t.usable?, 'looked at again'
      assert_match(/written to by other users/, t.error)
      File.chmod(0o755, good)
      assert_equal false, t.usable?, 'once refused, refused for the life of the process (as before)'
    end
  end

  def test_no_entry_of_the_shared_state_lasts_longer_than_the_longest_quarantine_and_odd_entries_are_ignored
    Dir.mktmpdir('rms-clamp') do |dir|
      ss = RedmeShield::SharedState.new(dir)
      ss.put('203.0.113.1', 600_000)
      assert_in_delta 600_000, ss.remaining_ms('203.0.113.1'), 5000
      ss.put('203.0.113.2', 10 * 86_400_000)
      assert_operator ss.remaining_ms('203.0.113.2'), :<=, RedmeShield::MAX_QUARANTINE_MS, 'the writer caps it as well'
      far = Time.now + (3650 * 86_400)
      plant = lambda do |key|
        File.write(ss.path(key), '')
        File.utime(far, far, ss.path(key))
      end
      plant.call('198.51.100.5')
      left = ss.remaining_ms('198.51.100.5')
      assert_operator left, :<=, RedmeShield::MAX_QUARANTINE_MS
      assert_operator left, :>, RedmeShield::MAX_QUARANTINE_MS - 5000
      assert_operator File.mtime(ss.path('198.51.100.5')), :<=, Time.now + 86_401, 'the entry itself now ends within the longest quarantine'
      # Not entries: a link, a directory, a file that holds something.
      File.write(File.join(dir, 'target'), '')
      File.utime(far, far, File.join(dir, 'target'))
      File.symlink(File.join(dir, 'target'), ss.path('a-link'))
      Dir.mkdir(ss.path('a-dir'))
      File.utime(far, far, ss.path('a-dir'))
      File.write(ss.path('not-empty'), 'x')
      File.utime(far, far, ss.path('not-empty'))
      %w[a-link a-dir not-empty].each { |k| assert_nil ss.remaining_ms(k), k }
      # In the engine: a victim address named by a planted entry is refused for at most a day.
      s = shield(state_dir: dir)
      File.write(ss.path('198.51.100.7'), '')
      File.utime(far, far, ss.path('198.51.100.7'))
      assert_equal 403, hit(s, '/', '198.51.100.7')
      exp = s.instance_variable_get(:@quarantine)['198.51.100.7']
      assert_operator exp - s.now_ms, :<=, RedmeShield::MAX_QUARANTINE_MS
      # sweep removes what no engine wrote
      ss.sweep
      refute File.exist?(ss.path('198.51.100.7')) && File.mtime(ss.path('198.51.100.7')) > Time.now + 86_401
    end
  end

  def test_the_shared_state_reads_no_entry_through_a_link_that_was_put_in_place_of_the_folder
    Dir.mktmpdir('rms-swap') do |base|
      dir = File.join(base, 'state')
      s = shield(state_dir: dir)
      assert_equal 200, hit(s, '/.env', '203.0.113.30')
      ss = s.instance_variable_get(:@shared)
      assert_equal true, ss.usable?
      evil = File.join(base, 'evil')
      Dir.mkdir(evil, 0o777)
      File.chmod(0o777, evil)
      File.rename(File.join(dir, 'q'), File.join(dir, 'q.old'))
      File.symlink(evil, File.join(dir, 'q'))
      far = Time.now + (3650 * 86_400)
      f = File.join(evil, Digest::SHA256.hexdigest('198.51.100.5')[0, 40])
      File.write(f, '')
      File.utime(far, far, f)
      ss.instance_variable_set(:@checked, -1000.0)
      assert_equal 'pass', hit(s, '/', '198.51.100.5')
      assert_equal false, ss.usable?
    end
  end

  # ---- rule updates ---------------------------------------------------------------------------------------------------

  # A scripted rule server behind the injected transport. `doc` is what /v1/lists answers; `sign` signs it with the
  # pairing secret; with `not_modified` the answer is a 304 (signed unless `sign304` is false).
  class RuleServer
    SECRET = 'shs_test_secret_value_0123456789'
    attr_accessor :doc, :sign, :sign304, :not_modified
    attr_reader :list_headers, :events

    def initialize
      @doc = { 'version' => 'v1' }
      @sign = true
      @sign304 = true
      @not_modified = false
      @list_headers = []
      @events = []
    end

    def hmac(text)
      OpenSSL::HMAC.hexdigest('SHA256', SECRET, text)
    end

    def transport
      lambda do |_method, url, headers, body, _timeout, _max|
        path = URI.parse(url).path
        if path == '/v1/lists'
          @list_headers << headers.dup
          if @not_modified
            h = {}
            h['x-shield-resp-sig'] = hmac("resp\n#{headers['x-shield-nonce']}\n304\n#{OpenSSL::Digest::SHA256.hexdigest('')}") if @sign && @sign304
            next({ status: 304, headers: h, body: '', error: '' })
          end
          text = JSON.generate(@doc)
          h = {}
          h['x-shield-resp-sig'] = hmac("resp\n#{headers['x-shield-nonce']}\n200\n#{OpenSSL::Digest::SHA256.hexdigest(text)}") if @sign
          { status: 200, headers: h, body: text, error: '' }
        else
          @events << JSON.parse(body) if path == '/v1/events'
          { status: 200, headers: {}, body: '{}', error: '' }
        end
      end
    end
  end

  # No background thread: the test asks for the rules itself, so nothing else talks to the scripted server.
  def paired(server, **opts)
    shield(url: 'https://rules.example', key_id: 'sk_app_0123456789ab', secret: RuleServer::SECRET, transport: server.transport, **opts)
  end

  def refused?(s, ip)
    hit(s, '/', ip) == 403
  end

  def test_signed_rule_updates_are_the_default_an_unsigned_document_is_refused_from_the_first_answer_on
    srv = RuleServer.new
    srv.sign = false
    srv.doc = { 'version' => 'u', 'ip' => ['45.7.7.7'], 'dynamic_uas' => ['zz-made-up-agent'] }
    s = paired(srv)
    assert_equal true, s.require_signed_lists
    assert_equal false, s.refresh_now
    assert_equal 'UNSIGNED_LISTS_REJECTED', s.last_error
    refute refused?(s, '45.7.7.7'), 'nothing of an unsigned document is applied'
    assert_includes s.stats[:warnings], 'unsigned_lists'
    srv.sign = true
    assert_equal true, s.refresh_now
    assert refused?(s, '45.7.7.7'), 'the signed document is applied'
    # The rules in use stay in force when an unsigned document follows.
    srv.sign = false
    srv.doc = { 'version' => 'b', 'ip' => ['45.8.8.8'] }
    assert_equal false, s.refresh_now
    assert_equal 'UNSIGNED_LISTS_REJECTED', s.last_error
    assert refused?(s, '45.7.7.7'), 'the signed rules stay in force'
    refute refused?(s, '45.8.8.8')
    # Asked for explicitly (or with a value that is not an off word) it is the same.
    [{ require_signed_lists: true }, { require_signed_lists: nil }].each do |opt|
      w = paired(srv, **opt)
      assert_equal false, w.refresh_now, opt.inspect
      assert_equal 'UNSIGNED_LISTS_REJECTED', w.last_error
    end
    %w[1 on yes true anything].each do |word|
      ENV['REDME_SHIELD_REQUIRE_SIGNED_LISTS'] = word
      assert_equal true, paired(srv).require_signed_lists, word
    ensure
      ENV.delete('REDME_SHIELD_REQUIRE_SIGNED_LISTS')
    end
  end

  def test_require_signed_lists_false_or_an_off_word_in_the_environment_keeps_the_6_4_0_behaviour
    [{ require_signed_lists: false }, nil].each do |opt|
      %w[0 off false no].each do |word|
        next if opt && word != '0'

        ENV['REDME_SHIELD_REQUIRE_SIGNED_LISTS'] = " #{word.upcase} " unless opt
        begin
          srv = RuleServer.new
          v = opt ? paired(srv, **opt) : paired(srv)
          assert_equal false, v.require_signed_lists
          # An unsigned document is taken, from the first answer on and after a signed one.
          srv.sign = false
          srv.doc = { 'version' => 'a', 'ip' => ['45.7.7.7'] }
          assert_equal true, v.refresh_now, [opt, word].inspect
          assert refused?(v, '45.7.7.7')
          srv.sign = true
          srv.doc = { 'version' => 'b', 'ip' => ['45.7.7.7', '45.9.9.9'] }
          assert_equal true, v.refresh_now
          srv.sign = false
          srv.doc = { 'version' => 'c', 'ip' => ['45.8.8.8'] }
          assert_equal true, v.refresh_now, [opt, word].inspect
          assert refused?(v, '45.8.8.8')
          refute_includes v.stats[:warnings], 'unsigned_lists'
          # An unsigned "not modified" confirms the rules in use, as before.
          cl = v.instance_variable_get(:@cloud)
          cl[:lists_ok] -= 50_000
          age = cl[:lists_ok]
          srv.not_modified = true
          srv.sign304 = false
          assert_equal true, v.refresh_now
          assert_operator cl[:lists_ok], :>, age
        ensure
          ENV.delete('REDME_SHIELD_REQUIRE_SIGNED_LISTS')
        end
      end
    end
  end

  def test_not_modified_confirms_the_rules_only_when_it_answers_a_version_and_is_signed
    srv = RuleServer.new
    s = paired(srv, lists_max_stale_ms: 60_000)
    cl = s.instance_variable_get(:@cloud)
    srv.doc = { 'version' => 'v4', 'ip' => ['45.1.2.3'] }
    assert_equal true, s.refresh_now
    cl[:lists_ok] -= 50_000
    age = cl[:lists_ok]
    srv.not_modified = true
    srv.sign304 = false
    s.refresh_now
    assert_equal age, cl[:lists_ok], 'the rules keep their age'
    assert_equal 0, cl[:fails], 'the server answered: not a connection failure'
    assert srv.list_headers.last['if-none-match'], 'the version is still sent'
    # After the re-check time without a signed answer the engine asks for the document itself.
    cl[:signed_at] -= 2 * 3_600_000
    s.refresh_now
    srv.not_modified = false
    assert_equal true, s.refresh_now
    refute srv.list_headers.last.key?('if-none-match'), 'asked without a version'
    assert_operator cl[:lists_ok], :>, age
    # A signed "not modified" confirms.
    srv.not_modified = true
    srv.sign304 = true
    before = (cl[:lists_ok] -= 10_000)
    s.refresh_now
    assert_operator cl[:lists_ok], :>, before
    # A signature that is wrong is a failed call.
    srv.sign304 = true
    bad = srv.method(:hmac)
    srv.define_singleton_method(:hmac) { |t| t.start_with?("resp\n") && t.include?("\n304\n") ? 'f' * 64 : bad.call(t) }
    assert_equal false, s.refresh_now
    assert_equal 'BAD_RESPONSE_SIGNATURE', s.last_error
    assert_operator cl[:fails], :>, 0
    # No version was sent: a 304 answers nothing.
    u = paired(srv)
    assert_equal false, u.refresh_now
    assert_equal 'UNEXPECTED_304', u.last_error
  end

  def test_the_version_of_a_rules_document_goes_back_to_the_server_only_as_a_short_printable_token
    srv = RuleServer.new
    s = paired(srv)
    ["v1\r\nx-injected: 1", 'vé', 'a b', 'x' * 129, 7, nil, ''].each do |bad|
      srv.doc = { 'version' => bad, 'ip' => ['45.7.7.7'] }
      assert_equal true, s.refresh_now, bad.inspect
      srv.doc = { 'version' => 'next', 'ip' => ['45.8.8.8'] }
      assert_equal true, s.refresh_now, "the update after #{bad.inspect}"
      refute srv.list_headers.last.key?('if-none-match'), bad.inspect
      assert refused?(s, '45.8.8.8')
    end
    s.refresh_now
    assert_equal 'next', srv.list_headers.last['if-none-match']
    srv.doc = { 'version' => 'x' * 128 }
    s.refresh_now
    s.refresh_now
    assert_equal 'x' * 128, srv.list_headers.last['if-none-match']
  end

  # ---- decoy hits that a browser sent, and what is reported about them ------------------------------------------------

  def test_a_decoy_report_holds_the_path_as_written_only_for_a_decoy_path_itself_and_a_browser_request_is_marked_and_quarantines_nobody
    srv = RuleServer.new
    srv.doc = { 'version' => 'p', 'dynamic_prefixes' => ['/backup/'] }
    s = paired(srv)
    assert_equal true, s.refresh_now
    ask = ->(path, ip, headers = {}) { s.decide_request(path: path, client_ip: ip, host: 'app.example.com', headers: headers) }
    assert_equal 200, ask.call('/backup/jane.doe@example.com/reset/tok3nvalue99887766', '45.4.0.1').status
    assert_equal 200, ask.call('/.env', '45.4.0.2').status
    assert_equal 200, ask.call('/.env', '45.4.0.3', { 'sec-fetch-site' => 'cross-site', 'sec-fetch-dest' => 'image' }).status
    assert_nil ask.call('/account', '45.4.0.3'), 'the visitor is not quarantined'
    assert_equal 403, ask.call('/account', '45.4.0.2').status
    (s.instance_variable_get(:@jobs) || []).each(&:call)
    hits = srv.events.select { |e| e['kind'] == 'decoy_hit' }
    by = hits.to_h { |e| [e['ip'], e['detail']] }
    assert by['45.4.0.1'] && by['45.4.0.2'] && by['45.4.0.3'], srv.events.inspect[0, 400]
    refute_match(/jane|tok3n/, by['45.4.0.1'].to_s, 'the rest of a path under a prefix rule is not reported as written')
    assert_equal '/backup/~' + 'jane.doe@example.com'.length.to_s + '/reset/~' + 'tok3nvalue99887766'.length.to_s, by['45.4.0.1']['path']
    assert_equal '/.env', by['45.4.0.2']['path']
    refute by['45.4.0.2'].key?('browser')
    assert_equal [true, true], [by['45.4.0.3']['browser'], by['45.4.0.3']['narrow']]
    assert_equal 1, s.stats[:decoy_browser]
    assert_equal 'env (browser)', s.stats[:recent].find { |r| r[:ip] == '45.4.0.3' && r[:type] == 'decoy_hit' }[:rule]
  end

  def test_only_headers_in_the_form_a_browser_writes_them_mark_a_browser_and_page_load_counts_for_a_basic_credential_only
    s = shield
    by = ->(h, page_load = true) { s.send(:sent_by_browser?, h, page_load) }
    # Sec-Fetch-Site: one of four words (case and surrounding space do not matter); the first value of a repeated header.
    assert_equal [true, true, true, true], %w[cross-site same-origin same-site none].map { |w| by.call('sec-fetch-site' => w) }
    assert_equal [true, true], [by.call('sec-fetch-site' => "  Same-Site \t"), by.call('sec-fetch-site' => %w[NONE junk])]
    assert_equal [false, false, false, false], ['yes', '', 'same-origin, none', 'cross site'].map { |w| by.call('sec-fetch-site' => w) }
    assert_equal false, by.call('sec-fetch-site' => %w[junk none])
    # Origin: "null", or a scheme, "://" and a host of 1 to 255 characters; 300 characters at most; nothing else.
    ['null', 'NULL', 'https://example.com', 'http://localhost:3000', 'chrome-extension://abcdef', " https://example.com\n", 'http://' + ('a' * 255)].each do |o|
      assert by.call('origin' => o), o
    end
    ['x', '', 'https://', 'https:/example.com', '://example.com', 'https://a b', 'https://example.com/path', '1https://x.y', 'http://' + ('a' * 256), 'https://' + ('a' * 300), "\xff://x".b].each do |o|
      refute by.call('origin' => o), o[0, 40]
    end
    # Upgrade-Insecure-Requests: exactly 1, and only where a page load can be the cause.
    assert_equal [true, true, true], [by.call('upgrade-insecure-requests' => '1'), by.call('upgrade-insecure-requests' => ' 1 '), by.call('upgrade-insecure-requests' => ['1'])]
    assert_equal [false, false, false], ['0', '', '1, 1'].map { |w| by.call('upgrade-insecure-requests' => w) }
    assert_equal false, by.call({ 'upgrade-insecure-requests' => '1' }, false)
    assert_equal true, by.call({ 'upgrade-insecure-requests' => '1', 'origin' => 'null' }, false)
    assert_equal false, by.call({})

    # A canary in a credential header: a page-load header alone does not make it a browser's, unless the credential is Basic.
    ask = lambda do |name, cred, extra, ip|
      tok = s.mint_canary('198.51.100.1', 'env')
      value = cred.call(tok)
      d = s.decide_request(path: '/api', client_ip: ip, headers: { name => value }.merge(extra))
      [d&.status, s.blocked(ip: ip)]
    end
    bearer = ->(t) { "Bearer #{t}" }
    basic = ->(t) { "Basic #{["ci:#{t}"].pack('m0')}" }
    upgrade = { 'upgrade-insecure-requests' => '1' }
    assert_equal [403, true], ask.call('authorization', bearer, upgrade, '203.0.113.60'), 'Bearer + page load: a credential hit'
    assert_equal [403, true], ask.call('x-api-key', ->(t) { t }, upgrade, '203.0.113.61')
    assert_equal [403, true], ask.call('proxy-authorization', bearer, upgrade, '203.0.113.62')
    assert_equal [403, true], ask.call('authorization', bearer, { 'origin' => 'x' }, '203.0.113.63'), 'an Origin that is no origin'
    assert_equal [403, true], ask.call('authorization', bearer, { 'sec-fetch-site' => 'anything' }, '203.0.113.64')
    assert_equal [403, false], ask.call('authorization', basic, upgrade, '203.0.113.65'), 'Basic + page load: a browser hit'
    assert_equal [403, false], ask.call('proxy-authorization', basic, upgrade, '203.0.113.66')
    assert_equal [403, false], ask.call('authorization', bearer, { 'sec-fetch-site' => 'same-origin' }, '203.0.113.67')
    assert_equal [403, false], ask.call('x-api-key', ->(t) { t }, { 'origin' => 'https://evil.example' }, '203.0.113.68')
    assert_equal [403, true], ask.call('x-api-key', ->(t) { "Basic #{t} " + ('x' * 4) }, upgrade, '203.0.113.69'), 'Basic outside Authorization does not count'
  end

  # ---- allow_paths and rule limits -----------------------------------------------------------------------------------

  def test_an_allowed_path_does_not_exempt_a_path_that_climbs_out_of_it_or_hides_a_dot_or_a_slash
    s = shield(allow_paths: ['/webhooks/', '/health'])
    s.quarantine_ip('203.0.113.50')
    assert_equal 'pass', hit(s, '/webhooks/stripe', '203.0.113.50'), 'an ordinary allowed path'
    assert_equal 'pass', hit(s, '/health', '203.0.113.50')
    ['/webhooks/../admin', '/webhooks/./x', '/webhooks//x', '/webhooks/%2e%2e/admin', '/webhooks/%2E%2e/admin', '/webhooks/..%2fadmin',
     '/webhooks/a%5cb', '/health/..', '/webhooks/x\\y', '/health//', '/webhooks/%2fx'].each do |path|
      assert_equal 403, hit(s, path, '203.0.113.50'), path
    end
    # With nothing quarantined the same path is an ordinary request again (the check only takes the exemption away).
    assert_equal 'pass', hit(shield(allow_paths: ['/webhooks/']), '/webhooks/../x', '203.0.113.51')
  end

  def test_the_canary_search_gives_up_after_a_fixed_number_of_candidates_and_counts_that_as_a_hit
    s = shield
    tok = s.mint_canary('198.51.100.1', 'env')
    fakes = ->(n) { Array.new(n) { |i| "#{tok[0, 5]}#{i.to_s(16) * 32}" }.join(' ') }
    one = ->(headers) { s.decide_request(path: '/', client_ip: '203.0.113.60', headers: headers) }
    # Eight look-alikes ahead of the real one, in the same value and in an earlier header: the real one is still found.
    assert_equal 403, one.call('authorization' => "Bearer #{fakes.call(7)} #{tok}")&.status
    assert_equal 'env', s.stats[:recent].reverse.find { |r| r[:type] == 'canary_seen' }&.fetch(:rule, nil).to_s.then { |x| x.empty? ? 'env' : x }
    # More than the budget: the value counts as a canary hit with no nonce to look up.
    t = shield
    r = t.decide_request(path: '/', client_ip: '203.0.113.61', headers: { 'authorization' => "Bearer #{fakes.call(300)}" })
    assert_equal 403, r&.status
    assert t.blocked(ip: '203.0.113.61'), 'a value that spends the budget is treated as a hit'
    # Ordinary values are not touched: a long header with no prefix in it.
    u = shield
    assert_nil u.decide_request(path: '/', client_ip: '203.0.113.62', headers: { 'authorization' => "Bearer #{'a' * 5000}" })
  end

  def test_a_rule_that_would_catch_ordinary_visitors_is_refused
    too_broad = RedmeShield.method(:rule_too_broad?)
    assert too_broad.call('prefix', '/api/v')
    assert too_broad.call('prefix', '/api/')
    assert too_broad.call('prefix', '/api/v1/')
    assert too_broad.call('prefix', '/api/login')
    assert too_broad.call('prefix', '/app/settings/')
    assert too_broad.call('decoy', '/dashboard/')
    assert too_broad.call('decoy', '/dashboard')
    assert too_broad.call('decoy', '/checkout')
    assert too_broad.call('ua', 'chrome/14')
    refute too_broad.call('prefix', '/backup/')
    refute too_broad.call('decoy', '/wp-admin/setup-config.php')
    refute too_broad.call('ua', 'sqlmap')
  end

  def test_a_canary_in_a_credential_header_is_found_behind_any_number_of_other_headers
    junk = ->(n) { Array.new(n) { |i| ["x-junk-#{i}", '1'] }.to_h }
    [64, 65, 70, 500].each do |n|
      s = shield
      tok = s.mint_canary('198.51.100.1', 'env')
      [{ 'authorization' => "Bearer #{tok}" }, { 'x-api-key' => tok }, { 'proxy-authorization' => "Bearer #{tok}" }, { 'x-auth-token' => tok }].each do |cred|
        ip = "203.0.113.#{80 + n % 50 + cred.keys[0].length}"
        d = s.decide_request(path: '/api', client_ip: ip, headers: junk.call(n).merge(cred))
        assert_equal 403, d&.status, "#{n} headers then #{cred.keys[0]}"
        assert s.blocked(ip: ip), "#{n} headers then #{cred.keys[0]}: quarantined"
      end
    end
    # A header that holds no credential, past the cap, is not looked at (and nothing is quarantined for it).
    s = shield
    tok = s.mint_canary('198.51.100.1', 'env')
    assert_nil s.decide_request(path: '/api', client_ip: '203.0.113.200', headers: junk.call(70).merge('x-request-note' => tok))
    refute s.blocked(ip: '203.0.113.200')
    # Names that are not valid UTF-8 or not strings past the cap do not raise.
    odd = junk.call(70).merge("x-\xff\xfe".b.force_encoding(Encoding::UTF_8) => 'v' * 40, :sym => 'v' * 40, 'authorization' => "Bearer #{tok}")
    assert_equal 403, s.decide_request(path: '/api', client_ip: '203.0.113.201', headers: odd)&.status
    assert_nil s.last_error
  end


  # ---- 6.4.2: quarantine by /64, the count of a neighbourhood, unsettled paths, canary budget, bursts, proxies -----------

  APP404 = ->(_env) { [404, {}, ['no']] }

  def test_an_ipv6_client_is_quarantined_by_its_64_and_a_65th_64_of_one_48_is_not
    s = shield
    assert_equal 200, hit(s, '/.env', '2001:db8:1:2::1')
    # Any other address of the same /64 is refused, whatever its spelling.
    (2..201).each { |i| assert_equal 403, hit(s, '/', "2001:db8:1:2::#{i.to_s(16)}"), i.to_s }
    assert_equal 403, hit(s, '/', '2001:DB8:1:2:aaaa:bbbb:cccc:dddd')
    assert_equal true, s.blocked(ip: '2001:db8:1:2:0:0:0:9999')
    # Control: another /64 (and another /48) is an ordinary client.
    assert_equal 'pass', hit(s, '/', '2001:db8:1:3::1')
    assert_equal 'pass', hit(s, '/', '2001:db8:2:2::1')
    assert_equal false, s.blocked(ip: '2001:db8:1:3::1')
    # Lifting the quarantine of one address lifts the /64.
    s.unquarantine('2001:db8:1:2::77')
    assert_equal 'pass', hit(s, '/', '2001:db8:1:2::1')
    assert_equal false, s.blocked(ip: '2001:db8:1:2:5::')
    # At most 64 /64s of one /48 (when the quarantine is not widened to a /56 or a /48: see the tests of that).
    t = shield(quarantine_widen: 'off')
    (1..70).each { |i| hit(t, '/.env', "2001:db8:7:#{i.to_s(16)}::1") }
    assert_equal true, t.blocked(ip: '2001:db8:7:40::5'), 'the 64th /64'
    assert_equal false, t.blocked(ip: '2001:db8:7:41::5'), 'the 65th /64 is not quarantined'
    assert_equal 200, hit(t, '/.env', '2001:db8:8:1::1'), 'another /48 has its own 64'
    assert_equal true, t.blocked(ip: '2001:db8:8:1::2')
  end

  def test_nat64_teredo_and_addresses_outside_global_unicast_stay_per_address_and_private_ones_are_never_quarantined
    s = shield
    pairs = [%w[64:ff9b::c633:6401 64:ff9b::c633:6402], %w[2001:0:4136:e378:8000:63bf:3fff:fdd2 2001:0:4136:e378:8000:63bf:3fff:fdd3]]
    pairs.each do |a, b|
      assert_equal 200, hit(s, '/.env', a)
      assert_equal 403, hit(s, '/', a), a
      assert_equal 'pass', hit(s, '/', b), "#{b} shares only the /64 with #{a}"
    end
    %w[fd00::1 fe80::1 ::1 fc00::5].each do |ip|
      assert_equal 200, hit(s, '/.env', ip), ip
      assert_equal false, s.blocked(ip: ip), ip
      assert_equal 'pass', hit(s, '/', ip)
    end
  end

  def test_the_cap_of_a_neighbourhood_counts_live_quarantines_only
    now = 1_000_000.0
    s = shield(clock: -> { now })
    (1..64).each { |i| hit(s, '/.env', "198.51.100.#{i}") }
    assert_equal 200, hit(s, '/.env', '198.51.100.65')
    assert_equal false, s.blocked(ip: '198.51.100.65'), 'control: while the 64 are live the 65th is not quarantined'
    swept = s.instance_variable_get(:@q_swept)
    now += 500
    hit(s, '/.env', '198.51.100.66')
    assert_equal swept, s.instance_variable_get(:@q_swept), 'the table is swept once a second at most'
    now += 1_800_000
    assert_equal 200, hit(s, '/.env', '198.51.100.67')
    assert_equal true, s.blocked(ip: '198.51.100.67'), 'the quarantines have run out: the new address is quarantined'
    assert_equal false, s.blocked(ip: '198.51.100.1'), 'and an old one is an ordinary client'
    assert_operator s.instance_variable_get(:@q_sub)['198.51.100.'], :<=, 64
    # The same for the /64s of an IPv6 /48.
    t = shield(clock: -> { now }, quarantine_widen: 'off')
    (1..64).each { |i| hit(t, '/.env', "2001:db8:9:#{i.to_s(16)}::1") }
    assert_equal false, (hit(t, '/.env', '2001:db8:9:ffff::1') && t.blocked(ip: '2001:db8:9:ffff::1'))
    now += 1_900_000
    hit(t, '/.env', '2001:db8:9:ffff::1')
    assert_equal true, t.blocked(ip: '2001:db8:9:ffff::1')
  end

  def test_an_entry_of_the_shared_state_is_taken_only_while_the_neighbourhood_holds_fewer_than_64
    Dir.mktmpdir('rms-room') do |dir|
      a = shield(state_dir: dir)
      (1..64).each { |i| a.quarantine_ip("198.51.100.#{i}") }
      # A worker that has 64 quarantines of its own in the same /24 takes none more from the folder.
      b = shield(state_dir: dir)
      (101..164).each { |i| b.quarantine_ip("198.51.100.#{i}") }
      assert_equal 64, b.instance_variable_get(:@q_sub)['198.51.100.']
      assert_equal false, b.blocked(ip: '198.51.100.1')
      assert_operator b.instance_variable_get(:@q_sub)['198.51.100.'], :<=, 64
      # Control: a worker with room takes it.
      c = shield(state_dir: dir)
      assert_equal true, c.blocked(ip: '198.51.100.1')
      (2..64).each { |i| c.blocked(ip: "198.51.100.#{i}") }
      assert_equal 64, c.instance_variable_get(:@q_sub)['198.51.100.']
      assert_equal false, c.blocked(ip: '198.51.100.164'), 'a 65th, from the folder, is not taken once the 64 are live'
    end
  end

  def test_lifting_a_quarantine_removes_it_from_the_folder_and_a_worker_that_took_it_drops_it_within_a_second
    Dir.mktmpdir('rms-lift') do |dir|
      now = 7_000_000.0
      a = shield(state_dir: dir, clock: -> { now })
      b = shield(state_dir: dir, clock: -> { now })
      a.quarantine_ip('203.0.113.10')
      a.quarantine_ip('203.0.113.10', 600_000, '198.51.100.9')
      a.quarantine_ip('2001:db8:5:5::1')
      a.quarantine_ip('2001:db8:5:5::2', 600_000, '198.51.100.9')
      assert_equal 4, Dir.children(File.join(dir, 'q')).size
      assert_equal 403, hit(b, '/', '203.0.113.10')
      assert_equal 403, hit(b, '/', '2001:db8:5:5::77')
      # Control: the folder keeps what is not lifted.
      a.unquarantine('203.0.113.11')
      assert_equal 4, Dir.children(File.join(dir, 'q')).size
      a.unquarantine('203.0.113.10')
      assert_equal 2, Dir.children(File.join(dir, 'q')).size, 'the entry and the scoped entry of that address are gone from the folder'
      a.unquarantine('2001:db8:5:5::9')
      assert_equal [], Dir.children(File.join(dir, 'q')), 'for an IPv6 address: its /64, scoped entries too'
      # The other worker looks at a file it took at most once a second, and only while it refuses that client.
      assert_equal 403, hit(b, '/', '203.0.113.10'), 'not looked at again within a second'
      now += 1_100
      assert_equal 'pass', hit(b, '/', '203.0.113.10'), 'the file is gone: not refused any more'
      assert_equal false, b.blocked(ip: '203.0.113.10')
      assert_equal 'pass', hit(b, '/', '2001:db8:5:5::77')
      # Control: a file that is still there keeps the client refused, after any number of looks.
      a.quarantine_ip('203.0.113.20')
      3.times do
        now += 1_100
        assert_equal 403, hit(b, '/', '203.0.113.20')
      end
    end
  end

  def test_an_allowed_path_does_not_exempt_a_control_character_a_dot_segment_with_a_semicolon_or_a_path_past_the_cap
    s = shield(allow_paths: ['/health/', '/hook'])
    s.quarantine_ip('203.0.113.50')
    ok = ['/health/ok', '/health/a;b', '/health/a.b/c', '/hook', '/health/.well-known', '/health/' + ('a' * 100)]
    ok.each { |path| assert_equal 'pass', hit(s, path, '203.0.113.50'), "control: #{path[0, 30]}" }
    bad = ['/health/..;/x', '/health/.;x/', '/health/..;', '/health/%2e%2e;/x', '/health/%2E;/x', "/health/a\x00b", '/health/a%00b', '/health/%1F', '/health/%1f', '/health/a%7f',
           '/health/a%7F', "/health/a\x01", "/health/\x7f", "/health/a\nb", '/health/a%0ab']
    bad.each { |path| assert_equal 403, hit(s, path, '203.0.113.50'), path.inspect }
    # A path longer than the cap is cut before it is looked at: its end cannot be exempt.
    assert_equal 403, hit(s, '/health/' + ('a' * 2100) + '/../x', '203.0.113.50')
    assert_equal 403, hit(s, '/health/' + ('a' * 2100), '203.0.113.50')
    assert_equal 'pass', hit(s, '/health/' + ('a' * 2000), '203.0.113.50'), 'control: under the cap'
    # The same through the Rack middleware, where the path is decoded (and cut) before the engine sees it.
    mw = RedmeShield::Middleware.new(APP, shield: s)
    status = ->(path) { mw.call(env_for(path, '203.0.113.50'))[0] }
    assert_equal 200, status.call('/health/ok')
    assert_equal 200, status.call('/health/a;b')
    ['/health/..;/x', '/health/%00', '/health/' + ('a' * 2100) + '/%2e%2e/x', '/health/%61' + ('a' * 2100), '/health/' + ('a' * 2100)].each do |path|
      assert_equal 403, status.call(path), path[0, 30]
    end
    assert_equal 403, mw.call(env_for('/x' * 1100, '203.0.113.50', 'SCRIPT_NAME' => '/health'))[0], 'a path made of two parts counts as a whole'
  end

  def test_a_script_name_and_a_path_info_in_different_encodings_are_joined_as_bytes_and_still_judged
    utf8 = ->(str) { str.dup.force_encoding(Encoding::UTF_8) }
    [['/é', "/\xff\xfe/x".b], [utf8.call('/é'), utf8.call("/\xff\xfe/x")], [utf8.call('/é'), "/\xe9/x".b], ["/\xe9".b, utf8.call('/é/x')], ['/mount', "/\xff/x".b]].each do |script, info|
      s = shield
      s.quarantine_ip('203.0.113.91')
      mw = RedmeShield::Middleware.new(APP, shield: s)
      # A client the engine refuses is refused, whatever the encodings of the two parts: joining them must not fail
      # (a failure there would hand the request to the application as if the engine were not there).
      assert_equal 403, mw.call(env_for(info, '203.0.113.91', 'SCRIPT_NAME' => script))[0], [script, info].inspect
      assert_nil s.last_error
      # Control: another client, and a path that is no decoy, go to the application.
      assert_equal 200, mw.call(env_for(info, '203.0.113.92', 'SCRIPT_NAME' => script))[0], [script, info].inspect
    end
    # Control: the same with plain ASCII parts.
    s = shield
    s.quarantine_ip('203.0.113.91')
    assert_equal 403, RedmeShield::Middleware.new(APP, shield: s).call(env_for('/x', '203.0.113.91', 'SCRIPT_NAME' => '/mount'))[0]
    # A decoy path under a mount point whose name is not ASCII is still a decoy when the mount point is the root of the rule.
    t = shield(allow_paths: ['/é/ok'])
    t.quarantine_ip('203.0.113.93')
    m = RedmeShield::Middleware.new(APP, shield: t)
    assert_equal 200, m.call(env_for('/ok', '203.0.113.93', 'SCRIPT_NAME' => utf8.call('/é')))[0], 'an exempt path stays exempt'
    assert_equal 403, m.call(env_for("/ok/\xff".b, '203.0.113.93', 'SCRIPT_NAME' => utf8.call('/é/x')))[0]
  end

  def test_a_spent_canary_budget_counts_a_later_value_only_when_it_holds_a_whole_look_alike
    s = shield
    tok = s.mint_canary('198.51.100.1', 'env')
    pfx = tok[0, 4]
    fakes = Array.new(9) { |i| "#{pfx}_#{i.to_s(16) * 32}" }.join(' ')
    cookie = { 'cookie' => "session=#{fakes}" }
    ask = lambda do |ip, path, extra|
      d = s.decide_request(path: path, client_ip: ip, headers: cookie.merge(extra))
      [d&.status, s.blocked(ip: ip)]
    end
    # The budget goes in the cookie; a value after it that only holds the four characters of the prefix is ordinary text.
    assert_equal [nil, false], ask.call('203.0.113.100', '/api', 'authorization' => "Bearer xx#{pfx}yy" + ('z' * 40))
    assert_equal [nil, false], ask.call('203.0.113.101', "/docs/#{pfx}/intro", {})
    assert_equal [nil, false], ask.call('203.0.113.102', '/api', 'x-note' => "#{pfx}-#{pfx}_not-a-token-because-it-is-short-" + ('z' * 20))
    # Control: a whole look-alike after the budget is spent still counts, and so does a real canary after a cookie full of them.
    assert_equal 403, ask.call('203.0.113.103', '/api', 'authorization' => "Bearer #{pfx}_#{'c' * 32}")[0]
    assert_equal [403, true], ask.call('203.0.113.104', '/api', 'authorization' => "Bearer #{tok}")
    # And the value during whose scan the budget ran out counts as stuffed, as before.
    t = shield
    r = t.decide_request(path: '/', client_ip: '203.0.113.105', headers: { 'authorization' => "Bearer #{Array.new(300) { |i| "#{pfx}_#{(i % 16).to_s(16) * 32}" }.join(' ')}" })
    assert_equal 403, r&.status
    assert t.blocked(ip: '203.0.113.105')
  end

  def test_a_burst_of_missing_paths_that_a_browser_asked_for_is_reported_and_never_quarantines
    run = lambda do |ip, headers, n = 120|
      s = shield(burst: 'quarantine')
      mw = RedmeShield::Middleware.new(APP404, shield: s)
      n.times { |i| mw.call(env_for("/missing-#{i}", ip, headers)) }
      [s.blocked(ip: ip), s.stats[:bursts]]
    end
    assert_equal [false, 1], run.call('203.0.113.110', { 'HTTP_SEC_FETCH_SITE' => 'cross-site' })
    assert_equal [false, 1], run.call('203.0.113.111', { 'HTTP_ORIGIN' => 'https://example.org' })
    assert_equal [true, 1], run.call('203.0.113.112', {}), 'control: the same without browser headers'
    # Browser requests are counted for the report; only the others count for the quarantine.
    s = shield(burst: 'quarantine')
    mw = RedmeShield::Middleware.new(APP404, shield: s)
    100.times { |i| mw.call(env_for("/b-#{i}", '203.0.113.113', 'HTTP_SEC_FETCH_SITE' => 'cross-site')) }
    100.times { |i| mw.call(env_for("/o-#{i}", '203.0.113.113')) }
    assert_equal [false, 1], [s.blocked(ip: '203.0.113.113'), s.stats[:bursts]]
    20.times { |i| mw.call(env_for("/o2-#{i}", '203.0.113.113')) }
    assert_equal true, s.blocked(ip: '203.0.113.113')
    # By default a burst is only reported, with or without browser headers.
    o = shield
    m2 = RedmeShield::Middleware.new(APP404, shield: o)
    130.times { |i| m2.call(env_for("/x-#{i}", '203.0.113.114')) }
    assert_equal [false, 1], [o.blocked(ip: '203.0.113.114'), o.stats[:bursts]]
  end

  def test_a_client_header_that_ends_in_a_declared_proxy_names_the_right_most_value_that_is_not_one
    opts = { trust_proxy: true, client_ip_header: 'x-forwarded-for', trusted_proxies: ['private', '203.0.113.0/24'] }
    s = shield(**opts)
    mw = RedmeShield::Middleware.new(APP, shield: s)
    env = ->(path, xff) { env_for(path, '10.0.0.5', 'HTTP_X_FORWARDED_FOR' => xff) }
    assert_equal ['198.51.100.9', ''], s.resolve_client('10.0.0.5', { 'x-forwarded-for' => '198.51.100.9, 203.0.113.7' })
    assert_equal ['198.51.100.9', ''], s.resolve_client('10.0.0.5', { 'x-forwarded-for' => '198.51.100.9, 203.0.113.7, 203.0.113.8' })
    assert_equal ['198.51.100.9', ''], s.resolve_client('10.0.0.5', { 'x-forwarded-for' => '198.51.100.9' }), 'control: no proxy at the end'
    assert_equal 200, mw.call(env.call('/.env', '198.51.100.9, 203.0.113.7'))[0]
    assert_equal true, s.blocked(ip: '198.51.100.9')
    assert_equal false, s.blocked(ip: '203.0.113.7'), 'the edge is not the visitor'
    # A second visitor through the same edge is an ordinary client.
    assert_equal 200, mw.call(env.call('/', '198.51.100.77, 203.0.113.7'))[0]
    assert_equal 403, mw.call(env.call('/', '198.51.100.9, 203.0.113.7'))[0], 'the first visitor stays refused'
    # With nothing but proxies in the header the header says nothing.
    assert_equal false, s.resolve_client('10.0.0.5', { 'x-forwarded-for' => '203.0.113.7, 203.0.113.8' })[0] == '203.0.113.8'
    # Without declared ranges the last value is taken, as before.
    plain = shield(trust_proxy: true, client_ip_header: 'x-forwarded-for')
    assert_equal ['203.0.113.7', ''], plain.resolve_client('10.0.0.5', { 'x-forwarded-for' => '198.51.100.9, 203.0.113.7' })
  end

  def test_a_json_document_that_is_not_an_object_confirms_nothing_and_a_not_modified_is_judged_by_its_own_signature
    srv = RuleServer.new
    s = paired(srv, lists_max_stale_ms: 60_000)
    cl = s.instance_variable_get(:@cloud)
    srv.doc = { 'version' => 'v1', 'ip' => ['45.1.2.3'] }
    assert_equal true, s.refresh_now
    srv.not_modified = true
    assert_equal true, s.refresh_now, 'a signed 304'
    cl[:lists_ok] -= 20_000
    age = cl[:lists_ok]
    [nil, 0, false, '', [], 7, 'x'].each do |doc|
      srv.not_modified = false
      srv.doc = doc
      srv.sign = false
      assert_equal false, s.refresh_now, doc.inspect
      srv.sign = true
      assert_equal false, s.refresh_now, "signed #{doc.inspect}"
      assert_equal age, cl[:lists_ok], "#{doc.inspect}: the rules keep their age"
      assert refused?(s, '45.1.2.3'), "#{doc.inspect}: the rules in use stay"
    end
    # Unsigned documents too, where signatures are not required.
    u = paired(srv, require_signed_lists: false, lists_max_stale_ms: 60_000)
    ucl = u.instance_variable_get(:@cloud)
    srv.not_modified = false
    srv.sign = true
    srv.doc = { 'version' => 'v1', 'ip' => ['45.1.2.3'] }
    assert_equal true, u.refresh_now
    ucl[:lists_ok] -= 20_000
    uage = ucl[:lists_ok]
    [nil, 0].each do |doc|
      srv.sign = false
      srv.doc = doc
      assert_equal false, u.refresh_now, doc.inspect
      assert_equal uage, ucl[:lists_ok], doc.inspect
    end
    # A signed 304, then an unsigned one: the second is not confirmed by the first.
    srv.not_modified = true
    srv.sign = true
    srv.sign304 = true
    assert_equal true, s.refresh_now
    signed_at = cl[:signed_at]
    assert_operator signed_at, :>=, age
    srv.sign304 = false
    cl[:lists_ok] -= 20_000
    again = cl[:lists_ok]
    s.refresh_now
    assert_equal again, cl[:lists_ok], 'an unsigned 304 after a signed one confirms nothing'
    assert_equal signed_at, cl[:signed_at]
    srv.sign304 = true
    s.refresh_now
    assert_operator cl[:lists_ok], :>, again, 'control: a signed one does'
    # A document that is an object is taken as before.
    srv.not_modified = false
    srv.doc = { 'version' => 'v2', 'ip' => ['45.9.9.9'] }
    assert_equal true, s.refresh_now
    assert refused?(s, '45.9.9.9')
  end

  def test_a_flood_of_decoy_reports_does_not_use_up_the_budget_of_a_replayed_canary
    srv = RuleServer.new
    s = paired(srv)
    assert_equal true, s.refresh_now
    run = -> { (s.instance_variable_get(:@jobs) || []).dup.each(&:call).tap { s.instance_variable_set(:@jobs, []) } }
    40.times { |i| s.decide_request(path: '/.env', client_ip: "45.4.#{i}.1", host: 'app.example.com') }
    run.call
    assert_operator srv.events.count { |e| e['kind'] == 'decoy_hit' }, :<=, 15, 'the flood is cut where the reserve begins'
    assert_operator srv.events.count { |e| e['kind'] == 'decoy_hit' }, :>=, 10
    tok = s.mint_canary('198.51.100.1', 'env')
    d = s.decide_request(path: '/api', client_ip: '45.5.0.1', headers: { 'authorization' => "Bearer #{tok}" })
    assert_equal 403, d&.status
    run.call
    assert srv.events.any? { |e| e['kind'] == 'canary_trip' }, srv.events.map { |e| e['kind'] }.tally.inspect
    # Control: nothing else draws on the reserve (a second flood still finds it empty of decoy reports only).
    s.decide_request(path: '/.env', client_ip: '45.6.0.1', host: 'app.example.com')
    before = srv.events.size
    run.call
    assert_equal before, srv.events.size
  end

  def test_the_path_in_an_event_and_in_the_recent_list_holds_no_control_character
    events = []
    s = shield(on_event: ->(e) { events << e })
    tok = s.mint_canary('198.51.100.1', 'env')
    ["/#{tok}\r\nforged: line", "/#{tok}\x00x", "/#{tok}\e[2Jx", "/#{tok}\x7f"].each_with_index do |path, i|
      s.decide_request(path: path, client_ip: "203.0.113.#{120 + i}")
    end
    shown = s.stats[:recent].map { |r| r[:path] } + events.map { |e| e[:path] }
    refute_empty shown
    assert_operator events.size, :>=, 4
    shown.each { |p| refute_match(/[\x00-\x1f\x7f]/n, p.to_s.b, p.inspect) }
    assert(s.stats[:recent].any? { |r| r[:path].to_s.include?('?') }, 'each control character became a question mark')
    # The paths an observing engine lists as would-be blocks as well.
    o = shield(mode: 'observe')
    otok = o.mint_canary('198.51.100.1', 'env')
    o.decide_request(path: "/#{otok}\r\nx", client_ip: '203.0.113.150')
    refute_empty o.stats[:observe][:top_paths]
    o.stats[:observe][:top_paths].each { |t| refute_match(/[\x00-\x1f\x7f]/n, t[:path].to_s.b) }
    # Control: an ordinary path is shown as it is.
    s.decide_request(path: "/#{tok}.bak", client_ip: '203.0.113.140')
    assert_equal "/#{tok}.bak", s.stats[:recent].last[:path]
  end

  # ---- a client that holds more than a /64, a declared proxy, entries that 6.4.1 wrote ------------------------------------

  # An address of the /64 `fourth` (the 4th group, a number) in the /48 2001:db8:`third`::/48.
  def v6(third, fourth, host = 1)
    "2001:db8:#{third}:#{fourth.to_s(16)}::#{host.to_s(16)}"
  end

  # 9 decoy hits from 9 different /64s of the /56 `third`:2xx: the 9th quarantines the /56.
  def take_a_56(s, third)
    (0..8).each { |i| assert_equal 200, hit(s, '/.env', v6(third, 0x200 + i)), "decoy hit #{i}" }
  end

  def wide_logs(events, code = 'quarantine_widened')
    events.select { |e| e[:type] == 'log' && e[:code] == code }
  end

  NO_WIDE = { '56' => 0, '48' => 0 }.freeze

  def test_nine_64s_of_one_56_quarantine_the_whole_56_and_the_rest_of_the_48_is_left_alone
    events = []
    s = shield(on_event: ->(e) { events << e })
    (0..7).each { |i| assert_equal 200, hit(s, '/.env', v6(1, 0x200 + i)) }
    (0..7).each { |i| assert_equal 403, hit(s, '/', v6(1, 0x200 + i, 9)), "each /64 that took a decoy is refused: #{i}" }
    assert_equal 'pass', hit(s, '/', v6(1, 0x2ff)), 'control: 8 /64s are quarantined as /64s, the rest of their /56 is not'
    assert_equal NO_WIDE, s.stats[:quarantine_wide]
    assert_empty wide_logs(events)
    assert_equal 200, hit(s, '/.env', v6(1, 0x208)), 'the 9th /64 takes a decoy and is answered with it'
    assert_equal({ '56' => 1, '48' => 0 }, s.stats[:quarantine_wide])
    [v6(1, 0x2ff), v6(1, 0x20a, 0xabcd), v6(1, 0x280, 5), '2001:db8:1:2aa:1:2:3:4', '2001:DB8:1:2FF:ffff:ffff:ffff:ffff'].each do |ip|
      assert_equal 403, hit(s, '/', ip), ip
      assert_equal true, s.blocked(ip: ip), ip
    end
    assert_equal 'pass', hit(s, '/', v6(1, 0x300)), 'a /64 of another /56 of the same /48 passes'
    assert_equal 'pass', hit(s, '/', v6(1, 0x1ff)), 'so does the /56 below'
    assert_equal 'pass', hit(s, '/', v6(2, 0x200)), 'and another /48'
    assert_equal false, s.blocked(ip: v6(1, 0x300))
    logs = wide_logs(events)
    assert_equal 1, logs.size, 'said once'
    assert_equal 'warn', logs[0][:level]
    assert_match(/\/56/, logs[0][:message])
    refute_match(/2001|db8|\h:\h/, logs[0][:message], 'the line holds no address')
    # The report of the quarantine names the one client, as before.
    seen = []
    t = shield(on_event: ->(e) { seen << e if e[:type] == 'quarantine' })
    (0..8).each { |i| hit(t, '/.env', v6(1, 0x200 + i)) }
    assert_equal 9, seen.size
    assert_equal v6(1, 0x208), seen.last[:ip]
    assert_equal %i[type ip path rule].sort, seen.last.keys.sort, 'no field was added to the event'
  end

  def test_the_65th_64_of_one_48_quarantines_the_whole_48_when_no_56_holds_more_than_8
    events = []
    s = shield(quarantine_widen: '48', on_event: ->(e) { events << e })
    (0..7).each { |j| (1..8).each { |k| assert_equal 200, hit(s, '/.env', v6(5, (j * 0x100) + k)) } }
    assert_equal NO_WIDE, s.stats[:quarantine_wide]
    assert_equal 64, s.instance_variable_get(:@q_sub)['2001:db8:5::/48']
    assert_equal 'pass', hit(s, '/', v6(5, 0x1ff)), 'control: 64 /64s are quarantined, nothing wider'
    assert_equal 'pass', hit(s, '/', v6(5, 0x900))
    assert_equal 200, hit(s, '/.env', v6(5, 0x901)), 'the next fresh /64 takes a decoy'
    assert_equal({ '56' => 0, '48' => 1 }, s.stats[:quarantine_wide])
    ['2001:db8:5:ffff:1:2:3:4', v6(5, 0x1ff), v6(5, 0x900), v6(5, 0xa00), '2001:db8:5::7'].each { |ip| assert_equal 403, hit(s, '/', ip), ip }
    assert_equal 'pass', hit(s, '/', v6(6, 0x1)), 'an address of another /48 passes'
    assert_equal 'pass', hit(s, '/', '2001:db9:5:1::1')
    assert_equal 1, wide_logs(events).size
    assert_match(%r{/48}, wide_logs(events)[0][:message])
    # One /56 adds at most 8 to the count of its /48 (it is quarantined as a whole from the 9th /64 on).
    t = shield(quarantine_widen: '48')
    (0..40).each { |i| hit(t, '/.env', v6(7, 0x200 + i)) }
    assert_equal 8, t.instance_variable_get(:@q_sub)['2001:db8:7::/48']
    assert_equal 8, t.instance_variable_get(:@q_sub)['2001:db8:7:200::/56']
    assert_equal({ '56' => 1, '48' => 0 }, t.stats[:quarantine_wide])
  end

  def test_a_widened_quarantine_is_said_once_a_minute_at_most
    now = 4_000_000.0
    events = []
    s = shield(clock: -> { now }, on_event: ->(e) { events << e })
    take_a_56(s, 1)
    take_a_56(s, 2)
    now += 59_000
    take_a_56(s, 3)
    assert_equal 1, wide_logs(events).size, 'three /56s within a minute: said once'
    now += 2_000
    take_a_56(s, 4)
    assert_equal 2, wide_logs(events).size, 'and again after a minute'
    assert_equal 4, s.stats[:quarantine_wide]['56']
    assert_equal 1, s.stats[:warnings].count('quarantine_widened')
  end

  def test_the_count_of_a_56_and_a_48_is_of_live_quarantines_only
    now = 3_000_000.0
    s = shield(clock: -> { now })
    (0..7).each { |i| hit(s, '/.env', v6(1, 0x200 + i)) }
    now += 1_900_000 # the 8 have run out
    assert_equal 200, hit(s, '/.env', v6(1, 0x208))
    assert_equal NO_WIDE, s.stats[:quarantine_wide], 'the 8 that ran out do not count: the 9th is quarantined by itself'
    assert_equal true, s.blocked(ip: v6(1, 0x208, 2))
    assert_equal false, s.blocked(ip: v6(1, 0x2ff)), 'and its /56 is not'
    assert_equal 1, s.instance_variable_get(:@q_sub)['2001:db8:1:200::/56']
    # Control: with the 8 still live the 9th widens.
    t = shield(clock: -> { now })
    (0..7).each { |i| hit(t, '/.env', v6(1, 0x200 + i)) }
    now += 600_000
    hit(t, '/.env', v6(1, 0x208))
    assert_equal({ '56' => 1, '48' => 0 }, t.stats[:quarantine_wide])
  end

  def test_one_decoy_hit_from_each_of_65_56s_of_one_48_leaves_the_rest_of_it_alone_unless_widen_is_48
    run = lambda do |**opts|
      s = shield(**opts)
      (0...65).each { |r| assert_equal 200, hit(s, '/.env', v6(7, (r * 0x100) + 1)) }
      s
    end
    [{}, { quarantine_widen: '56' }].each do |opts|
      s = run.call(**opts)
      assert_equal 'pass', hit(s, '/', v6(7, 0xc809, 5)), 'an address of the /48 that took no decoy passes'
      assert_equal 403, hit(s, '/', v6(7, 0x301, 7)), 'a /64 that did is refused'
      assert_equal({ '56' => 0, '48' => 0 }, s.stats[:quarantine_wide])
    end
    w = run.call(quarantine_widen: '48')
    assert_equal 403, hit(w, '/', v6(7, 0xc809, 5)), 'with 48 the whole /48 is refused'
    assert_equal({ '56' => 0, '48' => 1 }, w.stats[:quarantine_wide])
  end

  def test_by_default_the_widening_stops_at_the_56_and_off_never_goes_beyond_the_64
    assert_equal '56', shield.instance_variable_get(:@widen)
    o = shield
    take_a_56(o, 1)
    assert_equal 403, hit(o, '/', v6(1, 0x2ff))
    assert_equal({ '56' => 1, '48' => 0 }, o.stats[:quarantine_wide])
    t = shield(quarantine_widen: '56')
    (0..7).each { |j| (1..8).each { |k| hit(t, '/.env', v6(5, (j * 0x100) + k)) } }
    assert_equal 200, hit(t, '/.env', v6(5, 0x901))
    assert_equal false, t.blocked(ip: v6(5, 0x901)), 'the 65th /64 of a /48 is not quarantined'
    assert_equal 'pass', hit(t, '/', v6(5, 0xa00))
    assert_equal NO_WIDE, t.stats[:quarantine_wide]
    f = shield(quarantine_widen: 'off')
    take_a_56(f, 1)
    assert_equal true, f.blocked(ip: v6(1, 0x208, 2)), 'the 9th /64 is quarantined as a /64'
    assert_equal 'pass', hit(f, '/', v6(1, 0x2ff)), 'its /56 is not'
    assert_equal NO_WIDE, f.stats[:quarantine_wide]
    refute f.instance_variable_get(:@q_sub).key?('2001:db8:1:200::/56'), 'nothing is counted for a /56 that is never quarantined'
    (1..70).each { |i| hit(f, '/.env', v6(7, i)) }
    assert_equal true, f.blocked(ip: v6(7, 0x40, 5))
    assert_equal false, f.blocked(ip: v6(7, 0x41, 5)), 'the 65th /64 of a /48 is not quarantined'
    # The setting is read from the environment, an option wins, and a value that is none of the three is the default.
    begin
      ENV['REDME_SHIELD_QUARANTINE_WIDEN'] = 'OFF'
      e = shield
      take_a_56(e, 1)
      assert_equal 'pass', hit(e, '/', v6(1, 0x2ff))
      w = shield(quarantine_widen: '48')
      take_a_56(w, 1)
      assert_equal 403, hit(w, '/', v6(1, 0x2ff))
      ENV['REDME_SHIELD_QUARANTINE_WIDEN'] = '56'
      m = shield(quarantine_widen: 48)
      take_a_56(m, 1)
      assert_equal 403, hit(m, '/', v6(1, 0x2ff)), 'a number is read as its text'
      ENV['REDME_SHIELD_QUARANTINE_WIDEN'] = 'sideways'
      events = []
      u = shield(on_event: ->(ev) { events << ev })
      take_a_56(u, 1)
      assert_equal 403, hit(u, '/', v6(1, 0x2ff)), 'the default'
      assert_equal 1, wide_logs(events, 'bad_quarantine_widen').size
      assert_includes u.stats[:warnings], 'bad_quarantine_widen'
      ENV.delete('REDME_SHIELD_QUARANTINE_WIDEN')
      events = []
      shield(on_event: ->(ev) { events << ev }, quarantine_widen: 'wide')
      assert_equal 1, wide_logs(events, 'bad_quarantine_widen').size
      events = []
      shield(on_event: ->(ev) { events << ev }, quarantine_widen: "\xff\xfe".dup.force_encoding('UTF-8'))
      assert_equal 1, wide_logs(events, 'bad_quarantine_widen').size, 'a value that is no text does not stop the engine from starting'
      events = []
      shield(on_event: ->(ev) { events << ev })
      shield(on_event: ->(ev) { events << ev }, quarantine_widen: '56')
      assert_empty wide_logs(events, 'bad_quarantine_widen'), 'control: the three values and nothing at all are no mistake'
    ensure
      ENV.delete('REDME_SHIELD_QUARANTINE_WIDEN')
    end
  end

  def test_a_wide_entry_runs_out_after_its_ttl_a_decoy_hit_from_inside_renews_it_and_nothing_else_does
    now = 9_000_000.0
    s = shield(clock: -> { now })
    take_a_56(s, 1)
    assert_equal 403, hit(s, '/', v6(1, 0x2f0))
    now += 1_000_000
    assert_equal 403, hit(s, '/', v6(1, 0x2f0)), 'a request that is refused does not extend it'
    assert_equal 403, hit(s, '/', v6(1, 0x2f1))
    now += 900_000 # 1.9 million ms after the quarantine began, the ttl is 1.8 million
    assert_equal 'pass', hit(s, '/', v6(1, 0x2f0)), 'it has run out'
    assert_equal false, s.blocked(ip: v6(1, 0x2f1))
    assert_equal NO_WIDE, s.stats[:quarantine_wide]
    # A decoy hit from inside a live entry renews it: it is not fresh, and its time runs from this moment.
    take_a_56(s, 2)
    now += 1_000_000
    assert_equal false, s.quarantine_ip(v6(2, 0x2f0)), 'inside a live /56: not a new quarantine'
    now += 1_000_000 # 2.0 million after it began: past the first end, inside the renewed time
    assert_equal 403, hit(s, '/', v6(2, 0x2e0))
    now += 900_000
    assert_equal 'pass', hit(s, '/', v6(2, 0x2e0)), 'and it ends 1.8 million after the renewal'
    # The same through a decoy request, where the engine does not refuse (observe mode).
    o = shield(mode: 'observe', clock: -> { now })
    take_a_56(o, 3)
    now += 1_000_000
    assert_equal 200, hit(o, '/.env', v6(3, 0x2f0)), 'inside the entry the decoy is answered'
    now += 1_000_000
    assert_equal true, o.blocked(ip: v6(3, 0x2e0)) || o.instance_variable_get(:@quarantine_wide).any? { |_k, exp| exp > o.now_ms }, 'the decoy hit renewed it'
    wide = o.instance_variable_get(:@quarantine_wide)
    assert_equal 1, wide.size
    assert_operator wide.values.first - now, :>, 700_000
  end

  def test_an_allow_listed_address_a_known_crawler_and_a_protected_request_pass_inside_a_wide_entry
    allowed = v6(1, 0x2f0, 0x77)
    s = shield(allow_ips: [allowed], is_protected: ->(req) { req.is_a?(Hash) && req[:protected] == true })
    take_a_56(s, 1)
    assert_equal 403, hit(s, '/', v6(1, 0x2f0, 0x78)), 'control: the next address of the same /64 is refused'
    assert_equal 'pass', hit(s, '/', allowed)
    assert_equal false, s.blocked(ip: allowed)
    assert_nil s.decide_request(path: '/', client_ip: v6(1, 0x2f1), req: { protected: true }), 'a protected request passes'
    assert_equal 403, s.decide_request(path: '/', client_ip: v6(1, 0x2f1), req: {})&.status, 'control: the same address, not protected'
    # The allow-listed address does not renew the entry either, nor start one.
    assert_equal false, s.quarantine_ip(allowed)
    c = shield
    # 2001:4860:4801::/56 holds Google's crawler addresses (2001:4860:4801:2::/64 among them) and others.
    (3..11).each { |g| assert_equal 200, hit(c, '/.env', "2001:4860:4801:#{g.to_s(16)}::1"), g.to_s }
    assert_equal({ '56' => 1, '48' => 0 }, c.stats[:quarantine_wide])
    assert_equal 403, hit(c, '/', '2001:4860:4801:1::1'), 'an ordinary address of that /56 is refused'
    assert_equal 'pass', hit(c, '/', '2001:4860:4801:2::1'), 'a known crawler inside it passes'
    assert_equal false, c.blocked(ip: '2001:4860:4801:2::1')
    assert_equal 'pass', hit(c, '/.env', '2001:4860:4801:2::5').then { |x| x == 200 ? 'pass' : x }, 'and is not quarantined for a decoy path either'
    assert_equal false, c.quarantine_ip('2001:4860:4801:2::1')
  end

  def test_requests_that_do_not_quarantine_never_move_the_counters_of_a_56_or_a_48
    browser = { 'sec-fetch-site' => 'cross-site' }
    s = shield
    # 200 /64s of one /48, each in a /56 of its own, then 200 in one /56: a browser asked for a decoy.
    200.times { |i| assert_equal 200, hit(s, '/.env', v6(3, (i * 0x100) + 1), browser) }
    200.times { |i| assert_equal 200, hit(s, '/.env', v6(4, 0x100 + i), browser) }
    assert_equal({}, s.instance_variable_get(:@q_sub))
    assert_empty s.instance_variable_get(:@quarantine)
    assert_equal NO_WIDE, s.stats[:quarantine_wide]
    assert_equal 400, s.stats[:decoy_browser]
    assert_equal 'pass', hit(s, '/', v6(3, 0x2ff))
    assert_equal 'pass', hit(s, '/', v6(4, 0x1ff))
    assert_equal false, s.blocked(ip: v6(4, 0x100))
    # Control: the same decoy from a tool quarantines that /64 and nothing wider, and moves each count by one.
    assert_equal 200, hit(s, '/.env', v6(3, 0xfff0))
    assert_equal true, s.blocked(ip: v6(3, 0xfff0, 2))
    assert_equal 'pass', hit(s, '/', v6(3, 0xfff1))
    assert_equal({ '2001:db8:3:ff00::/56' => 1, '2001:db8:3::/48' => 1 }, s.instance_variable_get(:@q_sub))
    # A burst of missing paths that a browser asked for, under `burst: quarantine`.
    b = shield(burst: 'quarantine', burst_threshold: 10)
    mw = RedmeShield::Middleware.new(APP404, shield: b)
    200.times { |i| 10.times { |n| mw.call(env_for("/m#{n}", v6(8, (i * 0x100) + 1), 'HTTP_SEC_FETCH_SITE' => 'cross-site')) } }
    assert_equal({}, b.instance_variable_get(:@q_sub))
    assert_equal NO_WIDE, b.stats[:quarantine_wide]
    assert_equal false, b.blocked(ip: v6(8, 1))
    10.times { |n| mw.call(env_for("/m#{n}", v6(8, 0xfff0))) }
    assert_equal true, b.blocked(ip: v6(8, 0xfff0, 3)), 'control: the same without browser headers'
    assert_equal({ '2001:db8:8:ff00::/56' => 1, '2001:db8:8::/48' => 1 }, b.instance_variable_get(:@q_sub))
    # An allow-listed address and a known crawler quarantine nobody and count for nothing.
    a = shield(allow_ips: [v6(9, 0x200)])
    30.times { assert_equal 'pass', hit(a, '/.env', v6(9, 0x200)) }
    [2, 0xc, 0xf, *(0x10..0x1f)].each { |g| a.decide_request(path: '/.env', client_ip: "2001:4860:4801:#{g.to_s(16)}::1") } # Google's crawler ranges
    assert_equal({}, a.instance_variable_get(:@q_sub))
    assert_equal NO_WIDE, a.stats[:quarantine_wide]
  end

  def test_a_scoped_quarantine_is_never_widened
    s = shield
    (0..19).each { |i| assert_equal true, s.quarantine_ip(v6(1, 0x200 + i), 600_000, '198.51.100.9'), i.to_s }
    assert_equal 20, s.stats[:quarantine][:scoped]
    assert_equal NO_WIDE, s.stats[:quarantine_wide]
    assert_equal({}, s.instance_variable_get(:@q_sub))
    scoped = ->(ip, claim) { s.decide_request(path: '/', client_ip: ip, client_scope: claim)&.status || 'pass' }
    assert_equal 403, scoped.call(v6(1, 0x205, 5), '198.51.100.9') # (the scope names the peer's /64)
    assert_equal 'pass', scoped.call(v6(1, 0x205, 5), '198.51.100.8'), 'control: another client behind the same address'
    assert_equal 'pass', scoped.call(v6(1, 0x2ff), '198.51.100.9'), 'control: another /64 of the /56'
    assert_equal 'pass', hit(s, '/', v6(1, 0x205, 5)), 'the address alone is not quarantined'
  end

  def test_lifting_one_address_inside_a_wide_entry_lifts_it
    s = shield(quarantine_widen: '48')
    take_a_56(s, 1)
    assert_equal 403, hit(s, '/', v6(1, 0x2f0))
    s.unquarantine(v6(1, 0x2aa, 0x99))
    assert_equal({ '56' => 0, '48' => 0 }, s.stats[:quarantine_wide])
    assert_equal 'pass', hit(s, '/', v6(1, 0x2f0))
    assert_equal 'pass', hit(s, '/', v6(1, 0x2ab))
    assert_equal 403, hit(s, '/', v6(1, 0x200, 5)), 'the /64s that were quarantined by themselves are not lifted with it'
    # The same for a /48.
    t = shield(quarantine_widen: '48')
    (0..7).each { |j| (1..8).each { |k| hit(t, '/.env', v6(5, (j * 0x100) + k)) } }
    hit(t, '/.env', v6(5, 0x901))
    assert_equal 403, hit(t, '/', '2001:db8:5:ffff::1')
    t.unquarantine('2001:db8:5:ffff::1')
    assert_equal NO_WIDE, t.stats[:quarantine_wide]
    assert_equal 'pass', hit(t, '/', '2001:db8:5:ffff::2')
    assert_equal 'pass', hit(t, '/', v6(5, 0xa00))
    # Control: lifting an address of another /48 changes nothing.
    u = shield(quarantine_widen: '48')
    take_a_56(u, 1)
    u.unquarantine(v6(2, 0x2f0))
    assert_equal({ '56' => 1, '48' => 0 }, u.stats[:quarantine_wide])
    assert_equal 403, hit(u, '/', v6(1, 0x2f0))
  end

  def test_escalation_strikes_stay_keyed_by_the_64
    s = shield(quarantine_escalate: true)
    s.quarantine_ip(v6(1, 0x200, 1))
    s.quarantine_ip(v6(1, 0x200, 2))
    s.quarantine_ip(v6(1, 0x201, 1))
    strikes = s.instance_variable_get(:@strikes)
    assert_equal({ '2001:db8:1:200::/64' => 2, '2001:db8:1:201::/64' => 1 }, strikes)
    (2..9).each { |i| s.quarantine_ip(v6(1, 0x200 + i, 1)) }
    s.quarantine_ip(v6(1, 0x2f0, 1))
    assert_equal({ '56' => 1, '48' => 0 }, s.stats[:quarantine_wide])
    assert strikes.keys.all? { |k| k.end_with?('/64') }, strikes.keys.inspect
    assert_equal 1, strikes['2001:db8:1:2f0::/64'], 'the strike of an address inside a wide entry is the one of its /64'
  end

  def test_what_looks_up_a_wide_entry_is_done_only_while_there_is_one
    calls = 0
    orig = RedmeShield::Net.method(:quarantine_wider)
    RedmeShield::Net.define_singleton_method(:quarantine_wider) { |key| calls += 1; orig.call(key) }
    begin
      s = shield
      50.times { |i| hit(s, '/', v6(1, i + 1)) }
      assert_equal 0, calls, 'an empty table'
      (0..3).each { |i| hit(s, '/.env', v6(1, 0x200 + i)) }
      calls = 0
      50.times { |i| hit(s, '/', v6(2, i + 1)) }
      hit(s, '/', v6(1, 0x2f0))
      hit(s, '/', '203.0.113.5')
      assert_equal 0, calls, 'quarantines of /64s only: nothing wider is looked for'
      (4..8).each { |i| hit(s, '/.env', v6(1, 0x200 + i)) }
      calls = 0
      hit(s, '/', '203.0.113.5')
      assert_equal 0, calls, 'an IPv4 client never costs one'
      assert_equal 403, hit(s, '/', v6(1, 0x2f0))
      assert_operator calls, :>, 0, 'control: while a wide entry exists it is looked for'
      # With widening off nothing is ever looked for.
      calls = 0
      f = shield(quarantine_widen: 'off')
      (0..9).each { |i| hit(f, '/.env', v6(1, 0x200 + i)) }
      hit(f, '/', v6(1, 0x2f0))
      assert_equal 0, calls
    ensure
      RedmeShield::Net.define_singleton_method(:quarantine_wider, orig)
    end
  end

  def test_a_wide_entry_is_shared_between_workers_through_state_dir_and_lifting_it_removes_the_file
    Dir.mktmpdir('rms-wide') do |dir|
      q = File.join(dir, 'q')
      a = shield(quarantine_widen: '48', state_dir: dir)
      early = shield(quarantine_widen: '48', state_dir: dir)
      assert_equal 'pass', hit(early, '/', v6(1, 0x2f0))
      (0..7).each { |i| a.quarantine_ip(v6(1, 0x200 + i)) }
      c = shield(quarantine_widen: '48', state_dir: dir)
      calls = 0
      orig = RedmeShield::Net.method(:quarantine_wider)
      RedmeShield::Net.define_singleton_method(:quarantine_wider) { |key| calls += 1; orig.call(key) }
      begin
        assert_equal 'pass', hit(c, '/', v6(1, 0x2f0)), 'control: 8 /64s are quarantined, the /56 is not'
        assert_equal 0, calls, 'no network wider than a /64 was looked for: the folder holds none'
        refute File.exist?(File.join(q, 'wide'))
      ensure
        RedmeShield::Net.define_singleton_method(:quarantine_wider, orig)
      end
      assert_equal 200, hit(a, '/.env', v6(1, 0x208)), 'the 9th /64 takes a decoy'
      assert_equal 10, Dir.children(q).size, '8 /64s, the /56 and the note that one exists'
      assert File.exist?(File.join(q, 'wide'))
      assert_equal 0o600, File.stat(File.join(q, 'wide')).mode & 0o777
      b = shield(quarantine_widen: '48', state_dir: dir)
      assert_equal 403, hit(b, '/', v6(1, 0x2f0)), 'a worker that has not seen it takes it from the folder'
      assert_equal 403, hit(b, '/', v6(1, 0x2f1, 5))
      assert_equal 'pass', hit(b, '/', v6(1, 0x300)), 'control: another /56'
      assert_equal 'pass', hit(b, '/', v6(2, 0x2f0)), 'control: another /48'
      assert_equal({ '56' => 1, '48' => 0 }, b.stats[:quarantine_wide])
      sleep 1.1 # a worker looks at the folder for a note of a wide entry once a second
      assert_equal 403, hit(early, '/', v6(1, 0x2f0))
      # Lifting it removes its file; a worker that took it drops it within a second.
      ss = RedmeShield::SharedState.new(dir)
      assert File.exist?(ss.path('2001:db8:1:200::/56'))
      a.unquarantine(v6(1, 0x2f0))
      refute File.exist?(ss.path('2001:db8:1:200::/56'))
      assert_equal 'pass', hit(shield(quarantine_widen: '48', state_dir: dir), '/', v6(1, 0x2f0))
      sleep 1.1
      assert_equal 'pass', hit(b, '/', v6(1, 0x2f0))
      # A /48 is shared the same way.
      Dir.mktmpdir('rms-wide48') do |dir2|
        x = shield(quarantine_widen: '48', state_dir: dir2)
        (0..7).each { |j| (1..8).each { |k| x.quarantine_ip(v6(5, (j * 0x100) + k)) } }
        x.quarantine_ip(v6(5, 0x901))
        y = shield(quarantine_widen: '48', state_dir: dir2)
        assert_equal 403, hit(y, '/', '2001:db8:5:ffff::1')
        assert_equal 'pass', hit(y, '/', '2001:db8:6:ffff::1')
      end
    end
  end

  def test_the_note_of_a_wide_entry_ends_with_the_longest_quarantine_and_only_a_file_of_this_user_counts
    Dir.mktmpdir('rms-mark') do |dir|
      ss = RedmeShield::SharedState.new(dir)
      ss.put('2001:db8:1:2::/64', 600_000)
      refute ss.wide_marked?, 'a /64 entry says nothing about a wider network'
      ss.put_wide('2001:db8:1:200::/56', 600_000)
      assert ss.wide_marked?
      assert_in_delta RedmeShield::MAX_QUARANTINE_MS / 1000.0, File.mtime(File.join(dir, 'q', 'wide')) - Time.now, 5
      fresh = RedmeShield::SharedState.new(dir)
      assert fresh.wide_marked?
      File.utime(Time.now - 10, Time.now - 10, File.join(dir, 'q', 'wide'))
      refute RedmeShield::SharedState.new(dir).wide_marked?, 'an old note says nothing'
      ss.sweep
      refute File.exist?(File.join(dir, 'q', 'wide')), 'it is swept like any entry that has run out'
    end
  end

  def test_doctor_names_the_quarantine_widen_setting_only_when_it_is_not_the_default
    Dir.mktmpdir('rms-widen') do |dir|
      File.write(File.join(dir, 'config.ru'), "run ->(e) { [200, {}, []] }\n")
      run = lambda do |value|
        File.write(File.join(dir, '.env'), "REDME_SHIELD_SEED=#{'e' * 64}\n#{value ? "REDME_SHIELD_QUARANTINE_WIDEN=#{value}\n" : ''}")
        File.chmod(0o600, File.join(dir, '.env'))
        out = StringIO.new
        rc = RedmeShield::CLI.new(out: out, transport: ->(*) { { status: 0, headers: {}, body: '', error: 'network' } }, sleeper: ->(_s) {}).run(%w[doctor --offline], dir)
        [rc, out.string]
      end
      [nil, '56', ' 56 '].each do |v|
        rc, text = run.call(v)
        assert_equal 0, rc, text
        refute_includes text, 'QUARANTINE_WIDEN', v.inspect
      end
      rc, text = run.call('48')
      assert_equal 0, rc, text
      assert_match(/REDME_SHIELD_QUARANTINE_WIDEN=48: .*the whole \/48 is quarantined/, text)
      rc, text = run.call('off')
      assert_equal 0, rc, text
      assert_match(/REDME_SHIELD_QUARANTINE_WIDEN=off: .*on its own/, text)
      rc, text = run.call('sideways')
      assert_equal 0, rc, text
      assert_match(/QUARANTINE_WIDEN=sideways is not one of 48, 56 or off; the default \(56\) is used/, text)
    end
  end

  # ---- a client that resolves to one of the declared proxies ----------------------------------------------------------

  def test_a_client_that_resolves_to_a_declared_proxy_is_never_quarantined
    events = []
    opts = { trust_proxy: true, client_ip_header: 'x-forwarded-for', trusted_proxies: ['private', '203.0.113.0/24', '2001:db8:aaaa::/48', '192.0.2.77'] }
    s = shield(on_event: ->(e) { events << e }, **opts)
    mw = RedmeShield::Middleware.new(APP, shield: s)
    env = ->(path, xff) { env_for(path, '10.0.0.5', 'HTTP_X_FORWARDED_FOR' => xff) }
    assert_equal ['203.0.113.7', ''], s.resolve_client('10.0.0.5', { 'x-forwarded-for' => '203.0.113.7, 203.0.113.8' }), 'the header names only proxies: the proxy stands for the client'
    assert_equal 200, mw.call(env.call('/.env', '203.0.113.7, 203.0.113.8'))[0], 'the decoy is answered as before'
    assert_equal 1, s.stats[:deceived]
    assert_equal 200, mw.call(env.call('/', '203.0.113.7, 203.0.113.8'))[0], 'and nothing that proxy forwards is refused'
    assert_equal false, s.blocked(ip: '203.0.113.7')
    assert_equal 0, s.stats[:quarantine][:ips]
    assert_equal 1, wide_logs(events, 'proxy_not_quarantined').size
    assert_equal 'warn', wide_logs(events, 'proxy_not_quarantined')[0][:level]
    assert_match(/declared in trusted_proxies/, wide_logs(events, 'proxy_not_quarantined')[0][:message])
    mw.call(env.call('/.env', '203.0.113.9, 203.0.113.8'))
    assert_equal 1, wide_logs(events, 'proxy_not_quarantined').size, 'said once'
    # A canary replayed through such a proxy refuses the request and quarantines nobody.
    tok = s.mint_canary('198.51.100.1', 'env')
    assert_equal 403, mw.call(env.call('/api', '203.0.113.7, 203.0.113.8').merge('HTTP_AUTHORIZATION' => "Bearer #{tok}"))[0]
    assert_equal false, s.blocked(ip: '203.0.113.7')
    # A range of IPv6 and a single declared address are proxies too.
    assert_equal false, s.quarantine_ip('2001:db8:aaaa:1::5')
    assert_equal false, s.quarantine_ip('192.0.2.77')
    assert_equal 0, s.stats[:quarantine][:ips]
    # Control: a client outside the ranges is quarantined as it was, also behind the same proxy.
    assert_equal 200, mw.call(env.call('/.env', '198.51.100.9, 203.0.113.7'))[0]
    assert_equal 403, mw.call(env.call('/', '198.51.100.9, 203.0.113.7'))[0]
    assert_equal true, s.quarantine_ip('2001:db8:bbbb:1::5')
    assert_equal true, s.quarantine_ip('192.0.2.78')
    # A scoped quarantine of a proxy address is a quarantine of one forwarded client: it stays.
    assert_equal true, s.quarantine_ip('203.0.113.7', 600_000, '198.51.100.55')
    assert_equal 'pass', s.decide_request(path: '/', client_ip: '203.0.113.7', client_scope: '198.51.100.56')&.status || 'pass'
    assert_equal 403, s.decide_request(path: '/', client_ip: '203.0.113.7', client_scope: '198.51.100.55')&.status
    assert_equal false, s.blocked(ip: '203.0.113.7')
    # Without declared ranges nothing changes: such an address is quarantined, and so is one behind the keyword alone.
    plain = shield(trust_proxy: true, client_ip_header: 'x-forwarded-for')
    assert_equal true, plain.quarantine_ip('203.0.113.7')
    kw = shield(trusted_proxies: ['private'])
    assert_equal true, kw.quarantine_ip('203.0.113.7')
    assert_equal false, kw.quarantine_ip('10.1.2.3'), 'what the keyword covers is protected already'
    assert_empty wide_logs([], 'proxy_not_quarantined')
    # Escalation counts a strike only for a quarantine that is made.
    e = shield(quarantine_escalate: true, trusted_proxies: ['203.0.113.0/24'])
    e.quarantine_ip('203.0.113.7')
    assert_equal({}, e.instance_variable_get(:@strikes))
  end

  # ---- entries that 6.4.1 workers wrote while a server is updated -----------------------------------------------------

  # What 6.4.1 wrote for `key` (the exact address, or the exact address and the forwarded client joined by `|`): an
  # empty file named by the first 40 characters of the SHA-256 of the key, ending `secs` from now.
  def old_entry(dir, key, secs = 600)
    q = File.join(dir, 'q')
    FileUtils.mkdir_p(q, mode: 0o700)
    f = File.join(q, Digest::SHA256.hexdigest(key)[0, 40])
    File.write(f, '')
    File.chmod(0o600, f)
    File.utime(Time.now + secs, Time.now + secs, f)
    f
  end

  def test_an_entry_that_a_6_4_1_worker_wrote_for_an_ipv6_address_or_for_a_pair_refuses_that_client
    Dir.mktmpdir('rms-old') do |dir|
      old_entry(dir, '2001:db8:5:5::1')
      old_entry(dir, '203.0.113.10|198.51.100.9')
      old_entry(dir, '2001:db8:5:5::2|198.51.100.9')
      s = shield(state_dir: dir)
      pair = ->(ip, claim) { s.decide_request(path: '/', client_ip: ip, client_scope: claim)&.status || 'pass' }
      assert_equal 403, hit(s, '/', '2001:db8:5:5::1')
      assert_equal true, s.blocked(ip: '2001:db8:5:5::1')
      assert_equal 'pass', hit(s, '/', '2001:db8:5:5::3'), 'control: another address (6.4.1 named the exact address)'
      assert_equal 'pass', hit(s, '/', '2001:db8:5:6::1'), 'control: another /64'
      assert_equal false, s.blocked(ip: '2001:db8:5:6::1')
      assert_equal 403, pair.call('203.0.113.10', '198.51.100.9')
      assert_equal true, s.blocked(ip: '203.0.113.10', scope: '198.51.100.9')
      assert_equal 'pass', pair.call('203.0.113.10', '198.51.100.8'), 'control: another client behind the same address'
      assert_equal 'pass', pair.call('203.0.113.11', '198.51.100.9'), 'control: the same client behind another address'
      assert_equal 'pass', hit(s, '/', '203.0.113.10'), 'the address alone was not quarantined'
      assert_equal 403, pair.call('2001:db8:5:5::2', '198.51.100.9')
      assert_equal 'pass', pair.call('2001:db8:5:5::3', '198.51.100.9')
      # A worker of this version takes it into its table like any entry of the folder: by the name it had.
      assert_equal 1, s.stats[:quarantine][:ips]
      assert_equal 2, s.stats[:quarantine][:scoped]
      assert_equal({}, s.instance_variable_get(:@q_sub), 'it is no /64 of a /48: nothing is counted')
    end
  end

  def test_an_entry_of_an_old_worker_is_held_while_its_file_is_there_and_dropped_when_it_is_gone
    Dir.mktmpdir('rms-old-hold') do |dir|
      f = old_entry(dir, '2001:db8:5:5::1')
      g = old_entry(dir, '203.0.113.10|198.51.100.9')
      now = 1_000_000.0
      s = shield(state_dir: dir, clock: -> { now })
      pair = -> { s.decide_request(path: '/', client_ip: '203.0.113.10', client_scope: '198.51.100.9')&.status || 'pass' }
      assert_equal 403, hit(s, '/', '2001:db8:5:5::1')
      assert_equal 403, pair.call
      3.times do
        now += 1_100
        assert_equal 403, hit(s, '/', '2001:db8:5:5::1'), 'looked at again after a second: the old file is still there'
        assert_equal 403, pair.call
      end
      File.delete(f)
      File.delete(g)
      assert_equal 403, hit(s, '/', '2001:db8:5:5::1'), 'not looked at within a second'
      now += 1_100
      assert_equal 'pass', hit(s, '/', '2001:db8:5:5::1'), 'the file is gone: another worker lifted it'
      assert_equal 'pass', pair.call
    end
  end

  def test_the_old_name_is_looked_for_only_while_the_folder_holds_an_entry_and_never_for_an_address_that_has_no_other_name
    Dir.mktmpdir('rms-old-cost') do |dir|
      looked = lambda do |s|
        keys = []
        s.instance_variable_get(:@shared).define_singleton_method(:legacy_path) { |key| keys << key; super(key) }
        keys
      end
      s = shield(state_dir: dir)
      keys = looked.call(s)
      assert_equal 'pass', hit(s, '/', '2001:db8:5:5::1')
      assert_equal 'pass', s.decide_request(path: '/', client_ip: '203.0.113.10', client_scope: '198.51.100.9')&.status || 'pass'
      assert_equal [], keys, 'an empty folder: no look for an old name'
      old_entry(dir, '203.0.113.99')
      t = shield(state_dir: dir)
      keys = looked.call(t)
      assert_equal 'pass', hit(t, '/', '203.0.113.5')
      assert_equal 'pass', hit(t, '/', '2001:db8:5:5::1'), 'an IPv6 address'
      assert_equal 'pass', hit(t, '/', 'fd00::1')
      assert_equal 'pass', hit(t, '/', '64:ff9b::c633:6401')
      assert_equal ['2001:db8:5:5::1'], keys, 'the folder holds an entry: the exact address of an IPv6 client in 2000::/3 is looked for, no other address'
      assert_equal 'pass', t.decide_request(path: '/', client_ip: '203.0.113.5', client_scope: '198.51.100.9')&.status || 'pass'
      assert_equal ['2001:db8:5:5::1', '203.0.113.5|198.51.100.9'], keys, 'and a pair'
    end
  end

  def test_what_a_worker_writes_is_named_the_new_way_only_and_lifting_an_address_removes_the_old_file_of_it_too
    Dir.mktmpdir('rms-old-write') do |dir|
      sha = ->(k) { Digest::SHA256.hexdigest(k) }
      a = shield(state_dir: dir)
      a.quarantine_ip('2001:db8:7:7::1')
      a.quarantine_ip('203.0.113.20', 600_000, '198.51.100.9')
      a.quarantine_ip('203.0.113.21')
      names = Dir.children(File.join(dir, 'q')).sort
      assert_equal [sha.call('2001:db8:7:7::/64')[0, 40], sha.call('203.0.113.20')[0, 20] + sha.call('203.0.113.20|198.51.100.9')[0, 20], sha.call('203.0.113.21')[0, 40]].sort, names
      refute_includes names, sha.call('2001:db8:7:7::1')[0, 40]
      refute_includes names, sha.call('203.0.113.20|198.51.100.9')[0, 40]
      # Lifting an address removes the file 6.4.1 wrote for it as well; another address keeps its file.
      f = old_entry(dir, '2001:db8:5:5::1')
      g = old_entry(dir, '2001:db8:5:6::1')
      s = shield(state_dir: dir)
      assert_equal 403, hit(s, '/', '2001:db8:5:5::1')
      s.unquarantine('2001:db8:5:5::1')
      refute File.exist?(f)
      assert File.exist?(g), 'control: the file of another address is left'
      assert_equal 'pass', hit(s, '/', '2001:db8:5:5::1')
      assert_equal 'pass', hit(shield(state_dir: dir), '/', '2001:db8:5:5::1'), 'another worker no longer finds it'
      assert_equal 403, hit(shield(state_dir: dir), '/', '2001:db8:5:6::1'), 'control'
    end
  end

  # ---- 6.4.3: planted canaries, and decoys that agree with each other ----------------------------------------------

  def test_canary_is_derived_from_the_seed_of_the_project_and_written_nowhere
    sv = JSON.parse(File.read(File.expand_path('../../tests/vectors.json', __dir__), encoding: 'UTF-8'))['seeded']
    Dir.mktmpdir('rms-canary') do |dir|
      File.write(File.join(dir, '.env'), %(REDME_SHIELD_SEED="#{sv['seed']}"\n))
      run = lambda do |*args|
        out = StringIO.new
        err = StringIO.new
        code = RedmeShield::CLI.new(out: out, err: err, transport: ->(*) { raise 'no network expected' }, sleeper: ->(_s) {}).run(args, dir)
        [code, out.string, err.string]
      end
      before = Dir.children(dir).sort
      sv['planted'].each do |c|
        code, out, err = run.call('canary', c['label'], '--kind', c['kind'])
        assert_equal [0, "#{c['value']}\n"], [code, out], "#{c['label']}/#{c['kind']}: the value alone on standard output"
        assert_includes err, "planted:#{c['label']}"
        refute_includes err, sv['seed'], 'the notes never show the seed'
        code, out, = run.call('canary', c['label'], '--kind', c['kind'], '--json')
        assert_equal [0, { 'label' => c['label'], 'kind' => c['kind'], 'value' => c['value'], 'derived_from' => 'REDME_SHIELD_SEED', 'read_from' => '.env' }], [code, JSON.parse(out)]
      end
      assert_equal "#{sv['planted'][0]['value']}\n", run.call('canary', 'crm-admin')[1], 'an API key is the default kind'
      assert_equal before, Dir.children(dir).sort, 'nothing is written'
      [%w[canary], %w[canary Bad], %w[canary a b], %w[canary ok --kind password], ['canary', 'x' * 25]].each do |bad|
        code, out, err = run.call(*bad)
        assert_equal [2, ''], [code, out], bad.join(' ')
        assert err.start_with?('Usage: ')
      end
      File.write(File.join(dir, '.env'), %(REDME_SHIELD_SEED="short"\n))
      assert_equal [1, ''], run.call('canary', 'crm-admin')[0, 2], 'a short seed is no seed, and without one there is no value'
      File.write(File.join(dir, '.env'), %(REDME_SHIELD_SECRET="shs_made_up_pairing_secret_0123456789"\n))
      code, out, err = run.call('canary', 'crm-admin', '--json')
      assert_equal [0, 'REDME_SHIELD_SECRET'], [code, JSON.parse(out)['derived_from']], 'without a seed the engine derives the key from the pairing secret'
      refute_includes out + err, 'shs_made_up'
    end
  end

  def test_init_shows_the_plan_the_rule_server_reported
    { 'free' => 'Free (connected; Shield Pro and Shield Ultra add the paid features)', 'pro' => 'Shield Pro', 'ultra' => 'Shield Ultra', 'enterprise' => 'Shield Ultra',
      "starter\a" => 'starter', '' => 'not reported by the rule server', nil => 'not reported by the rule server' }.each do |tier, want|
      assert_equal want, RedmeShield::CLI.plan_name(tier), tier.inspect
    end
  end

  def test_a_tool_that_submits_a_planted_canary_is_quarantined_and_reported_with_the_label_never_with_the_value
    events = []
    s = shield(on_event: ->(e) { events << e unless e[:type] == 'log' })
    value = s.plant_canary('crm-admin', 'key')
    tool = env_for('/Login', '45.9.70.1', 'REQUEST_METHOD' => 'POST', 'QUERY_STRING' => 'next=/', 'HTTP_USER_AGENT' => 'made-up-tool/1.0')
    refute s.decoy_credential?('correct horse battery staple, and a few more words to be long enough', tool)
    refute s.blocked(ip: '45.9.70.1')
    assert s.decoy_credential?(value, tool)
    assert s.blocked(ip: '45.9.70.1')
    assert_equal 403, hit(s, '/', '45.9.70.1')
    assert_equal [['quarantine', '45.9.70.1', '/login', 'canary'], ['canary_trip', '45.9.70.1', '/login', 'planted:crm-admin']], events.first(2).map { |e| [e[:type], e[:ip], e[:path], e[:rule]] }
    refute_includes events.inspect + s.stats.inspect, value, 'the value is in no event and no statistic'
    # the plain form of a request, a request object, and a canary taken from a decoy
    assert s.decoy_credential?(value, { client_ip: '45.9.70.2', headers: TOOL_HEADERS, path: '/api/token' })
    assert s.blocked(ip: '45.9.70.2')
    assert s.decoy_credential?(value, Struct.new(:env).new(env_for('/login', '45.9.70.5', 'HTTP_USER_AGENT' => 'made-up-tool/1.0')))
    assert s.blocked(ip: '45.9.70.5')
    from_decoy = TOKEN.match(s.decide_request(path: '/.env', client_ip: '45.9.70.3').body)[0]
    assert s.decoy_credential?(from_decoy, { client_ip: '45.9.70.4', headers: TOOL_HEADERS, path: '/login' })
    assert s.blocked(ip: '45.9.70.4')
  end

  def test_nobody_is_quarantined_for_a_form_a_browser_submitted_for_a_protected_caller_or_when_no_request_is_given
    events = []
    s = shield(on_event: ->(e) { events << e unless e[:type] == 'log' }, allow_ips: ['45.9.71.9'], is_protected: ->(env) { !env['HTTP_X_SESSION'].to_s.empty? })
    value = s.plant_canary('reset-row', 'reset')
    assert s.decoy_credential?(value)
    assert s.decoy_credential?(value, nil)
    assert_equal [], events, 'without a request nothing happens besides the answer'
    [{ 'HTTP_ORIGIN' => 'https://other.example' }, { 'HTTP_SEC_FETCH_SITE' => 'same-origin' }, { 'HTTP_UPGRADE_INSECURE_REQUESTS' => '1' }].each do |hd|
      assert s.decoy_credential?(value, env_for('/login', '45.9.71.1', hd))
      refute s.blocked(ip: '45.9.71.1'), hd.inspect
    end
    assert_equal [['canary_seen', 'browser (planted:reset-row)']] * 3, events.map { |e| [e[:type], e[:rule]] }
    assert_equal 3, s.stats[:canary_seen]
    [['45.9.71.9', {}], ['45.9.71.2', { 'HTTP_X_SESSION' => '1' }], ['10.0.0.7', {}], ['127.0.0.1', {}]].each do |ip, hd|
      assert s.decoy_credential?(value, env_for('/login', ip, hd))
      refute s.blocked(ip: ip), ip
    end
  end

  def test_decoy_credential_never_raises_costs_nothing_without_the_prefix_and_does_nothing_on_a_disabled_engine
    s = shield
    value = s.plant_canary('a')
    hmacs = 0
    s.define_singleton_method(:h) do |label|
      hmacs += 1
      super(label)
    end
    [nil, 7, {}, [], '', 'x' * 36, 'x' * 100_000, :sym, "#{s.prefix}-not-the-form-#{'0' * 40}", "\xff".b * 60].each do |v|
      refute s.decoy_credential?(v, { client_ip: '45.9.72.1', headers: TOOL_HEADERS, path: '/' })
    end
    assert_equal 0, hmacs, 'no keyed hash for a value without the prefix and the form'
    refute s.decoy_credential?("#{s.prefix}_#{'0' * 32}")
    assert_equal 2, hmacs, 'a look-alike costs the two checks of one candidate'
    [7, 'x', [], { headers: 7 }, { 'REMOTE_ADDR' => 7 }, Object.new].each { |bad| assert_includes [true, false], s.decoy_credential?(value, bad) }
    off = shield(disabled: true)
    assert off.decoy_credential?(value, env_for('/', '45.9.72.2'))
    refute shield.blocked(ip: '45.9.72.2')
    observe = shield(mode: 'observe')
    assert observe.decoy_credential?(value, env_for('/', '45.9.72.3'))
    assert_equal 'pass', hit(observe, '/', '45.9.72.3'), 'observe: reported, nobody refused'
    assert_operator observe.stats[:observe][:would_block], :>=, 1
  end

  TOOL_HEADERS = { 'Host' => 'app.example.com', 'User-Agent' => 'made-up-tool/1.0' }.freeze

  # A set of headers that is no Hash, as the header objects of web frameworks are.
  class HeaderBag
    def initialize(hash)
      @hash = hash
    end

    def each(&block)
      @hash.each(&block)
    end
  end

  def test_headers_in_whatever_form_the_application_holds_them_are_read_and_a_browser_is_never_taken_for_a_tool
    browser = { 'Host' => 'app.example.com', 'Origin' => 'https://other.example', 'Sec-Fetch-Site' => 'cross-site' }
    forms = lambda do |h|
      { 'names as a browser writes them' => h, 'lower-case names' => h.transform_keys(&:downcase), 'UPPER-CASE names' => h.transform_keys(&:upcase),
        'symbols' => h.transform_keys { |k| k.downcase.to_sym }, 'names as a Rack env writes them' => h.transform_keys { |k| "HTTP_#{k.upcase.tr('-', '_')}" },
        'a list of values per name' => h.transform_values { |v| [v] }, 'an object that is no Hash' => HeaderBag.new(h), 'a list of pairs' => h.to_a }
    end
    forms.call(browser).each do |name, headers|
      events = []
      s = shield(on_event: ->(e) { events << [e[:type], e[:rule]] unless e[:type] == 'log' })
      assert s.decoy_credential?(s.plant_canary('a'), { client_ip: '45.9.73.1', headers: headers, path: '/login' }), name
      refute s.blocked(ip: '45.9.73.1'), "#{name}: a form a browser submitted quarantines nobody"
      assert_equal [['canary_seen', 'browser (planted:a)']], events, name
    end
    forms.call(TOOL_HEADERS).each do |name, headers|
      s = shield
      assert s.decoy_credential?(s.plant_canary('a'), { client_ip: '45.9.73.2', headers: headers, path: '/login' }), name
      assert s.blocked(ip: '45.9.73.2'), "#{name}: a tool is quarantined"
    end
  end

  def test_without_headers_that_could_be_read_the_use_is_reported_and_nobody_is_quarantined
    { 'no headers given' => :none, 'nil' => nil, 'an empty Hash' => {}, 'an empty list' => [], 'a number' => 7, 'text' => 'origin: x', 'an object' => Object.new,
      'values that are no text' => { 'origin' => Object.new, 7 => 'x' } }.each do |name, headers|
      events = []
      s = shield(on_event: ->(e) { events << [e[:type], e[:rule]] unless e[:type] == 'log' })
      req = { client_ip: '45.9.74.1', path: '/login' }
      req[:headers] = headers unless headers == :none
      assert s.decoy_credential?(s.plant_canary('a'), req), name
      refute s.blocked(ip: '45.9.74.1'), "#{name}: nobody is quarantined"
      assert_equal [['canary_seen', 'body (planted:a)']], events, name
    end
    # A Rack env is the request as it was received: a tool is quarantined however few headers it sent (what it can
    # send to stay under the count of headers: nothing but a length, or nothing at all).
    { 'only a length' => { 'SERVER_PROTOCOL' => 'HTTP/1.0', 'CONTENT_LENGTH' => '25' }, 'nothing at all' => {} }.each do |name, more|
      events = []
      s = shield(on_event: ->(e) { events << [e[:type], e[:rule]] unless e[:type] == 'log' })
      assert s.decoy_credential?(s.plant_canary('a'), { 'REQUEST_METHOD' => 'POST', 'PATH_INFO' => '/login', 'REMOTE_ADDR' => '45.9.76.1' }.merge(more)), name
      assert s.blocked(ip: '45.9.76.1'), "#{name}: quarantined"
      assert_equal [%w[quarantine canary], ['canary_trip', 'planted:a']], events, name
    end
    s = shield
    assert s.decoy_credential?(s.plant_canary('a'), { 'REQUEST_METHOD' => 'POST', 'PATH_INFO' => '/login', 'REMOTE_ADDR' => '45.9.76.2', 'HTTP_ORIGIN' => 'https://other.example' })
    refute s.blocked(ip: '45.9.76.2'), 'a form a browser submitted, through the same env'
    # The hook for protected callers is asked in the plain form too.
    p = shield(is_protected: ->(req) { req.is_a?(Hash) && !req[:headers].to_h['X-Session'].to_s.empty? })
    assert p.decoy_credential?(p.plant_canary('a'), { client_ip: '45.9.71.3', headers: TOOL_HEADERS.merge('X-Session' => '1'), path: '/login' })
    refute p.blocked(ip: '45.9.71.3')
    assert p.decoy_credential?(p.plant_canary('a'), { client_ip: '45.9.71.4', headers: TOOL_HEADERS, path: '/login' })
    assert p.blocked(ip: '45.9.71.4'), 'control: a caller the hook does not protect'
  end

  def test_an_engine_without_a_seed_makes_no_value_as_the_command_line_makes_none
    [{ seed: '' }, { seed: 'short' }].each do |opts|
      e = assert_raises(RuntimeError, opts.inspect) { RedmeShield::Shield.new(background: false, logger: ->(*) {}, **opts).plant_canary('crm-admin') }
      assert_includes e.message, 'REDME_SHIELD_SEED is not set'
    end
    mk = -> { RedmeShield::Shield.new(seed: '', secret: 'shs_made_up_pairing_secret_0123456789', background: false, logger: ->(*) {}) }
    assert mk.call.decoy_credential?(mk.call.plant_canary('crm-admin')), 'with a pairing secret the workers of the installation share a key'
  end

  def test_a_decoy_and_its_headers_agree
    s = shield(mode: 'observe')
    mw = RedmeShield::Middleware.new(APP, shield: s)
    get = ->(path, headers = {}, method = 'GET') { mw.call(env_for(path, '45.9.80.1', { 'REQUEST_METHOD' => method }.merge(headers))) }
    %w[/.env /.git/config /backup.sql /.docker/config.json /wp-config.php].each do |path|
      status, hdr, body = get.call(path)
      full = body.join
      etag = hdr['etag']
      assert_equal 200, status
      assert_equal %w[cache-control content-length content-type etag last-modified x-robots-tag], hdr.keys.sort
      assert_equal full.bytesize, etag.delete('"').split('-')[0].to_i(16), 'the validator names the size of the body'
      assert_equal full.bytesize.to_s, hdr['content-length']
      JSON.parse(full) if hdr['content-type'].start_with?('application/json')
      assert_equal [status, hdr, body], get.call(path), 'the same request again: the same answer'
      assert_equal [200, hdr, []], get.call(path, {}, 'HEAD'), 'HEAD: the headers of GET, the length included'
      [etag, "W/#{etag}", %("zz", #{etag}), %("zz" , W/#{etag} , "yy"), '*'].each do |inm|
        %w[GET HEAD].each do |method|
          st, h2, b2 = get.call(path, { 'HTTP_IF_NONE_MATCH' => inm }, method)
          assert_equal [304, []], [st, b2], "#{method} #{inm}"
          assert_equal [etag, hdr['last-modified'], nil, nil], [h2['etag'], h2['last-modified'], h2['content-type'], h2['content-length']]
        end
      end
      ['"zz"', etag[0..-3], %(#{etag[0..-2]}0"), %("#{'z' * 2000}", #{etag})].each { |inm| assert_equal 200, get.call(path, { 'HTTP_IF_NONE_MATCH' => inm })[0], inm[0, 30] }
      assert_equal 304, get.call(path, { 'HTTP_IF_MODIFIED_SINCE' => hdr['last-modified'] })[0]
      assert_equal 200, get.call(path, { 'HTTP_IF_MODIFIED_SINCE' => 'Thu, 01 Jan 1970 00:00:00 GMT' })[0]
      assert_equal 200, get.call(path, { 'HTTP_IF_MODIFIED_SINCE' => hdr['last-modified'], 'HTTP_IF_NONE_MATCH' => '"zz"' })[0], 'If-None-Match decides when both are sent'
      assert_equal 200, get.call(path, { 'HTTP_IF_NONE_MATCH' => etag }, 'POST')[0], 'only GET and HEAD are conditional'
      st, h3, b3 = get.call(path, { 'HTTP_RANGE' => 'bytes=0-9' })
      assert_equal [200, full, nil, nil], [st, b3.join, h3['accept-ranges'], h3['content-range']], 'no ranges are offered, and a Range request gets the whole file'
    end
  end

  # ---- throw-away mailbox providers (tests/mail_vectors.json is shared with the other suites) -----------------------

  MAIL = JSON.parse(File.read(File.expand_path('../../tests/mail_vectors.json', __dir__), encoding: 'UTF-8'))

  # The scripted rule server, which also answers for the list.
  class MailServer < RuleServer
    attr_accessor :text, :status
    attr_reader :asked

    def initialize
      super
      @text = MAIL['list']
      @status = 200
      @asked = 0
      @doc = { 'version' => 'v1', 'disposable_sha' => sha(@text) }
    end

    def sha(text)
      OpenSSL::Digest::SHA256.hexdigest(text)[0, 20]
    end

    def transport
      rest = super
      lambda do |method, url, headers, body, timeout, max|
        next rest.call(method, url, headers, body, timeout, max) unless URI.parse(url).path == '/v1/lists/disposable_domains.txt'

        @asked += 1
        raise 'not signed' if method != 'GET' || headers['x-shield-sig'].to_s.empty?

        { status: @status, headers: {}, body: @text.b, error: '' }
      end
    end
  end

  def test_mail_list_the_shared_addresses
    srv = MailServer.new
    s = paired(srv)
    2.times { assert_equal true, s.refresh_now }
    assert_equal 1, srv.asked, 'the same list is not fetched again'
    assert_equal MAIL['count'], s.stats[:cloud][:mail_list]
    MAIL['listed'].each { |a| assert_equal true, s.disposable?(a), a }
    (MAIL['not_listed'] + [nil, 0, 1.5, true, [], {}, "\0", "\xff@\xfe", '@' * 1_000_000, "a@#{'b.' * 500_000}", "a@#{'.' * 1200}"]).each { |a| assert_equal false, s.disposable?(a), a.to_s[0, 60] }
    assert_equal false, shield.disposable?('a@throwaway.example'), 'not paired'
  end

  def test_mail_list_is_a_note_of_signup_risk_never_part_of_high
    s = paired(MailServer.new)
    s.refresh_now
    signup_clock(s, 1_580_000_000)
    assert_equal({ level: 'review', reasons: ['disposable_mailbox'] }, s.signup_risk(email: 'kim@throwaway.example', ip: '203.0.113.1'))
    assert_equal({ level: 'review', reasons: %w[injection_payload disposable_mailbox] }, s.signup_risk(email: 'lee@burner.example', name: '{{7*7}}', ip: '198.51.100.1'))
    assert_equal({ level: 'none', reasons: [] }, s.signup_risk(email: 'kim@one.example', ip: '192.0.2.1'))
  end

  def test_mail_list_is_replaced_by_another_and_kept_when_a_document_names_none
    srv = MailServer.new
    s = paired(srv)
    s.refresh_now
    srv.doc = { 'version' => 'v2' }
    s.refresh_now
    assert_equal MAIL['count'], s.stats[:cloud][:mail_list]
    srv.text = MAIL['next']
    srv.doc = { 'version' => 'v3', 'disposable_sha' => srv.sha(MAIL['next']) }
    s.refresh_now
    assert_equal [MAIL['next_count'], true, false], [s.stats[:cloud][:mail_list], s.disposable?('a@other.example'), s.disposable?('a@throwaway.example')]
  end

  def test_mail_list_that_is_not_the_named_text_is_not_used_and_the_connection_stays_as_it_is
    [["extra.example\n", 200], ['', 500], ['', 403], ['', 404]].each do |extra, status|
      srv = MailServer.new
      srv.text += extra
      srv.status = status
      s = paired(srv)
      assert_equal [true, true, 1], [s.refresh_now, s.refresh_now, srv.asked], 'one attempt in ten minutes'
      c = s.stats[:cloud]
      assert_equal ['ok', 0, 0, false], [c[:state], c[:consecutive_failures], c[:mail_list], s.disposable?('a@throwaway.example')]
      s.instance_variable_get(:@mail)[:next] = -Float::INFINITY # ten minutes later
      srv.text = MAIL['list']
      srv.status = 200
      s.refresh_now
      assert_equal MAIL['count'], s.stats[:cloud][:mail_list]
    end
  end

  def test_mail_list_needs_a_signed_document_and_a_well_formed_name
    srv = MailServer.new
    srv.sign = false
    assert_equal [true, 0], [paired(srv, require_signed_lists: false).refresh_now, srv.asked]
    [nil, 1, '', 'ABCDEF0123456789abcd', 'a' * 64, "#{'a' * 20}\n", ['a' * 20], {}].each do |x|
      srv = MailServer.new
      srv.doc = { 'version' => 'v1', 'disposable_sha' => x }
      assert_equal [true, 0], [paired(srv).refresh_now, srv.asked], x.inspect
    end
  end

  # ---- signup_risk (the shared vectors are in test_vectors.rb) -----------------------------------------------------

  SIGNUP_NOW = 1_580_000_000
  SIGNUP_NONE = { level: 'none', reasons: [] }.freeze

  def signup_shield(now: SIGNUP_NOW, **opts)
    s = RedmeShield::Shield.new(seed: 'unit-test-seed-0123456789abcdef', background: false, **opts)
    signup_clock(s, now)
  end

  def signup_clock(shield, now)
    shield.instance_variable_set(:@signup_clock, -> { now })
    shield
  end

  def test_signup_risk_odd_input_never_raises_and_is_bounded
    s = signup_shield
    m = 1_000_000
    hostile = Object.new
    def hostile.to_s = raise('no')
    big = ['a1' * (m / 2), '1' * m, 'A' * m, 'aB' * (m / 2), '@' * m, "\0" * m, "\xff" * m, "\x80" * m, 'victim ' * 150_000]
    [nil, 0, 1.5, Float::NAN, true, :privesc, [], {}, ['PrivEsc'], hostile, "\0", "\xed\xa0\x80@\xff", "\xff\xfe".b, 'a@b'.encode('UTF-16LE'), '', '@', *big].each_with_index do |v, k|
      t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      [{ email: v }, { name: v }, { org: v }, { ip: v }, { email: v, name: v, org: v, ip: v }].each { |a| assert_equal 'none', s.signup_risk(**a)[:level], "input #{k}" }
      assert_operator Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0, :<, 0.5, "input #{k}"
    end
    rnd = Random.new(7)
    alphabet = ['a', 'Z', '0', '9', '@', '+', '.', '_', '-', ' ', "\0", 'é', '가', "\xff", '😀']
    text = -> { Array.new(rnd.rand(40)) { alphabet[rnd.rand(alphabet.length)] }.join }
    3000.times { assert_includes %w[none review high], s.signup_risk(email: text.call, name: text.call, org: text.call, ip: '203.0.113.1')[:level] }
    assert_nil s.instance_variable_get(:@last_error)
  end

  def test_signup_risk_uses_the_clock_of_the_machine_and_takes_no_other
    s = RedmeShield::Shield.new(background: false)
    assert_equal ['timestamped_mailbox'], s.signup_risk(email: "u#{Time.now.to_i}@one.example")[:reasons]
    %i[now clock signup_clock].each { |k| assert_raises(ArgumentError) { s.signup_risk(email: 'ada@one.example', k => SIGNUP_NOW) } }
  end

  def test_signup_risk_memory_is_bounded_and_holds_keyed_hashes_only
    s = signup_shield
    n = 4096 + 200
    n.times { |i| s.signup_risk(email: "box#{62_000_000 + (i * 13)}x@one.example", name: 'Person Example', ip: "198.#{i >> 8 & 255}.#{i & 255}.9") }
    tables = %i[@signup_nets @signup_counters].map { |v| s.instance_variable_get(v) }
    assert_equal [4096, 4096], tables.map(&:size)
    tables.each do |t|
      t.each do |key, seen|
        assert_match(/\A[0-9a-f]{24}\z/, key)
        seen.each { |who, at| assert_match(/\A[0-9a-f]{24}\z/, who) && assert_equal(SIGNUP_NOW, at) }
      end
    end
    # The oldest went first, and a day later everything that is looked at is gone.
    assert_equal SIGNUP_NONE, s.signup_risk(email: 'other62000000@one.example')
    assert_equal ['counter_shared'], s.signup_risk(email: "other#{62_000_000 + ((n - 1) * 13)}@one.example")[:reasons]
    signup_clock(s, SIGNUP_NOW + 86_400)
    s.signup_risk(email: 'late6094735@one.example', ip: '203.0.113.9')
    assert_equal [1, 1], tables.map(&:size)
    # One network keeps the latest three mailboxes, however many ask.
    500.times { |i| s.signup_risk(email: "p#{i}@one.example", ip: '203.0.113.9') }
    assert_equal [3], tables[0].values.map(&:length)
  end

  def test_signup_risk_only_answers
    events = []
    s = signup_shield(on_event: ->(e) { events << e })
    a = { email: "dune6094735v#{SIGNUP_NOW}@one.example", name: 'Dune 6094735 PrivEsc', ip: '203.0.113.7' }
    5.times { assert_equal 'high', s.signup_risk(**a)[:level] }
    assert_empty events
    assert_equal false, s.blocked(ip: '203.0.113.7')
    assert_empty s.stats[:recent]
    assert_equal SIGNUP_NONE, signup_shield(disabled: true).signup_risk(**a)
    assert_equal 'high', signup_shield(mode: 'observe').signup_risk(**a)[:level]
  end

  def test_signup_risk_from_many_threads
    s = signup_shield
    ths = Array.new(8) { |k| Thread.new { 300.times { |i| s.signup_risk(email: "t#{k}x#{57_000 + i}@one.example", ip: "203.0.#{i % 9}.1") } } }
    ths.each(&:join)
    assert_equal ['address_burst'], s.signup_risk(email: 'last@one.example', ip: '203.0.1.7')[:reasons]
  end

  def test_headless_ua_and_bypass_token
    hl = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/131.0.0.0 Safari/537.36'
    obs = shield
    assert_nil obs.decide_request(path: '/app', client_ip: '203.0.113.40', headers: { 'user-agent' => hl })
    assert_equal 1, obs.stats[:headless_ua]

    tok = 'redme-internal-ops-bypass-2026'
    signed = RedmeShield.mint_headless_bypass(tok)
    assert signed.start_with?('v1.') && !signed.include?(tok)
    blk = shield(headless_ua: 'block', scanner_ua: 'block', bypass_token: tok, allow_ips: ['203.0.113.99'])
    d = blk.decide_request(path: '/app', client_ip: '203.0.113.40', headers: { 'user-agent' => hl })
    assert_equal 403, d&.status
    d2 = blk.decide_request(path: '/app', client_ip: '203.0.113.40', headers: { 'user-agent' => 'Playwright/1.50.0' })
    assert_equal 403, d2&.status
    assert_nil blk.decide_request(path: '/app', client_ip: '203.0.113.99', headers: { 'user-agent' => hl })
    assert_nil blk.decide_request(path: '/app', client_ip: '203.0.113.40', headers: { 'user-agent' => hl, 'x-redme-shield-bypass' => signed })
    assert_nil blk.decide_request(path: '/app', client_ip: '203.0.113.40', headers: { 'user-agent' => hl, 'x-redme-shield-bypass' => tok })
    expired = RedmeShield.mint_headless_bypass(tok, now_s: Time.now.to_i - 600)
    assert_equal 403, blk.decide_request(path: '/app', client_ip: '203.0.113.40', headers: { 'user-agent' => hl, 'x-redme-shield-bypass' => expired })&.status
    bad = blk.decide_request(path: '/app', client_ip: '203.0.113.40', headers: { 'user-agent' => hl, 'x-redme-shield-bypass' => 'wrong-token-value-123456' })
    assert_equal 403, bad&.status
    # Least privilege: bypass NEVER skips decoys or quarantine
    decoy = blk.decide_request(path: '/.env', client_ip: '203.0.113.40', headers: { 'user-agent' => hl, 'x-redme-shield-bypass' => signed })
    assert_equal 200, decoy&.status
    quar = blk.decide_request(path: '/app', client_ip: '203.0.113.40', headers: { 'user-agent' => hl, 'x-redme-shield-bypass' => signed })
    assert_equal 403, quar&.status
  end
end
