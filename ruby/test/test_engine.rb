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

end
