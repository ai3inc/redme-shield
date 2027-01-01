# frozen_string_literal: true

# Limits that must be the same numbers as in the other engines, what the engine reports about local clients, hooks
# that raise anything at all, and a command line that keeps file owners, follows no link and prints no control
# character.

ENV['REDME_SHIELD_QUIET'] = '1'
ENV.keys.each { |k| ENV.delete(k) if k.start_with?('REDME_SHIELD_') && k != 'REDME_SHIELD_QUIET' }

require 'timeout'
require 'minitest/autorun'
require 'json'
require 'tmpdir'
require 'stringio'
require 'fileutils'
require_relative '../lib/redme_shield'
require_relative '../lib/redme_shield/cli'

class HardeningTest < Minitest::Test
  ROOT = File.expand_path('../..', __dir__)
  NODE = File.read(File.join(ROOT, 'node/redme-shield.mjs'), encoding: 'UTF-8')

  def hit(s, path, ip, headers = {})
    d = s.decide_request(path: path, client_ip: ip, headers: headers)
    d ? d.status : 'pass'
  end

  def shield(**opts)
    RedmeShield::Shield.new(**{ seed: 'unit-test-seed-0123456789', background: false }.merge(opts))
  end

  def test_one_set_of_numbers_every_limit_of_the_node_engine_has_the_same_value_here
    value = ->(expr) { expr.delete('_').split(/(?<!\*)\*(?!\*)/).map { |f| a, b = f.split('**').map(&:strip); b ? a.to_i**b.to_i : a.to_i }.inject(:*) }
    node = NODE.scan(/^const ([A-Z][A-Z0-9_]+) = ([0-9][0-9_ *]*);/).to_h { |name, expr| [name, value.call(expr)] }
    c = RedmeShield::Crawlers
    map = {
      'SIGNUP_MAX_TEXT' => RedmeShield::Signup::MAX_TEXT, 'SIGNUP_MAX_ENTRIES' => RedmeShield::Signup::MAX_ENTRIES, 'SIGNUP_WINDOW_S' => RedmeShield::Signup::WINDOW_S,
      'SIGNUP_STAMP_S' => RedmeShield::Signup::STAMP_S, 'SIGNUP_OLD_STAMP_S' => RedmeShield::Signup::OLD_STAMP_S, 'SIGNUP_MAX_COUNTERS' => RedmeShield::Signup::MAX_COUNTERS,
      'MAX_PATH' => RedmeShield::MAX_PATH, 'MAX_UA' => RedmeShield::MAX_UA, 'MAX_AUTH' => RedmeShield::MAX_AUTH, 'MAX_EMAIL' => RedmeShield::MAX_EMAIL, 'MAIL_LIST_MAX' => RedmeShield::Cloud::MAIL_LIST_MAX, 'MAIL_LIST_RETRY_MS' => RedmeShield::Cloud::MAIL_LIST_RETRY_MS, 'MAX_XFF' => RedmeShield::MAX_XFF,
      'MAX_RESP_BYTES' => RedmeShield::MAX_RESP_BYTES, 'CANARY_SCAN_BYTES' => RedmeShield::CANARY_SCAN_BYTES, 'CANARY_MAX_WINDOWS' => RedmeShield::CANARY_MAX_WINDOWS,
      'CANARY_MAX_CHECKS' => RedmeShield::CANARY_MAX_CHECKS, 'CANARY_MAX_HEADERS' => RedmeShield::CANARY_MAX_HEADERS, 'CANARY_MAX_PREFIXES' => RedmeShield::CANARY_MAX_PREFIXES,
      'CRAWLER_MIN_V4' => c::MIN_V4, 'CRAWLER_MIN_V6' => c::MIN_V6, 'CRAWLER_MAX_BYTES' => c::MAX_BYTES, 'CRAWLER_MAX_ENTRIES' => c::MAX_ENTRIES,
      'CRAWLER_DNS_CACHE' => c::DNS_CACHE, 'CRAWLER_DNS_FLYING' => c::DNS_FLYING, 'CRAWLER_DNS_OK_MS' => c::DNS_OK_MS, 'CRAWLER_DNS_NO_MS' => c::DNS_NO_MS,
      'CRAWLER_DNS_ERR_MS' => c::DNS_ERR_MS, 'CRAWLER_GROW' => c::GROW, 'CRAWLER_GROW_ENTRIES' => c::GROW_ENTRIES, 'CRAWLER_GROW_V4' => c::GROW_V4,
      'CRAWLER_GROW_V6' => c::GROW_V6, 'CRAWLER_MAX_V4' => c::MAX_V4, 'CRAWLER_MAX_V6' => c::MAX_V6, 'CRAWLER_TOTAL_V4' => c::TOTAL_V4, 'CRAWLER_TOTAL_V6' => c::TOTAL_V6,
      'EVENT_RESERVE' => RedmeShield::EVENT_RESERVE, 'QUARANTINE_WIDE_56_AFTER' => RedmeShield::QUARANTINE_WIDE_56_AFTER, 'QUARANTINE_PER_SUBNET' => RedmeShield::MAX_PER_SUBNET
    }
    map.each do |name, mine|
      assert node.key?(name), "#{name} is no longer a constant of the Node.js engine: update this table"
      assert_equal node[name], mine, name
    end
    # A limit added to the Node.js engine must be given a counterpart here (or be listed as not applicable).
    not_here = %w[MAX_QUERY INVENTORY_MAX MANIFEST_LIMIT PACKAGE_MANIFEST_LIMIT LOCK_LIMIT_BLOCKING LOCK_LIMIT_YIELDING]
    # Limits of what only the Node.js, Python and Go engines do so far (signed plan, request totals): this engine
    # announces none of it and is sent none of it.
    not_yet = %w[POLICY_MAX_BYTES POLICY_MAX_DEPTH POLICY_MAX_NODES POLICY_MAX_STRING REFRESH_MAX_S REFRESH_MIN_S USAGE_EVERY_MS USAGE_MAX_HOSTS]
    assert_equal [], node.keys - map.keys - not_here - not_yet, 'limits of the Node.js engine without a counterpart'
    assert_equal [], not_yet - node.keys, 'a limit listed as not here yet is no longer a constant of the Node.js engine'
    # Table sizes both engines write inline.
    mine = Dir[File.join(__dir__, '../lib/redme_shield/*.rb')].map { |f| File.read(f, encoding: 'UTF-8') }.join("\n")
    {
      /_qEvict\(this\._quarantine, (\d+)\)/ => /q_evict\(@quarantine, (\d+)\)/, /_qEvict\(this\._quarantineScoped, (\d+)\)/ => /q_evict\(@quarantine_scoped, (\d+)\)/,
      /this\._issued\.size >= (\d+)/ => /@issued\.size >= (\d+)/, /this\._strikes\.size >= (\d+)/ => /@strikes\.size >= (\d+)/, /this\._bursts\.size >= (\d+)/ => /@bursts\.size >= (\d+)/,
      /this\._scannerSeen\.size >= (\d+)/ => /@scanner_seen\.size >= (\d+)/, /this\._uaSig\.size >= (\d+)/ => /@ua_sig\.size >= (\d+)/, /this\._evSeen\.size >= (\d+)/ => /@ev_seen\.size >= (\d+)/,
      /k\.seen\.size >= (\d+)/ => /k\[:seen\]\.size >= (\d+)/, /this\._proxySeen\.size >= (\d+)/ => /@proxy_seen\.size >= (\d+)/
    }.each do |theirs, ours|
      a = NODE[theirs, 1]
      b = mine[ours, 1]
      refute_nil a, theirs.source
      assert_equal a, b, ours.source
    end
    their = NODE[/^export const SDK_VERSION = '(\d+\.\d+)\.\d+';/, 1]
    assert Gem::Version.new(RedmeShield::SDK_VERSION) >= Gem::Version.new("#{their}.0"), 'this engine is not older than the one its data was copied from'
  end

  def test_update_floors_behave_as_in_the_other_engines
    blocks = ->(n, bits) { Array.new(n) { |i| bits == 32 ? "11.0.#{i >> 8}.#{i & 255}/32" : "#{11 + i}.0.0.0/#{bits}" } }
    assert_equal ['discord'], shield.load_crawler_ranges({ 'ops' => { 'discord' => blocks.call(40, 32) + ['11.0.64.0/19'] } })[:updated], 'a newly published /19'
    assert shield.load_crawler_ranges({ 'ops' => { 'discord' => blocks.call(12, 32) + ['11.0.128.0/17'] } })[:kept].key?('discord'), 'a /17 is not'
    assert_equal ['oai-adsbot'], shield.load_crawler_ranges({ 'ops' => { 'oai-adsbot' => blocks.call(128, 32) } })[:updated]
    assert shield.load_crawler_ranges({ 'ops' => { 'oai-adsbot' => blocks.call(129, 32) } })[:kept].key?('oai-adsbot')
    assert_equal ['discord'], shield.load_crawler_ranges({ 'ops' => { 'discord' => blocks.call(20, 32) + ['2a00:1450::/46'] } })[:updated]
    assert shield.load_crawler_ranges({ 'ops' => { 'discord' => blocks.call(20, 32) + ['2a00:1450::/45'] } })[:kept].key?('discord')
    assert_equal 'a public suffix, shared by unrelated sites', RedmeShield::Crawlers.domain_fault('or.kr')
    assert_equal '', RedmeShield::Crawlers.domain_fault('hs.fi'), 'the same label under another country code is an ordinary domain'
  end

  # ---- close: what it waits for. No test here measures time: a transport that holds a call until it is released, and
  # the state of the engine, say what happened.

  CLOSE_SECRET = 'shs_0123456789abcdef'

  # A paired engine whose transport records every call. A call to a path in `hold` waits until `release` gets a value.
  def closing_shield(hold: [], **opts)
    calls = Queue.new
    running = Queue.new
    release = Queue.new
    transport = lambda do |method, url, headers, body, _t, _m|
      path = URI.parse(url).path
      calls << "#{method} #{path} #{body}"
      if hold.include?(path)
        running << path
        release.pop
      end
      sig = path == '/v1/lists' ? { 'x-shield-resp-sig' => OpenSSL::HMAC.hexdigest('SHA256', CLOSE_SECRET, "resp\n#{headers['x-shield-nonce']}\n200\n#{OpenSSL::Digest::SHA256.hexdigest('{}')}") } : {}
      { status: 200, headers: sig, body: '{}', error: '' }
    end
    s = RedmeShield::Shield.new(seed: 'unit-test-seed-0123456789', url: 'https://rules.example', key_id: 'sk_app_0123456789ab', secret: CLOSE_SECRET, transport: transport, **opts)
    [s, calls, running, release]
  end

  # The next value of a queue; a value that never comes fails the test instead of holding it.
  def take(queue)
    Timeout.timeout(30) { queue.pop }
  rescue Timeout::Error
    flunk 'nothing reached the transport'
  end

  def drained(queue)
    out = []
    out << queue.pop until queue.empty?
    out
  end

  # Waits for a state of the engine (a thread has to get its turn); nothing is measured.
  def settle
    20_000.times do
      return true if yield

      sleep 0.001
    end
    false
  end

  def test_close_sends_what_is_queued_once_and_returns_when_it_has_left
    s, calls, running, release = closing_shield(hold: ['/v1/events'], background: false)
    assert s.refresh_now
    s.event('canary_trip', ip: '8.8.4.4', detail: { path: '/.env' })
    s.record_probe('recon_404', 'GET', 'app.example', '/missing', '', 404, '8.8.4.4', 'curl/8')
    s.instance_variable_set(:@background, true)
    closer = Thread.new { s.close }
    assert_equal '/v1/events', take(running), 'the queued report is on its way'
    assert closer.alive?, 'close waits while the report is on its way'
    assert_nil closer.join(0.02)
    release << true
    closer.join
    sent = drained(calls)
    assert_equal 1, sent.count { |x| x.include?('/v1/events') && x.include?('8.8.4.4') }, sent
    assert_equal 1, sent.count { |x| x.include?('/v1/probes') && x.include?('8.8.4.4') }, sent
    assert_equal 1, sent.count { |x| x.include?('/v1/lists') }, 'no rule update is started for a close'
    refute sent.any? { |x| x.include?('/v1/sbom') }, 'no inventory is started for a close'
    assert_empty s.instance_variable_get(:@jobs)
    assert_nil s.instance_variable_get(:@bg)
    # After the close nothing is sent and no thread is started.
    s.event('canary_trip', ip: '8.8.8.8', detail: { path: '/.env' })
    s.record_probe('recon_404', 'GET', 'app.example', '/missing', '', 404, '8.8.8.8', 'curl/8')
    assert_nil s.instance_variable_get(:@bg), 'no thread is started after a close'
    s.close
    assert_nil s.instance_variable_get(:@bg)
    assert_empty drained(calls)
  end

  def test_close_waits_for_a_report_that_is_already_on_its_way
    s, calls, running, release = closing_shield(hold: ['/v1/events'])
    s.event('canary_trip', ip: '8.8.4.4', detail: { path: '/.env' })
    assert_equal '/v1/events', take(running)
    assert_empty s.instance_variable_get(:@jobs), 'nothing is queued: the report is with the transport'
    closer = Thread.new { s.close }
    assert_nil closer.join(0.05), 'close waits for it'
    release << true
    closer.join
    assert_equal 1, drained(calls).count { |x| x.include?('/v1/events') }
    assert_nil s.instance_variable_get(:@bg)
  end

  def test_close_with_nothing_to_send_returns_at_once
    # Never started: no thread, no call, no waiting.
    s, calls, = closing_shield
    s.close
    assert_nil s.instance_variable_get(:@closing_deadline), 'nothing was waited for'
    assert_nil s.instance_variable_get(:@bg)
    assert_empty drained(calls)
    # A background thread that has sent its report and is idle: close stops it without waiting for anything.
    s, calls, = closing_shield
    s.event('canary_trip', ip: '8.8.4.4', detail: { path: '/.env' })
    bg = s.instance_variable_get(:@bg)
    assert settle { drained_has?(calls, '/v1/events') && !s.instance_variable_get(:@sending) && s.instance_variable_get(:@jobs).empty? }
    assert bg.alive?
    s.close
    assert_nil s.instance_variable_get(:@closing_deadline), 'nothing was waited for'
    bg.join
    refute bg.alive?
    assert_empty drained(calls)
  end

  def drained_has?(queue, path)
    @seen ||= []
    @seen.concat(drained(queue))
    @seen.any? { |x| x.include?(path) }
  end

  def test_close_gives_up_on_a_transport_that_does_not_answer
    assert_equal 4.0, 2 * RedmeShield::Cloud::CLOSE_DRAIN_S, 'the longest a close waits'
    s, calls, running, release = closing_shield(hold: ["/v1/events"], timeout_ms: 30_000)
    assert_equal 4.0, s.instance_variable_get(:@close_wait_s)
    s.event('canary_trip', ip: '8.8.4.4', detail: { path: '/.env' })
    assert_equal '/v1/events', take(running)
    bg = s.instance_variable_get(:@bg)
    s.instance_variable_set(:@close_wait_s, 0.05)   # the limit, shortened: the transport below never answers before it
    s.close                                         # returns although the report is still on its way
    bg.join
    refute bg.alive?, 'the thread is stopped'
    assert_equal 1, drained(calls).count { |x| x.include?('/v1/events') }
    release << true
    assert_empty drained(calls)
  end

  def test_close_does_not_wait_for_what_requests_queue_after_it_began
    s, calls, running, release = closing_shield(hold: ['/v1/events'], background: false)
    assert s.refresh_now
    s.event('canary_trip', ip: '8.8.4.4', detail: { path: '/.env' })
    s.instance_variable_set(:@background, true)
    closer = Thread.new { s.close }
    assert_equal '/v1/events', take(running), 'the report queued before the close is on its way'
    s.event('canary_trip', ip: '8.8.6.6', detail: { path: '/.env' })   # a request that is still running queues another
    release << true
    closer.join
    sent = drained(calls)
    assert_equal 1, sent.count { |x| x.include?('8.8.4.4') }, sent
    assert_equal 0, sent.count { |x| x.include?('8.8.6.6') }, 'what was queued after the close began is not sent'
    assert_nil s.instance_variable_get(:@bg)
    # Once the time to start a send is over, the rest of what was queued is left.
    s, calls, running, release = closing_shield(hold: ['/v1/events'], background: false)
    assert s.refresh_now
    3.times { |i| s.event('canary_trip', ip: "8.8.4.#{i + 1}", detail: { path: '/.env' }) }
    s.instance_variable_set(:@background, true)
    closer = Thread.new { s.close }
    take(running)
    s.instance_variable_set(:@closing_deadline, 0.0)   # the time is over while the first report is on its way
    release << true
    closer.join
    assert_equal 1, drained(calls).count { |x| x.include?('/v1/events') }, 'no further send is started'
  end

  def test_close_twice_and_in_a_forked_process
    s, calls, = closing_shield(background: false)
    assert s.refresh_now
    drained(calls)
    s.close
    s.close
    assert_empty drained(calls)
    # A process forked from one that had a background thread, before it started its own: what is queued is the
    # parent's to send, and the parent's thread is neither waited for nor stopped.
    s, calls, = closing_shield(background: false)
    assert s.refresh_now
    s.event('canary_trip', ip: '8.8.4.4', detail: { path: '/.env' })
    drained(calls)
    parent = Thread.new { sleep }
    s.instance_variable_set(:@background, true)
    s.instance_variable_set(:@bg, parent)
    s.instance_variable_set(:@bg_pid, Process.pid + 1)
    s.close
    assert_nil s.instance_variable_get(:@closing_deadline), 'nothing was waited for'
    assert parent.alive?, 'a thread that is not this process\'s own is left alone'
    assert_empty drained(calls)
    parent.kill
  end

  def test_local_clients_are_not_reported_and_rules_not_applied_are_an_info_line
    calls = Queue.new
    events = Queue.new
    secret = 'shs_0123456789abcdef'
    transport = lambda do |method, url, headers, body, _t, _m|
      calls << "#{method} #{URI.parse(url).path} #{body}"
      lists = url.end_with?('/v1/lists')
      resp = lists ? JSON.generate({ 'version' => 'v1', 'cidr' => ['198.51.0.0/16', '10.0.0.0/8', '203.0.113.0/24'], 'dynamic_uas' => ['mozilla/5.0'] }) : '{}'
      sig = lists ? { 'x-shield-resp-sig' => OpenSSL::HMAC.hexdigest('SHA256', secret, "resp\n#{headers['x-shield-nonce']}\n200\n#{OpenSSL::Digest::SHA256.hexdigest(resp)}") } : {}
      { status: 200, headers: sig, body: resp, error: '' }
    end
    s = RedmeShield::Shield.new(seed: 'unit-test-seed-0123456789', url: 'https://rules.example', key_id: 'sk_app_0123456789ab', secret: secret, transport: transport, on_event: ->(e) { events << e })
    assert s.refresh_now
    notes = []
    notes << events.pop until events.empty?
    note = notes.select { |e| e[:code] == 'rules_rejected' }
    assert_equal 1, note.length
    assert_equal 'info', note[0][:level]
    assert note[0][:message].start_with?('3 rule(s) from the cloud were not applied locally: 2 address range(s) broader than /20 (IPv4) or /48 (IPv6) or covering private addresses, 1 path or User-Agent rule(s) broad enough to match ordinary traffic.'), note[0][:message]
    refute_includes s.stats[:warnings], 'rules_rejected'
    assert_equal 3, s.stats[:cloud][:rejected_rules]
    calls.clear
    %w[127.0.0.1 10.1.2.3 192.168.0.5 172.16.9.9 169.254.1.1 ::1 fd00::7].each do |ip|
      assert_equal 200, hit(s, '/.env', ip), 'a local client still gets the decoy'
      s.note_response(404, ip, '', '/nothing-here')
    end
    s.flush_probes
    sleep 1.5
    sent = []
    sent << calls.pop until calls.empty?
    assert_equal [], sent.select { |c| c.include?('/v1/probes') || c.include?('/v1/events') }, 'nothing about local clients leaves the process'
    hit(s, '/.env', '8.8.4.4')
    s.flush_probes
    deadline = Time.now + 8
    text = ''
    until (text.include?('/v1/probes') && text.include?('/v1/events')) || Time.now > deadline
      sleep 0.05
      sent << calls.pop until calls.empty?
      text = sent.join("\n")
    end
    assert_match(%r{/v1/probes .*"ip":"8\.8\.4\.4"}, text)
    assert_match(%r{/v1/events .*"ip":"8\.8\.4\.4"}, text)
    refute_match(/127\.0\.0\.1|10\.1\.2\.3|192\.168|172\.16|169\.254|fd00/, text)
  end

  def test_a_hook_that_raises_anything_never_breaks_a_request
    [NotImplementedError, SecurityError, LoadError, RuntimeError, SystemStackError].each do |err|
      s = shield(is_protected: ->(_req) { raise err, 'boom' }, real_path: ->(_p) { raise err, 'boom' }, on_event: ->(_e) { raise err, 'boom' }, extra_decoys: { '/admin/x' => 'env' })
      mw = RedmeShield::Middleware.new(->(_env) { [200, {}, ['ok']] }, shield: s)
      env = { 'REQUEST_METHOD' => 'GET', 'SCRIPT_NAME' => '', 'PATH_INFO' => '/.env', 'QUERY_STRING' => '', 'REMOTE_ADDR' => '203.0.113.10' }
      assert_equal 200, mw.call(env)[0], err.name
      assert_equal 'pass', hit(s, '/admin/x', '203.0.113.11'), "#{err.name}: on doubt a path is real"
    end
  end

  def test_env_file_that_anyone_can_write_is_not_read
    Dir.mktmpdir('rms-envw') do |dir|
      f = File.join(dir, '.env')
      File.write(f, "REDME_SHIELD_DISABLED=1\nexport REDME_SHIELD_MODE=observe\n")
      File.chmod(0o666, f)
      assert_equal 0, RedmeShield.load_env(f)
      assert_nil ENV['REDME_SHIELD_DISABLED']
      File.chmod(0o640, f)
      assert_equal 2, RedmeShield.load_env(f)
    ensure
      ENV.delete('REDME_SHIELD_DISABLED')
      ENV.delete('REDME_SHIELD_MODE')
    end
  end

  def test_cli_an_existing_env_keeps_its_owner_group_and_mode_and_a_new_one_goes_to_the_owner_of_its_directory
    Dir.mktmpdir('rms-own') do |dir|
      env = File.join(dir, '.env')
      File.write(env, "DATABASE_URL=postgres://x\n")
      File.chmod(0o640, env)
      root = Process.euid.zero?
      if root
        File.chown(54_321, nil, dir)
        File.chown(54_321, 54_322, env)
      end
      RedmeShield::CLI.upsert_env_file(env, { 'REDME_SHIELD_SEED' => 'a' * 64 })
      st = File.stat(env)
      assert_equal 0o640, st.mode & 0o777, 'mode kept'
      assert File.read(env).start_with?("DATABASE_URL=postgres://x\n")
      if root
        assert_equal [54_321, 54_322], [st.uid, st.gid], 'owner and group kept when root runs init'
        FileUtils.mkdir_p(File.join(dir, 'new'))
        File.chown(54_321, nil, File.join(dir, 'new'))
        RedmeShield::CLI.upsert_env_file(File.join(dir, 'new', '.env'), { 'REDME_SHIELD_SEED' => 'b' * 64 })
        nst = File.stat(File.join(dir, 'new', '.env'))
        assert_equal [54_321, 0o600], [nst.uid, nst.mode & 0o777], 'a new file belongs to the owner of the directory, not to root'
      else
        ino = st.ino
        File.chmod(0o500, dir)
        begin
          assert_equal 'written', RedmeShield::CLI.upsert_env_file(env, { 'REDME_SHIELD_MODE' => 'observe' })[:state]
        ensure
          File.chmod(0o700, dir)
        end
        assert_equal ino, File.stat(env).ino, 'rewritten in place where the file cannot be replaced'
        assert_includes File.read(env), 'REDME_SHIELD_MODE="observe"'
      end
      assert_equal [], Dir.glob(File.join(dir, '**', '*.tmp.*'), File::FNM_DOTMATCH)
    end
  end

  # ---- 6.4.2 -----------------------------------------------------------------------------------------------------------

  def test_a_browser_header_of_any_length_is_decided_at_once_and_one_longer_than_300_bytes_is_taken_as_not_there
    s = shield
    by = ->(h, page_load = true) { s.send(:sent_by_browser?, h, page_load) }
    spaces = ' ' * 80_000
    # Pure white space on both sides of a letter, around a valid Origin: the answer comes at once. (Timed on Ruby 4.0;
    # the check runs no pattern over the value, so it does not depend on the regular expression engine of any version.)
    [{ 'sec-fetch-site' => "x#{spaces}x", 'origin' => 'https://example.com' }, { 'sec-fetch-site' => "#{spaces}x#{spaces}", 'origin' => 'https://example.com' },
     { 'origin' => "x#{spaces}x" }, { 'upgrade-insecure-requests' => "x#{spaces}x", 'origin' => 'https://example.com' }, { 'upgrade-insecure-requests' => "\t#{spaces}1" }].each do |h|
      best = Array.new(3) do
        t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        got = by.call(h)
        [Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0, got]
      end
      assert_operator best.map(&:first).min, :<, 0.05, h.keys.inspect
      assert_equal h.key?('origin') && h['origin'].start_with?('https'), best.last.last, h.transform_values { |v| v[0, 12] }.inspect
    end
    t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    d = s.decide_request(path: '/.env', client_ip: '203.0.113.30', headers: { 'sec-fetch-site' => "x#{spaces}x", 'origin' => 'https://example.com' })
    assert_operator Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0, :<, 0.25, 'a whole decoy request'
    assert_equal 200, d.status
    assert_equal false, s.blocked(ip: '203.0.113.30'), 'a browser request quarantines nobody'
    # Ordinary values decide as before, with the white space the engine has always trimmed (including 0xA0 and \v).
    ["\v\xA0none\f\r".b, " \tSame-Origin\n", 'cross-site'].each { |v| assert by.call('sec-fetch-site' => v), v.inspect }
    ["\xA0https://example.com\xA0".b, "\vnull\f", ' https://a.example '].each { |v| assert by.call('origin' => v), v.inspect }
    assert by.call('upgrade-insecure-requests' => "\xA0 1\v".b)
    ['none!', "\xA0\xA0".b, '', ' '].each { |v| refute by.call('sec-fetch-site' => v), v.inspect }
    # 300 bytes still count, 301 do not (the value is taken as absent).
    assert by.call('sec-fetch-site' => 'none' + (' ' * 296))
    refute by.call('sec-fetch-site' => 'none' + (' ' * 297))
    assert by.call('origin' => 'null' + (' ' * 296))
    refute by.call('origin' => 'null' + (' ' * 297))
    assert by.call('upgrade-insecure-requests' => '1' + (' ' * 299))
    refute by.call('upgrade-insecure-requests' => '1' + (' ' * 300))
    refute by.call('sec-fetch-site' => ['x' * 400, 'none']), 'only the first value of a repeated header counts'
    assert by.call('sec-fetch-site' => ['none', 'x' * 400])
  end

  # The names of the files and the open descriptors a test replaces: only while `armed` is set.
  module Swap
    class << self
      attr_accessor :armed, :on_open, :seen, :at
    end
  end

  module SwapOpen
    def open(path, *rest, **kw, &blk)
      Swap.on_open.call(path.to_s) if Swap.armed && Swap.at == :open && !Swap.seen
      super
    end
  end
  File.singleton_class.prepend(SwapOpen)

  module SwapFsync
    def fsync
      r = super
      Swap.on_open.call(path.to_s) if Swap.armed && Swap.at == :fsync && !Swap.seen
      r
    end
  end
  File.prepend(SwapFsync)

  # Runs the block with `hook` called with the name of the file just before the next `File.open` (at: :open) or right
  # after the next `fsync` (at: :fsync) of one.
  def with_swap(hook, at: :open)
    Swap.armed = true
    Swap.at = at
    Swap.seen = false
    Swap.on_open = hook
    yield
  ensure
    Swap.armed = false
    Swap.on_open = nil
  end

  def test_cli_the_mode_and_owner_of_a_new_env_are_set_on_the_open_file_never_on_a_name_that_may_have_been_swapped
    Dir.mktmpdir('rms-swap') do |dir|
      victim = File.join(dir, 'victim')
      File.write(victim, "the victim's own bytes\n")
      File.chmod(0o644, victim)
      env = File.join(dir, '.env')
      File.write(env, "A=1\n")
      File.chmod(0o600, env)
      # Between the write of the temporary file and the change of its mode, its name is made a link to another file.
      with_swap(lambda do |name|
        next unless name.include?('.tmp.')

        Swap.seen = true
        File.delete(name)
        File.symlink(victim, name)
      end, at: :fsync) do
        RedmeShield::CLI.upsert_env_file(env, { 'REDME_SHIELD_MODE' => 'observe' })
      end
      assert Swap.seen, 'the hook ran (control)'
      assert_equal 0o644, File.stat(victim).mode & 0o777, 'the file the name pointed to was not touched'
      assert_equal "the victim's own bytes\n", File.read(victim)
      # Control: without the swap the new file has the mode of the old one.
      other = File.join(dir, 'other')
      Dir.mkdir(other)
      File.write(File.join(other, '.env'), "B=2\n")
      File.chmod(0o640, File.join(other, '.env'))
      RedmeShield::CLI.upsert_env_file(File.join(other, '.env'), { 'REDME_SHIELD_MODE' => 'observe' })
      assert_equal 0o640, File.stat(File.join(other, '.env')).mode & 0o777
    end
  end

  def test_cli_the_env_is_read_through_one_descriptor_that_does_not_follow_a_link_and_the_output_of_crawlers_update_is_treated_the_same
    Dir.mktmpdir('rms-read') do |dir|
      secret = File.join(dir, 'other-file')
      File.write(secret, "NOT_YOURS=1\n")
      env = File.join(dir, '.env')
      File.write(env, "A=1\n")
      # The name becomes a link between the moment the file is looked at and the moment it is read.
      with_swap(lambda do |name|
        next unless name == env

        Swap.seen = true
        File.delete(env)
        File.symlink(secret, env)
      end) do
        assert_equal 'symlink', RedmeShield::CLI.upsert_env_file(env, { 'REDME_SHIELD_MODE' => 'observe' })[:state]
      end
      assert Swap.seen
      assert_equal "NOT_YOURS=1\n", File.read(secret), 'nothing was written through the link and nothing read from it was copied'
      assert File.symlink?(env)
      # The same for the environment settings read by `doctor` and for `crawlers update --out`.
      File.delete(env)
      File.write(env, "REDME_SHIELD_MODE=observe\n")
      known, = RedmeShield::CLI.read_settings(dir)
      assert_equal 'observe', known.dig('REDME_SHIELD_MODE', 0), 'control'
      with_swap(lambda do |name|
        next unless name == env

        Swap.seen = true
        File.delete(env)
        File.symlink(secret, env)
      end) do
        known, = RedmeShield::CLI.read_settings(dir)
        assert_nil known['NOT_YOURS']
        assert_nil known['REDME_SHIELD_MODE'], 'a link is not read'
      end
      src = RedmeShield::Crawlers::SPEC['src']
      transport = lambda do |_m, url, _h, _b, _t, _max|
        id = src.key(url)
        { status: 200, headers: {}, body: RedmeShield::Crawlers.builtin_lists[id].join("\n"), error: '' }
      end
      run = lambda do |target|
        out = StringIO.new
        err = StringIO.new
        rc = RedmeShield::CLI.new(out: out, err: err, transport: transport, sleeper: ->(*) {}).run(['crawlers', 'update', '--out', target], dir)
        [rc, out.string + err.string]
      end
      out_file = File.join(dir, 'ranges.json')
      File.write(out_file, '{}')
      File.chmod(0o640, out_file)
      rc, text = run.call(out_file)
      assert_equal 0, rc, text
      assert_equal 0o640, File.stat(out_file).mode & 0o777, 'control: an ordinary output file keeps its mode'
      assert_includes File.read(out_file), '"ops"'
      victim = File.join(dir, 'victim')
      File.write(victim, 'precious')
      File.chmod(0o644, victim)
      linked = File.join(dir, 'linked.json')
      File.symlink(victim, linked)
      rc, text = run.call(linked)
      assert_equal [1, 'precious', 0o644], [rc, File.read(victim), File.stat(victim).mode & 0o777], text
      assert_match(/symbolic link/, text)
      swapped = File.join(dir, 'swapped.json')
      File.write(swapped, '{}')
      with_swap(lambda do |name|
        next unless name == swapped

        Swap.seen = true
        File.delete(swapped)
        File.symlink(victim, swapped)
      end) do
        rc, text = run.call(swapped)
        assert_equal 1, rc, text
      end
      assert_equal 'precious', File.read(victim)
      assert_equal [], Dir.glob(File.join(dir, '**', '*.tmp.*'), File::FNM_DOTMATCH)
    end
  end

  def test_cli_help_shows_the_three_plans_of_the_readme_with_their_prices_and_the_pointer_to_the_latest_prices
    Dir.mktmpdir('rms-help') do |dir|
      File.write(File.join(dir, 'config.ru'), "run ->(e) { [200, {}, []] }\n")
      run = lambda do |args|
        out = StringIO.new
        rc = RedmeShield::CLI.new(out: out, transport: ->(*) { { status: 0, headers: {}, body: '', error: 'network' } }, sleeper: ->(_s) {}).run(args, dir)
        [rc, out.string]
      end
      rc, help = run.call(%w[--help])
      assert_equal 0, rc
      _, init = run.call(%w[init --offline])
      ['Open source', '$0, free forever', 'Stopping common scans', 'Shield Pro', '$49/mo', '$490/yr (2 months free)', 'Live services that handle customer data', 'Shield Ultra', '$199/mo', '$1,990/yr (2 months free)', 'Attacks that keep coming back'].each { |want| assert_includes help, want }
      assert help.start_with?("Redme Shield CLI v#{RedmeShield::SDK_VERSION} (Ruby) — open-source AI hacking shield\n")
      assert_includes help, "\n  Latest prices: https://redme.ai\n\n"
      assert help.rstrip.end_with?("\nCloud connection: see https://redme.ai"), 'the help ends with the pointer'
      [help, init].each { |text| refute_match(/Starter|15 domains|trial|Harness/, text) }
      assert_includes init, 'Connect to Redme Cloud anytime: bundle exec redme-shield init (plans and prices: https://redme.ai)'
      refute_match(/\$\s?\d/, init)
    end
  end

  def test_cli_init_checks_what_the_pairing_server_sends_and_refuses_odd_keys_and_foreign_addresses
    Dir.mktmpdir('rms-pair') do |dir|
      File.write(File.join(dir, 'config.ru'), "run ->(e) { [200, {}, []] }\n")
      run = lambda do |start, approved, args = []|
        File.write(File.join(dir, '.env'), "APP=1\n")
        out = StringIO.new
        transport = lambda do |_m, url, _h, _b, _t, _x|
          doc = if url.end_with?('/cli/start')
                  { device_code: 'dc', poll_secret: 'ps', user_code: 'ABCD-1234', authorize_url: 'https://redme.ai/app/pair?code=ABCD-1234' }.merge(start)
                else
                  { status: 'approved', key_id: 'sk_app_0123456789ab', secret: 'shs_very_secret_value_1234567890' }.merge(approved)
                end
          { status: 200, headers: {}, body: JSON.generate(doc), error: '' }
        end
        rc = RedmeShield::CLI.new(out: out, transport: transport, sleeper: ->(_s) {}).run(%w[init --no-browser] + args, dir)
        [rc, out.string, File.read(File.join(dir, '.env'))]
      end
      assert_equal 0, run.call({}, {})[0], 'the ordinary answer pairs'
      ["sk_app_\e]0;owned\a", "sk_app_1\nLD_PRELOAD=/x", 'sk_app "quoted"', 'not-a-key', ['sk_app_0123456789ab']].each do |bad|
        rc, text, env = run.call({}, { key_id: bad })
        assert_equal 1, rc
        assert_includes text, 'unexpected form'
        refute_match(/[\u0000-\u0009\u000b-\u001f\u007f]/, text, 'no control character reaches the terminal')
        refute_includes env, 'REDME_SHIELD_KEY_ID', 'and nothing was stored'
      end
      assert_equal 1, run.call({}, { secret: "shs_x\e[2J" })[0]
      ['https://evil.example/app/pair', 'https://redme.ai.evil.example/x', 'https://redme.ai@evil.example/x', 'http://redme.ai/x', 'javascript:alert(1)'].each do |url|
        rc, text, = run.call({ authorize_url: url }, {})
        assert_equal 1, rc, url
        refute_includes text, 'evil.example'
        assert_includes text, 'another site'
      end
      ['http://example.com', 'https://user:pw@redme.ai', 'ftp://redme.ai', 'https://redme.ai/$(id)'].each do |base|
        assert_equal 1, run.call({}, {}, ['--url', base])[0], base
      end
      assert_equal "a[31mbcd\ne", RedmeShield::CLI.printable("a\e[31mb\ac\u009bd\ne")
    end
  end

  def test_cli_init_a_dot_env_that_cannot_be_written_stops_the_pairing_before_the_server_is_asked
    Dir.mktmpdir('rms-pre') do |dir|
      File.write(File.join(dir, 'config.ru'), "run ->(e) { [200, {}, []] }\n")
      File.write(File.join(dir, 'real.env'), "A=1\n")
      File.symlink(File.join(dir, 'real.env'), File.join(dir, '.env'))
      calls = 0
      out = StringIO.new
      transport = lambda do |*_a|
        calls += 1
        { status: 200, headers: {}, body: '{}', error: '' }
      end
      assert_equal 1, RedmeShield::CLI.new(out: out, transport: transport, sleeper: ->(_s) {}).run(%w[init --no-browser], dir)
      assert_equal 0, calls, 'no key is issued that could not be stored'
      assert_equal "A=1\n", File.read(File.join(dir, 'real.env'))
      assert_includes out.string, 'Pairing was not started'
    end
  end

  def test_cli_doctor_sends_the_signed_check_to_the_address_that_came_with_the_key
    Dir.mktmpdir('rms-doc') do |dir|
      File.write(File.join(dir, '.env'), "REDME_SHIELD_URL=https://collector.example\nREDME_SHIELD_SEED=#{'c' * 64}\n")
      File.chmod(0o600, File.join(dir, '.env'))
      ENV['REDME_SHIELD_KEY_ID'] = 'sk_app_0123456789ab'
      ENV['REDME_SHIELD_SECRET'] = 'shs_very_secret_value_1234567890'
      urls = []
      out = StringIO.new
      transport = lambda do |_m, url, _h, _b, _t, _x|
        urls << url
        { status: 200, headers: {}, body: '{}', error: '' }
      end
      RedmeShield::CLI.new(out: out, transport: transport, sleeper: ->(_s) {}).run(%w[doctor --json], dir)
      assert_equal ['https://redme.ai/v1/lists'], urls, 'the key from the environment is never used against an address from a file'
      assert_includes out.string, 'comes from .env but the key from environment'
    ensure
      ENV.delete('REDME_SHIELD_KEY_ID')
      ENV.delete('REDME_SHIELD_SECRET')
    end
  end

  # ---- a settings file is never lost to a full disk -----------------------------------------------------------------

  # Runs Ruby code in a child process that may not grow a file beyond a few KB (what a full disk does to a write that
  # extends a file; the signal is ignored so that the write fails with an error). nil where that cannot be arranged.
  def run_limited(code, env, blocks = 8)
    return nil if File::ALT_SEPARATOR || !File.executable?('/bin/sh')

    out = IO.popen(env, ['/bin/sh', '-c', "trap \"\" XFSZ; ulimit -f #{blocks} || exit 97; exec \"$0\" -e \"$1\"", RbConfig.ruby, code], err: %i[child out], external_encoding: 'UTF-8', &:read)
    $?.exitstatus == 97 ? nil : out.to_s.scrub
  end

  def big_env
    +"APP_KEY=base64:abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG=\n" << (0...1500).map { |i| format("VAR_%04d=value-%04d\n", i, i) }.join
  end

  def test_cli_init_when_the_disk_is_full_the_existing_env_is_left_exactly_as_it_was
    Dir.mktmpdir('rms-full') do |dir|
      env = File.join(dir, '.env')
      old = big_env
      File.write(env, old)
      File.chmod(0o600, env)
      File.write(File.join(dir, 'config.ru'), "run ->(e) { [200, {}, []] }\n")
      code = "$LOAD_PATH.unshift(#{File.expand_path('../lib', __dir__).inspect}); require 'redme_shield'; require 'redme_shield/cli'; " \
             'exit(RedmeShield::CLI.new(out: $stdout).run(%w[init --offline], ENV.fetch("RMS_DIR")))'
      out = run_limited(code, { 'RMS_DIR' => dir })
      skip 'file size limits cannot be set here' if out.nil?
      assert_match(/cannot write|No space|File too large/i, out)
      assert_equal old, File.binread(env), 'nothing the file held was lost'
      assert_equal [], Dir.glob(File.join(dir, '.env.tmp.*')), 'no temporary file left behind'
    end
  end

  def test_rewriting_a_file_in_place_puts_the_old_bytes_back_when_the_new_ones_do_not_fit
    Dir.mktmpdir('rms-inplace') do |dir|
      f = File.join(dir, '.env')
      old = big_env
      File.write(f, old)
      new = "APP_KEY=base64:changed\n#{old.byteslice(old.index("\n") + 1..)}# Redme Shield\nREDME_SHIELD_SEED=\"x\"\n"
      File.write(File.join(dir, 'new'), new)
      code = "$LOAD_PATH.unshift(#{File.expand_path('../lib', __dir__).inspect}); require 'redme_shield'; require 'redme_shield/cli'; " \
             'begin; RedmeShield::CLI.rewrite_in_place(ENV.fetch("RMS_FILE"), File.binread(ENV.fetch("RMS_NEW"))); print "written"; rescue SystemCallError, IOError; print "failed"; end'
      out = run_limited(code, { 'RMS_FILE' => f, 'RMS_NEW' => File.join(dir, 'new') })
      unless out.nil?
        assert_equal 'failed', out
        assert_equal old, File.binread(f), 'the file holds what it held'
      end
      # Without a limit: grown, shortened and edited in the middle, the same file with the new content.
      File.chmod(0o640, f)
      ino = File.stat(f).ino
      [new, "short\n", "#{old}more\n", "#{old.byteslice(0, 5000)}X#{old.byteslice(5001..)}", ''].each do |body|
        RedmeShield::CLI.rewrite_in_place(f, body)
        assert_equal body.b, File.binread(f)
        assert_equal ino, File.stat(f).ino, 'the same file'
        assert_equal 0o640, File.stat(f).mode & 0o777
      end
    end
  end

  # A file that is smaller than the write buffer (an ordinary .env): the new bytes go through the buffer, and a write
  # that fails must leave the file as it was. The limit is 2 or 4 KB depending on the shell's unit; the file is below
  # both and the new content is above both.
  def small_env
    body = +"APP_KEY=base64:abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG=\nREDME_SHIELD_KEY_ID=sk_app_0123456789ab\n"
    body << (0...60).map { |i| format("VAR_%04d=value-%04d\n", i, i) }.join
    tail = "DB_PASSWORD=correct-horse-battery-staple\n"
    body << "# #{'p' * (1700 - body.bytesize - tail.bytesize - 3)}\n" << tail
  end

  def test_a_temporary_file_that_cannot_be_created_because_the_name_is_too_long_leaves_the_existing_file_alone
    Dir.mktmpdir('rms-long') do |dir|
      f = File.join(dir, ".env-#{'x' * 245}")
      begin
        File.write(f, "A=1\nB=2\n")
      rescue SystemCallError
        skip 'this file system does not take a 250-character name'
      end
      assert_raises(SystemCallError) { RedmeShield::CLI.write_keeping(f, "A=1\nB=2\nC=3\n", File.lstat(f), 0o600) }
      assert_equal "A=1\nB=2\n", File.binread(f), 'the file was not touched, in place or otherwise'
      assert_equal [File.basename(f)], Dir.children(dir)
    end
  end

  def test_rewriting_in_place_a_file_smaller_than_the_buffer_puts_the_old_bytes_back
    Dir.mktmpdir('rms-small') do |dir|
      old = small_env
      assert_equal 1700, old.bytesize
      more = (0...100).map { |i| format("NEW_%04d=%s\n", i, 'x' * 24) }.join
      shapes = {
        'lines added at the end' => old + more,
        'a line in the middle is longer' => old.sub('VAR_0030=value-0030', 'VAR_0030=value-0030-LONGER') + more,
        'the first value is replaced, lines added' => old.sub('sk_app_0123456789ab', 'sk_app_0123456789ab-new-key') + more
      }
      code = "$LOAD_PATH.unshift(#{File.expand_path('../lib', __dir__).inspect}); require 'redme_shield'; require 'redme_shield/cli'; " \
             'begin; RedmeShield::CLI.rewrite_in_place(ENV.fetch("RMS_FILE"), File.binread(ENV.fetch("RMS_NEW"))); print "written"; rescue SystemCallError, IOError; print "failed"; end'
      shapes.each do |name, body|
        f = File.join(dir, '.env')
        File.write(f, old)
        File.write(File.join(dir, 'new'), body)
        out = run_limited(code, { 'RMS_FILE' => f, 'RMS_NEW' => File.join(dir, 'new') }, 4)
        skip 'file size limits cannot be set here' if out.nil?
        assert_equal 'failed', out, name
        assert_equal old, File.binread(f), "#{name}: the file is exactly what it was"
      end
    end
  end

  # ---- the command line never makes the state directory ------------------------------------------------------------

  def test_cli_doctor_looks_at_the_state_directory_and_never_makes_it
    Dir.mktmpdir('rms-state') do |dir|
      File.write(File.join(dir, 'config.ru'), "run ->(e) { [200, {}, []] }\n")
      doctor = lambda do |state|
        File.write(File.join(dir, '.env'), "REDME_SHIELD_SEED=#{'d' * 64}\nREDME_SHIELD_STATE_DIR=#{state}\n")
        File.chmod(0o600, File.join(dir, '.env'))
        out = StringIO.new
        rc = RedmeShield::CLI.new(out: out, transport: ->(*) { { status: 0, headers: {}, body: '', error: 'network' } }, sleeper: ->(_s) {}).run(%w[doctor --offline], dir)
        [rc, out.string]
      end
      missing = File.join(dir, 'elsewhere', 'state')
      rc, text = doctor.call(missing)
      assert_equal 0, rc, text
      assert_includes text, 'does not exist yet'
      refute_includes text, 'cannot be used'
      refute File.exist?(File.join(dir, 'elsewhere')), 'doctor did not make it'
      # A directory that is ours and private is used and found good.
      FileUtils.mkdir_p(File.join(dir, 'mine', 'q'), mode: 0o700)
      rc, text = doctor.call(File.join(dir, 'mine'))
      assert_equal 0, rc, text
      assert_includes text, 'Quarantine is shared between workers'
      # One that others can enter is refused, as the engine refuses it.
      FileUtils.mkdir_p(File.join(dir, 'loose', 'q'))
      File.chmod(0o777, File.join(dir, 'loose', 'q'))
      rc, text = doctor.call(File.join(dir, 'loose'))
      assert_equal 1, rc, text
      assert_includes text, 'can be accessed by other users'
      unless Process.euid.zero?
        # One behind a directory this user may not enter is not reported as missing.
        FileUtils.mkdir_p(File.join(dir, 'locked', 'q'))
        File.chmod(0o000, File.join(dir, 'locked'))
        begin
          rc, text = doctor.call(File.join(dir, 'locked'))
        ensure
          File.chmod(0o700, File.join(dir, 'locked'))
        end
        assert_equal 0, rc, text
        assert_includes text, 'this account cannot tell'
        refute_includes text, 'does not exist yet'
      end
      next unless Process.euid.zero?

      # One that belongs to somebody else is said to be so, and left alone.
      FileUtils.mkdir_p(File.join(dir, 'foreign', 'q'), mode: 0o700)
      File.chown(54_321, nil, File.join(dir, 'foreign', 'q'))
      rc, text = doctor.call(File.join(dir, 'foreign'))
      assert_equal 0, rc, text
      assert_match(/belongs to uid 54321 .*not to uid 0/, text)
      assert_includes text, 'this account cannot tell'
      refute_match(/Quarantine is shared/, text)
    end
  end

  def test_the_gem_holds_the_engine_and_nothing_else
    spec = Gem::Specification.load(File.join(__dir__, '..', 'redme-shield.gemspec'))
    assert_equal RedmeShield::SDK_VERSION, spec.version.to_s
    assert_equal [], spec.files.grep(%r{\A(?:test|tools)/|\.gem\z}), 'no tests, no tools'
    assert_equal %w[LICENSE README.md exe/redme-shield], spec.files.reject { |f| f.start_with?('lib/') }.sort
    assert_equal [], spec.dependencies
    spec.files.each { |f| assert File.file?(File.join(__dir__, '..', f)), "#{f} is listed and exists" }
  end

  # ---- the first words of the command line: version, help, no command, something that is not a command ---------------

  ENTRY = JSON.parse(File.read(File.join(ROOT, 'tests/cli_vectors.json'), encoding: 'UTF-8')).fetch('entry')

  def check_entry(c, rc, out, err)
    label = c['args'].inspect
    case c['result']
    when 'version' then assert_equal [0, "redme-shield (ruby) #{RedmeShield::SDK_VERSION}\n", ''], [rc, out, err], label
    when 'help'
      assert_equal 0, rc, label
      assert out.start_with?("Redme Shield CLI v#{RedmeShield::SDK_VERSION} (Ruby) \u2014 open-source AI hacking shield\n"), label
      assert_equal '', err, label
    else assert_equal [2, '', "#{c['msg']} Run `bundle exec redme-shield --help`.\n"], [rc, out, err], label
    end
  end

  def test_cli_version_help_no_command_and_what_is_not_a_command_write_nothing_and_call_nothing
    refute_empty ENTRY
    Dir.mktmpdir('rms-entry') do |dir|
      calls = []
      trap = ->(*) { calls << :call; raise 'must not be called' }
      ENTRY.each do |c|
        out = StringIO.new
        err = StringIO.new
        rc = RedmeShield::CLI.new(out: out, err: err, transport: trap, sleeper: trap).run(c['args'], dir)
        check_entry(c, rc, out.string, err.string)
        assert_equal [], Dir.children(dir), "#{c['args']}: nothing is written"
      end
      assert_equal [], calls
    end
  end

  TRACE = <<~'RUBY'
    require 'socket'
    require 'net/http'
    module RmsTrace
      def self.mark(what)
        File.open(ENV.fetch('RMS_TRACE'), 'a') { |f| f.puts(what) }
      end
    end
    {
      TCPSocket.singleton_class => %i[new open], Socket.singleton_class => %i[tcp getaddrinfo], Addrinfo.singleton_class => %i[getaddrinfo tcp],
      Process.singleton_class => %i[spawn], Kernel => %i[system spawn exec `], Net::HTTP => %i[start]
    }.each do |owner, names|
      names.each do |name|
        owner.prepend(Module.new { define_method(name) { |*a, **k, &b| RmsTrace.mark(name.to_s); super(*a, **k, &b) } })
      end
    end
  RUBY

  def test_cli_the_same_in_a_real_process_with_every_connection_lookup_and_child_process_recorded
    require 'open3'
    Dir.mktmpdir('rms-entry-real') do |root|
      work = File.join(root, 'work')
      Dir.mkdir(work)
      trace = File.join(root, 'trace.log')
      hook = File.join(root, 'trace.rb')
      File.write(hook, TRACE)
      env = ENV.to_h.reject { |k, _| k.start_with?('REDME_SHIELD_') || k == 'CI' }.merge('RMS_TRACE' => trace)
      exe = File.join(ROOT, 'ruby/exe/redme-shield')
      ENTRY.each do |c|
        out, err, st = Open3.capture3(env, RbConfig.ruby, "-r#{hook}", exe, *c['args'], chdir: work, stdin_data: '')
        check_entry(c, st.exitstatus, out.dup.force_encoding(Encoding::UTF_8), err.dup.force_encoding(Encoding::UTF_8))
        assert_equal [], Dir.children(work), "#{c['args']}: nothing is written"
        refute File.exist?(trace), "#{c['args']}: no connection, lookup or child process"
      end
      # Control: the recording works (a name lookup for this machine's own name needs no network).
      _, e, st = Open3.capture3(env, RbConfig.ruby, "-r#{hook}", '-e', "Addrinfo.getaddrinfo('localhost', nil)", chdir: work)
      assert st.success?, e
      assert_includes File.read(trace), 'getaddrinfo'
    end
  end

  def test_the_version_is_the_same_everywhere_it_is_written
    change = File.read(File.join(ROOT, 'CHANGELOG.md'), encoding: 'UTF-8')
    assert_equal change[/^## (\d+\.\d+\.\d+)\b/, 1], RedmeShield::SDK_VERSION, 'the engine and the top of the changelog'
    assert_equal JSON.parse(File.read(File.join(ROOT, 'package.json'), encoding: 'UTF-8'))['version'], RedmeShield::SDK_VERSION, 'the engine and package.json'
    php = File.join(ROOT, 'php/src/Shield.php')
    assert_includes File.read(php, encoding: 'UTF-8'), "SDK_VERSION = '#{RedmeShield::SDK_VERSION}'" if File.file?(php)
  end
end

# ---- the connection to the rule server: a time limit for the whole call and limits on what comes before the body -------

require 'socket'

# While a scenario runs, `TCPSocket.open` hands out the test's own end of an in-process socket pair: nothing listens,
# nothing leaves the process, and the other end plays the server.
module FakeTcp
  class << self
    attr_accessor :sock, :delay
  end

  def open(*args, **kw, &blk)
    return super unless FakeTcp.sock

    sleep FakeTcp.delay if FakeTcp.delay
    FakeTcp.sock
  end
end
TCPSocket.singleton_class.prepend(FakeTcp)

class HttpLimitsTest < Minitest::Test
  # Runs one call of RedmeShield::Http.request against a scripted server. The block gets the server's end of the socket
  # and a lambda that says when the call is over. Returns [result, seconds, client socket, bytes the server wrote].
  def call_server(timeout_ms: 1000, max_bytes: 1 << 20, method: 'GET', body: '', &script)
    a, b = UNIXSocket.pair
    a.define_singleton_method(:setsockopt) { |*_x| 0 }
    FakeTcp.sock = a
    over = false
    written = 0
    writer = Struct.new(:io, :count) do
      def write(str)
        io.write(str)
        count[0] += str.bytesize
      end
    end.new(b, [0])
    server = Thread.new do
      head = +''
      head << b.readpartial(4096) until head.include?("\r\n\r\n")
      script.call(writer, -> { over })
    rescue StandardError
      nil
    end
    t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    res = nil
    caller_thread = Thread.new { res = RedmeShield::Http.request(method, 'http://127.0.0.1:9/v1/lists', { 'x-test' => 'a' }, body, timeout_ms, max_bytes) }
    finished = caller_thread.join(6)
    elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0
    written = writer.count[0]
    flunk 'the call did not come back within 6 seconds' unless finished
    [res, elapsed, a, written]
  ensure
    over = true
    FakeTcp.sock = nil
    caller_thread&.kill
    server&.kill
    [a, b].each { |io| io&.close unless io&.closed? }
  end

  def reply(status_line, headers, body = '')
    "#{status_line}\r\n#{headers.map { |k, v| "#{k}: #{v}\r\n" }.join}\r\n#{body}"
  end

  def test_an_ordinary_answer_is_read_as_before_with_a_length_or_in_chunks
    res, _, sock, = call_server { |w, _| w.write(reply('HTTP/1.1 200 OK', { 'Content-Type' => 'application/json', 'X-Shield-Resp-Sig' => 'abc', 'Content-Length' => 11 }, '{"ok":true}')) }
    assert_equal [200, '{"ok":true}', 'abc', ''], [res[:status], res[:body], res[:headers]['x-shield-resp-sig'], res[:error]]
    assert_equal Encoding::UTF_8, res[:body].encoding
    assert sock.closed?, 'the connection is closed when the call is over'
    res, = call_server { |w, _| w.write(reply('HTTP/1.1 200 OK', { 'Transfer-Encoding' => 'chunked' }, "5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n")) }
    assert_equal [200, 'hello world'], [res[:status], res[:body]]
    res, = call_server(method: 'POST', body: '{"a":1}') { |w, _| w.write(reply('HTTP/1.1 304 Not Modified', {})) }
    assert_equal [304, ''], [res[:status], res[:body]]
  end

  def test_up_to_three_interim_responses_are_accepted_a_fourth_is_not
    interim = "HTTP/1.1 100 Continue\r\n\r\n"
    res, = call_server { |w, _| w.write((interim * 3) + reply('HTTP/1.1 200 OK', { 'Content-Length' => 2 }, 'ok')) }
    assert_equal [200, 'ok'], [res[:status], res[:body]]
    res, _, sock, = call_server { |w, _| w.write((interim * 4) + reply('HTTP/1.1 200 OK', { 'Content-Length' => 2 }, 'ok')) }
    assert_equal [0, 'network: too many interim responses'], [res[:status], res[:error]]
    assert sock.closed?, 'closed on a breach'
  end

  def test_at_most_a_hundred_header_lines_and_64_kib_of_head
    many = ->(n) { Array.new(n) { |i| ["X-H#{i}", 'v'] }.to_h }
    res, = call_server { |w, _| w.write(reply('HTTP/1.1 200 OK', many.call(99).merge('Content-Length' => 2), 'ok')) }
    assert_equal [200, 'ok'], [res[:status], res[:body]], 'a hundred header lines'
    res, _, sock, = call_server { |w, _| w.write(reply('HTTP/1.1 200 OK', many.call(100).merge('Content-Length' => 2), 'ok')) }
    assert_equal [0, 'network: too many headers'], [res[:status], res[:error]], 'a hundred and one'
    assert sock.closed?
    big = ->(n) { Array.new(n) { |i| ["X-P#{i}", 'a' * 8000] }.to_h }
    res, = call_server { |w, _| w.write(reply('HTTP/1.1 200 OK', big.call(7).merge('Content-Length' => 2), 'ok')) }
    assert_equal [200, 'ok'], [res[:status], res[:body]], '56 KB of headers'
    res, _, sock, = call_server { |w, _| w.write(reply('HTTP/1.1 200 OK', big.call(9).merge('Content-Length' => 2), 'ok')) }
    assert_equal [0, 'network: header block too large'], [res[:status], res[:error]]
    assert sock.closed?
  end

  def test_headers_that_never_end_stop_the_call_after_64_kib_and_do_not_fill_memory
    res, secs, sock, written = call_server(timeout_ms: 5000) do |w, over|
      w.write("HTTP/1.1 200 OK\r\n")
      w.write("X-Pad: #{'a' * 8000}\r\n") until over.call
    end
    assert_equal [0, 'network: header block too large'], [res[:status], res[:error]]
    assert_operator secs, :<, 2, 'it did not wait for the time limit'
    assert_operator written, :<, 4 * 1024 * 1024, 'the server could not push more than the socket buffers hold'
    assert sock.closed?
    # One header line with no end of line is counted as well.
    res, = call_server(timeout_ms: 5000) { |w, over| w.write("HTTP/1.1 200 OK\r\nX-Pad: #{'a' * 1000}") until over.call }
    assert_equal [0, 'network: header block too large'], [res[:status], res[:error]]
  end

  def test_the_time_limit_covers_a_server_that_drips_interim_responses_or_header_bytes_or_the_body
    drip = lambda do |text, pause|
      lambda do |w, over|
        w.write('HTTP/1.1 200 OK' + "\r\n") if text == :head_bytes
        until over.call
          w.write(text == :head_bytes ? 'X' : "HTTP/1.1 100 Continue\r\n\r\n")
          sleep pause
        end
      end
    end
    # 100 Continue every 20 ms would stay under the limit of three for 60 ms; the limit is the time then.
    [[:interim, 0.2], [:head_bytes, 0.05]].each do |what, pause|
      res, secs, sock, = call_server(timeout_ms: 300, &drip.call(what, pause))
      assert_equal 0, res[:status], what.to_s
      assert_match(/\Anetwork: /, res[:error], what.to_s)
      assert_operator secs, :<, 1.5, what.to_s
      assert sock.closed?, what.to_s
    end
    res, secs, = call_server(timeout_ms: 300) do |w, over|
      w.write(reply('HTTP/1.1 200 OK', { 'Content-Length' => 100 }, 'x'))
      (w.write('y'); sleep 0.05) until over.call
    end
    assert_equal 0, res[:status]
    assert_match(/\Anetwork: /, res[:error])
    assert_operator secs, :<, 1.5
  end

  def test_the_body_limit_is_kept
    res, = call_server(max_bytes: 10) { |w, _| w.write(reply('HTTP/1.1 200 OK', { 'Content-Length' => 20 }, 'a' * 20)) }
    assert_equal [0, 'RESPONSE_TOO_LARGE'], [res[:status], res[:error]]
    res, = call_server(max_bytes: 10) { |w, _| w.write(reply('HTTP/1.1 200 OK', { 'Transfer-Encoding' => 'chunked' }, "14\r\n#{'a' * 20}\r\n0\r\n\r\n")) }
    assert_equal [0, 'RESPONSE_TOO_LARGE'], [res[:status], res[:error]]
  end

  def test_everything_read_for_one_call_counts_against_the_body_limit_and_the_head_limit_chunk_lines_and_trailers_included
    # A chunk-size line that never ends.
    res, secs, sock, written = call_server(timeout_ms: 5000, max_bytes: 100) do |w, over|
      w.write(reply('HTTP/1.1 200 OK', { 'Transfer-Encoding' => 'chunked' }))
      w.write('1' * 8000) until over.call
    end
    assert_equal [0, 'RESPONSE_TOO_LARGE'], [res[:status], res[:error]]
    assert_operator secs, :<, 2, 'it did not wait for the time limit'
    assert_operator written, :<, 4 * 1024 * 1024
    assert sock.closed?
    # Trailer lines that never end, after a body that fits.
    res, secs, = call_server(timeout_ms: 5000, max_bytes: 100) do |w, over|
      w.write(reply('HTTP/1.1 200 OK', { 'Transfer-Encoding' => 'chunked' }, "5\r\nhello\r\n0\r\n"))
      w.write("X-Trailer: #{'a' * 8000}\r\n") until over.call
    end
    assert_equal [0, 'RESPONSE_TOO_LARGE'], [res[:status], res[:error]]
    assert_operator secs, :<, 2
    # Control: the same answer with a short trailer and the same limits is read.
    res, = call_server(max_bytes: 100) { |w, _| w.write(reply('HTTP/1.1 200 OK', { 'Transfer-Encoding' => 'chunked' }, "5\r\nhello\r\n0\r\nX-Trailer: ok\r\n\r\n")) }
    assert_equal [200, 'hello'], [res[:status], res[:body]]
    # Control: a body of exactly the limit, chunked in many pieces, is read.
    res, = call_server(max_bytes: 40) { |w, _| w.write(reply('HTTP/1.1 200 OK', { 'Transfer-Encoding' => 'chunked' }, ("a\r\n#{'b' * 10}\r\n" * 4) + "0\r\n\r\n")) }
    assert_equal [200, 'b' * 40], [res[:status], res[:body]]
    # Interim responses count as well (three of them are the most that is accepted, and they are small).
    res, = call_server(max_bytes: 10) { |w, _| w.write(("HTTP/1.1 100 Continue\r\n\r\n" * 3) + reply('HTTP/1.1 200 OK', { 'Content-Length' => 2 }, 'ok')) }
    assert_equal [200, 'ok'], [res[:status], res[:body]]
  end

  def test_a_status_line_that_net_http_reads_as_interim_is_counted_as_interim_here_too
    variants = ["HTTP 100 Continue", "HTTP/1.1\t100 Continue", "HTTP/1.1   100", "http/1.1 100 continue", "HTTP/1.1\r\n".sub("\r\n", ' ') + '100 Continue', 'HTTP/1.1 100']
    variants.each do |line|
      res, = call_server { |w, _| w.write(("#{line}\r\n\r\n" * 3) + reply('HTTP/1.1 200 OK', { 'Content-Length' => 2 }, 'ok')) }
      assert_equal [200, 'ok'], [res[:status], res[:body]], "control: three of #{line.inspect}"
      res, _, sock, = call_server { |w, _| w.write(("#{line}\r\n\r\n" * 4) + reply('HTTP/1.1 200 OK', { 'Content-Length' => 2 }, 'ok')) }
      assert_equal [0, 'network: too many interim responses'], [res[:status], res[:error]], "four of #{line.inspect}"
      assert sock.closed?
    end
    # Endless interim responses without a version stop the call after the third.
    res, secs, = call_server(timeout_ms: 5000) { |w, over| w.write("HTTP 100 Continue\r\n\r\n") until over.call }
    assert_equal [0, 'network: too many interim responses'], [res[:status], res[:error]]
    assert_operator secs, :<, 2
    # Control: answers that are not interim are final, whatever the spelling.
    ['HTTP/1.1 200 OK', 'HTTP/1.1  204 No Content', "HTTP/1.0\t404 x"].each do |line|
      res, = call_server { |w, _| w.write("#{line}\r\nContent-Length: 0\r\n\r\n") }
      assert_equal 0, res[:body].bytesize, line
      assert_equal line[/\d{3}/].to_i, res[:status], line
    end
  end

  def test_connecting_and_the_tls_handshake_are_inside_the_time_limit_of_the_call
    a, b = UNIXSocket.pair
    a.define_singleton_method(:setsockopt) { |*_x| 0 }
    FakeTcp.sock = a
    FakeTcp.delay = 0.6
    res = nil
    t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    th = Thread.new { res = RedmeShield::Http.request('GET', 'https://rules.example/v1/lists', { 'x-test' => 'a' }, '', 1000, 1 << 20) }
    finished = th.join(8)
    elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0
    flunk 'the call did not come back within 8 seconds' unless finished
    assert_equal 0, res[:status]
    assert_equal 'network: time limit', res[:error]
    assert_operator elapsed, :>=, 0.9, 'the handshake was waited for'
    assert_operator elapsed, :<, 1.4, 'the time limit of the call is the total, not a second one after the connect'
  ensure
    FakeTcp.sock = nil
    FakeTcp.delay = nil
    th&.kill
    [a, b].each { |io| io&.close unless io&.closed? }
  end

  def test_the_head_counter_sees_the_same_through_any_cut_of_the_bytes
    text = ("HTTP/1.1 100 Continue\r\n\r\n" * 3) + "HTTP/1.1 200 OK\r\nA: b\nC: d\r\n\r\nbody that is no longer counted \r\n\r\n"
    [1, 2, 5, 7, 1000].each do |cut|
      head = RedmeShield::Http::Head.new
      text.bytes.each_slice(cut) { |bytes| head.feed(bytes.pack('C*')) }
      assert head.done?, "cut by #{cut}"
    end
    head = RedmeShield::Http::Head.new
    head.feed("HTTP/1.1 100 Continue\r\n\r\n" * 3)
    refute head.done?
    assert_raises(RedmeShield::Http::Breach) { head.feed("HTTP/1.1 100 Continue\r\n\r\n") }
  end

  def test_a_flood_of_one_kind_never_pushes_the_other_out
    sent = []
    transport = lambda do |_method, url, _headers, body, _timeout, _max|
      sent << JSON.parse(body) if url.end_with?('/v1/probes')
      { status: 200, headers: {}, body: '{}', error: '' }
    end
    s = RedmeShield::Shield.new(
      url: 'https://rules.invalid',
      key_id: 'sk_test_000000000000',
      secret: 'shs_ruby_probe_priority_secret_0123456789',
      background: false,
      transport: transport
    )
    s.instance_variable_get(:@cloud)[:state] = 'ok'
    10.times { |i| s.send(:record_probe, 'decoy_hit', 'GET', 'app.test', '/.env', '', 200, "198.51.100.#{i + 1}", 'curl/8') }
    250.times { |i| s.send(:record_probe, 'recon_404', 'GET', 'app.test', "/miss-#{i}", '', 404, "203.0.113.#{(i % 200) + 1}", 'curl/8') }
    assert_equal 256, s.instance_variable_get(:@pending_probes).size
    assert_equal 4, s.stats[:cloud][:dropped_probes]
    assert_equal 10, s.instance_variable_get(:@pending_probes).values.count { |p| p[:stage] == 'decoy_hit' }
    flushed = s.flush_probes
    assert_equal 100, flushed
    assert_equal 1, sent.size
    assert_equal 10, sent[0]['items'].count { |p| p['stage'] == 'decoy_hit' }
    assert_equal 4 + 156, s.stats[:cloud][:dropped_probes]
    # decoys flood the queue: unknown paths keep a quarter of the queue and of the call
    400.times { |i| s.send(:record_probe, 'decoy_hit', 'GET', 'app.test', '/.env', '', 200, "198.51.#{i / 250}.#{(i % 250) + 1}", 'curl/8') }
    100.times { |i| s.send(:record_probe, 'recon_404', 'GET', 'app.test', '/wp-login.php', '', 404, "203.0.114.#{i + 1}", 'curl/8') }
    kinds = s.instance_variable_get(:@pending_probes).values.group_by { |p| p[:stage] }.transform_values(&:size)
    assert_equal({ 'decoy_hit' => 192, 'recon_404' => 64 }, kinds)
    s.flush_probes
    assert_equal 25, sent[1]['items'].count { |p| p['stage'] == 'recon_404' }
    assert_equal 0, s.instance_variable_get(:@recon_probes)
  end

  def test_live_quarantine_eviction_visibility_and_no_deadlock
    events = []
    s = nil
    s = RedmeShield::Shield.new(seed: 'unit-test-seed-0123456789', background: false, on_event: ->(ev) { s.stats; events << ev })
    exp = s.send(:now_ms) + 600_000
    scoped = s.instance_variable_get(:@quarantine_scoped)
    2049.times { |i| scoped["198.51.100.1|203.0.#{i / 250}.#{(i % 250) + 1}"] = exp }
    assert_equal 0, s.stats[:quarantine][:evictions]
    s.send(:quarantine_ip, '198.51.100.1', 600_000, '198.51.100.99')
    assert_equal 512, s.stats[:quarantine][:evictions]
    ev_list = events.select { |e| e[:type] == 'quarantine_evicted' }
    assert_equal [{ type: 'quarantine_evicted', count: 512, table: 'scoped' }], ev_list
    # Second immediate eviction increments counter while local alert stays rate-limited
    600.times { |i| scoped["198.51.100.2|203.1.#{i / 250}.#{(i % 250) + 1}"] = exp }
    s.send(:quarantine_ip, '198.51.100.2', 600_000, '198.51.100.98')
    assert_equal 1024, s.stats[:quarantine][:evictions]
    assert_equal 1, events.count { |e| e[:type] == 'quarantine_evicted' }
  end

  def test_no_control_or_direction_character_reaches_the_operator
    events = []
    s = RedmeShield::Shield.new(seed: 'unit-test-seed-0123456789', background: false, mode: 'observe', mirage_mode: 'observe', on_event: ->(ev) { events << ev })
    dirty = "/app/\u009b31m\u202e\u2066\u061c\r\n/.env"
    s.decide_request(path: dirty, client_ip: '198.51.100.10', headers: { 'user-agent' => 'curl/8.0' })
    ev = events.find { |e| e[:type] == 'decoy_hit' }
    refute_nil ev
    assert_equal '/app/?31m?????/.env', ev[:path]
    assert_equal '/app/?31m?????/.env', s.stats[:recent][0][:path]
    assert_equal '/app/?31m?????/.env', s.stats[:observe][:top_paths][0][:path]
    # Rack hands over binary strings, and one bad byte must not switch the rest off
    { "/a\u202eb".b => '/a?b', "/a\u202eb\xFF".b => '/a?b?', "/a\x9B31m".b => '/a?31m', "/한글\u2028".b => '/한글?', "/\u{1f600}" => "/\u{1f600}" }.each do |raw, want|
      got = RedmeShield.plain_path(raw)
      assert_equal want, got
      assert_equal Encoding::UTF_8, got.encoding
    end
  end

  def test_format_ecs_shared_vectors
    ecs_v = JSON.parse(File.read(File.expand_path('../../tests/ecs_vectors.json', __dir__), encoding: 'UTF-8'))
    ecs_v['cases'].each do |c|
      opts = c['options'] || {}
      got = RedmeShield.format_ecs(c['event'], host: opts['host'], service: opts['service'], at: opts['at'])
      want = c['expect'].merge('redme_shield' => { 'edition' => RedmeShield::EDITION, 'sdk_version' => RedmeShield::SDK_VERSION }.merge(c['expect']['redme_shield']))
      assert_equal want, got, c['name']
    end
    assert_equal({ 'address' => '203.0.113.7:443' }, RedmeShield.format_ecs({ type: 'decoy_hit', ip: '203.0.113.7:443' })['source'])
    assert_equal '2001:db8::7', RedmeShield.format_ecs({ type: 'decoy_hit', ip: '2001:db8::7' })['source']['ip']
    assert_equal 'log', RedmeShield.format_ecs({ type: 5, path: {}, ip: [], count: '3' })['event']['action']
    JSON.generate(RedmeShield.format_ecs({ type: 'decoy_hit', path: "/a\xFF".b }))
  end

  def test_a_misspelt_setting_is_named_once_and_its_value_never
    env = { 'REDME_SHIELD_MOED' => 'observe-me', 'REDME_SHIELD_OFLINE' => '1', 'REDME_SHIELD_NO_SUCH' => 'off', 'REDME_SHIELD_STATE_MAX' => '9' }
    env.each { |k, v| ENV[k] = v }
    seen = []
    RedmeShield::Shield.new(seed: 'unit-test-seed-0123456789', on_event: ->(e) { seen << e[:message] if e[:code] == 'setting_unknown' })
    assert_equal [], RedmeShield.unknown_settings({ "NAME\xff" => '1', "REDME_SHIELD_\xff" => '1' })
    assert_equal 1, seen.size
    assert seen[0].start_with?('REDME_SHIELD_MOED, REDME_SHIELD_OFLINE are set, but'), seen[0]
    refute_includes seen[0], 'observe-me'
  ensure
    env.each_key { |k| ENV.delete(k) }
  end
end
