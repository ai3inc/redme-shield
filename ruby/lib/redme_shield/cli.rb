# frozen_string_literal: true

require 'json'
require 'securerandom'
require 'uri'
require_relative '../redme_shield'

module RedmeShield
  # `bundle exec redme-shield` — init (seed + browser pairing), doctor, crawlers. It never prints a secret and never
  # opens a listening socket.
  class CLI
    DEFAULT_BASE = 'https://redme.ai'
    SYMLINK_NOTE = '.env is a symbolic link and was left untouched. Set the values in the file it points to.'

    # The commands this CLI knows. Anything else is refused before a file is written or a connection is made.
    COMMANDS = %w[init doctor crawlers canary].freeze
    CANARY_KINDS = { 'key' => 'an API key', 'bearer' => 'a bearer token', 'session' => 'a session token', 'reset' => 'a reset token' }.freeze

    def initialize(out: $stdout, transport: nil, sleeper: nil, err: $stderr)
      @out = out
      @err = err
      @transport = transport || Http.method(:request)
      @sleeper = sleeper || ->(s) { sleep(s) }
    end

    # Everything this tool prints passes through here: control characters (escape sequences, bell) never reach the
    # terminal, whether they came from a server answer, a settings file or an argument.
    def say(line = '')
      @out.puts(self.class.printable(line))
    end

    def self.printable(text)
      text.to_s.dup.force_encoding(Encoding::UTF_8).scrub('').gsub(/[\u0000-\u0009\u000b-\u001f\u007f-\u009f]/, '')
    end

    # https://host[:port][/path], or http:// for this machine only; no credentials in the address.
    def self.ok_base?(url)
      return false if url.to_s.match?(/[\u0000-\u0020\u007f"'`$\\<>]/)

      u = URI.parse(url.to_s)
      return false if u.host.to_s.empty? || u.userinfo

      u.is_a?(URI::HTTPS) || (u.instance_of?(URI::HTTP) && %w[127.0.0.1 localhost].include?(u.host.downcase))
    rescue StandardError
      false
    end

    def self.same_origin?(a, b)
      x = URI.parse(a.to_s)
      y = URI.parse(b.to_s)
      return false if y.userinfo || x.host.to_s.empty? || y.host.to_s.empty?

      x.scheme.to_s.downcase == y.scheme.to_s.downcase && x.host.downcase == y.host.downcase && x.port == y.port
    rescue StandardError
      false
    end

    def self.parse_args(argv)
      o = { cmd: '', argc: argv.length, help: false, version: false, bad: '', url: '', url_explicit: false, offline: false, browser: true,
            json: false, app: '', out: '', dns: false, rest: [] }
      i = 0
      while i < argv.length
        a = argv[i].to_s
        if i.zero? && !a.empty? && !a.start_with?('-') then o[:cmd] = a
        elsif %w[--standalone --offline].include?(a) then o[:offline] = true
        elsif a == '--no-browser' then o[:browser] = false
        elsif a == '--json' then o[:json] = true
        elsif a == '--dns' then o[:dns] = true
        elsif %w[--app --url --out --kind].include?(a)
          v = argv[i += 1].to_s
          if v.empty? then o[:bad] = o[:bad].empty? ? "Option #{a} needs a value." : o[:bad]
          elsif a == '--app' then o[:app] = v.downcase
          elsif a == '--url'
            o[:url] = v
            o[:url_explicit] = true
          elsif a == '--kind' then o[:kind] = v
          else o[:out] = v
          end
        elsif %w[-h --help].include?(a) then o[:help] = true
        elsif %w[-v -V --version].include?(a) then o[:version] = true
        elsif a.start_with?('-') then o[:bad] = "Unknown option: #{printable(a)[0, 40]}." if o[:bad].empty?
        elsif !a.empty? then o[:rest] << a
        end
        i += 1
      end
      o[:help] ||= o[:cmd] == 'help'
      o[:version] ||= o[:cmd] == 'version'
      o
    end

    # Why the command line is not run, or an empty string when it is.
    def self.refusal(o)
      return o[:bad] unless o[:bad].empty?
      return(o[:argc].positive? ? 'No command given: the command comes first.' : '') if o[:cmd].empty?

      COMMANDS.include?(o[:cmd]) ? '' : "Unknown command: #{printable(o[:cmd])[0, 40]}."
    end

    def help
      say "Redme Shield CLI v#{SDK_VERSION} (Ruby) — open-source AI hacking shield"
      say
      say 'Plans:'
      say '  Open source   $0, free forever                       Stopping common scans'
      say '  Shield Pro    $49/mo · $490/yr (2 months free)       Live services that handle customer data'
      say '  Shield Ultra  $199/mo · $1,990/yr (2 months free)    Attacks that keep coming back'
      say '  Latest prices: https://redme.ai'
      say
      say '  bundle exec redme-shield init             Write an installation seed and pair Shield Pro / Ultra in the browser'
      say '  bundle exec redme-shield init --offline   Seed only: the open-source engine, no account, no network'
      say '  bundle exec redme-shield doctor           Check the install, client-address settings and the cloud link'
      say '  bundle exec redme-shield crawlers list | check <ip> [--dns] | update [--out file]'
      say '  bundle exec redme-shield canary <label> [--kind key|bearer|session|reset]   A canary to plant in your own data'
      say
      say 'Cloud connection: see https://redme.ai'
      0
    end

    def run(argv, cwd = Dir.pwd)
      o = self.class.parse_args(argv)
      # Help and version answer first, whatever else was typed. Everything that is not a command of this tool is
      # refused here, before a file is written or a connection is made.
      if o[:version] && !o[:help]
        say "redme-shield (ruby) #{SDK_VERSION}"
        return 0
      end
      why = o[:help] ? '' : self.class.refusal(o)
      unless why.empty?
        @err.puts(self.class.printable("#{why} Run `bundle exec redme-shield --help`."))
        return 2
      end
      return help if o[:help] || o[:cmd].empty?

      case o[:cmd]
      when 'init' then init(o, cwd)
      when 'doctor' then doctor(o, cwd)
      when 'crawlers' then crawlers(o, cwd)
      when 'canary' then canary(o, cwd)
      else help
      end
    rescue StandardError => e
      say "redme-shield: #{e.message}"
      1
    end

    # ---- project ---------------------------------------------------------------------------------------------------

    def self.detect_project(cwd)
      has = ->(f) { File.exist?(File.join(cwd, f)) }
      gems = %w[Gemfile Gemfile.lock].select { |f| has.call(f) && !File.symlink?(File.join(cwd, f)) && File.size(File.join(cwd, f)) <= 4 * 1024 * 1024 }
                                     .map { |f| File.read(File.join(cwd, f), encoding: 'UTF-8').scrub('') }.join("\n")
      slug = File.basename(cwd)
      if has.call('config/application.rb') || gems.match?(/^\s*gem ['"]rails['"]|^    rails \(/)
        { framework: 'rails', label: 'Ruby (Rails)', slug: slug }
      elsif gems.match?(/sinatra/)
        { framework: 'sinatra', label: 'Ruby (Sinatra)', slug: slug }
      elsif has.call('config.ru')
        { framework: 'rack', label: 'Ruby (Rack)', slug: slug }
      else
        { framework: 'ruby', label: 'Ruby', slug: slug }
      end
    end

    def self.sanitize_slug(raw)
      s = (raw.to_s.empty? ? 'web-app' : raw.to_s).downcase.sub(%r{\A[^/]+/}, '').gsub(/[^a-z0-9-]+/, '-').gsub(/\A-+|-+\z/, '')[0, 38].to_s
      /\A[a-z0-9][a-z0-9-]{1,38}\z/.match?(s) && !s.start_with?('e2e') ? s : 'web-app'
    end

    # The plan as `init` shows it. One that is neither Pro nor Ultra is shown as the rule server names it: a workspace
    # that has not paid is not called Pro.
    def self.plan_name(raw)
      tier = raw.to_s.downcase
      if tier.include?('ultra') || tier.include?('plus') || tier.include?('enterprise') then 'Shield Ultra'
      elsif tier.include?('pro') || tier.include?('cloud') then 'Shield Pro'
      elsif tier == 'free' then 'Free (connected; Shield Pro and Shield Ultra add the paid features)'
      elsif tier.empty? then 'not reported by the rule server'
      else clean_val(raw.to_s[0, 40])
      end
    end

    def self.clean_val(value)
      value.to_s.dup.force_encoding(Encoding::UTF_8).scrub('').gsub(/[\u0000-\u001f\u007f"$\\`']/, '').strip
    end

    # True when a .gitignore next to .env lists it.
    def self.env_ignored?(env_path)
      rows = File.readlines(File.join(File.dirname(File.expand_path(env_path)), '.gitignore'), chomp: true).map(&:strip)
      rows.any? { |r| ['.env', '/.env', '.env*', '/.env*', '*.env', '.env.*'].include?(r) }
    rescue StandardError
      false
    end

    # Writes keys into .env. Returns { state:, notes: }:
    #   state 'written' — a new file is created with mode 0600 and given to the owner of the directory it is in (so
    #                     that running this as root does not leave a file the application cannot read); an existing
    #                     file keeps its owner, its group, its mode and every other line it held;
    #   state 'symlink' — .env is a symbolic link and was left untouched.
    # The content goes to a temporary file next to .env and is renamed over it; when the owner cannot be kept that
    # way (or the directory cannot be written) an existing file is rewritten in place. .gitignore is never edited.
    # What .env holds, its mode and its owner are taken from one open descriptor that does not follow a link (see
    # RedmeShield.read_regular), never from a second look at the path.
    def self.upsert_env_file(env_path, pairs)
      notes = []
      got = RedmeShield.read_regular(env_path)
      return { state: 'symlink', notes: notes } if got == :link
      raise '.env is not a regular file; it was left untouched.' if got == :other

      st, text = got
      lines = st ? text.scrub('').split(/\r?\n/, -1) : []
      remaining = pairs.transform_keys(&:to_s)
      updated = lines.map do |ln|
        m = /\A\s*(?:export\s+)?([A-Z0-9_]+)\s*=/.match(ln)
        if m && remaining.key?(m[1])
          %(#{m[1]}="#{clean_val(remaining.delete(m[1]))}")
        else
          ln
        end
      end
      unless remaining.empty?
        updated << '' if !updated.empty? && !updated[-1].strip.empty?
        updated << '# Redme Shield'
        remaining.each { |k, v| updated << %(#{k}="#{clean_val(v)}") if /\A[A-Z0-9_]+\z/.match?(k) }
      end
      mode = st ? st.mode & 0o777 : 0o600
      notes.concat(write_keeping(env_path, updated.join("\n").sub(/\n*\z/, "\n"), st, mode))
      notes << ".env can be read by other users on this machine (mode #{mode.to_s(8)}); its mode and owner were left as they were. Consider chmod 600 .env (or 640 with the application's group)." if st && (mode & 0o044).positive?
      notes << '.env is not listed in .gitignore here. Add it before you commit (this tool does not edit .gitignore).' unless env_ignored?(env_path)
      { state: 'written', notes: notes }
    end

    # Replaces `path` with `body` through a temporary file in the same directory, keeping the owner and group the file
    # had (`st`) or, for a new file, taking those of the directory. Rewrites an existing file in place when its owner
    # cannot be kept that way, when the rename is not possible, or when the directory cannot be written by this user;
    # in place the file is not cut first: the new content is written over the old one and a failure puts the old bytes
    # back. When the temporary file cannot be written for any other reason (no space left, a quota) the existing file
    # is left exactly as it was and the error is raised. Never follows a symbolic link at `path`. Returns notes for the
    # operator.
    def self.write_keeping(path, body, st, mode)
      notes = []
      raise "#{File.basename(path)} is a symbolic link; it was left untouched." if File.symlink?(path)

      own = st || begin
        File.stat(File.dirname(File.expand_path(path)))
      rescue StandardError
        nil
      end
      done = false
      tmp = "#{path}.tmp.#{SecureRandom.hex(6)}"
      begin
        f = nil
        begin
          f = File.open(tmp, File::WRONLY | File::CREAT | File::EXCL | File::NOFOLLOW, 0o600)
        rescue Errno::EACCES, Errno::EPERM, Errno::EROFS
          # Only a directory this user may not write to (or a read-only one) is a reason to rewrite the file in place.
          raise "cannot write next to #{File.basename(path)} (is the directory writable?)" if st.nil?
        end
        if f
          kept = true
          begin
            f.binmode
            f.write(body)
            f.flush
            begin
              f.fsync
            rescue NotImplementedError, Errno::EINVAL, Errno::ENOTSUP
              nil # not supported here
            end
            # Owner and mode are set on the open file, not on its name: the name may have been swapped for a link by now.
            if own && File::ALT_SEPARATOR.nil? && (own.uid != Process.euid || own.gid != Process.egid)
              # Only root can give a file away; a member of the group can at least keep the group.
              begin
                f.chown(own.uid == Process.euid ? nil : own.uid, own.gid == Process.egid ? nil : own.gid)
              rescue SystemCallError
                kept = false
              end
            end
            f.chmod(mode)
          ensure
            f.close unless f.closed?
          end
          if kept || st.nil?
            begin
              File.rename(tmp, path)
              done = true
              notes << "#{File.basename(path)} was created as the user running this command, while its directory belongs to another user. If the application runs as that other user, give it the file: chown it, or run this command as that user." unless kept
            rescue SystemCallError
              raise if st.nil?
            end
          end
        end
      ensure
        File.delete(tmp) if File.exist?(tmp)
      end
      rewrite_in_place(path, body, st) if !done && st
      raise "cannot write next to #{File.basename(path)} (is the directory writable?)" unless done || st

      notes
    end

    # Writes `body` over an existing file without cutting it first: the bytes from the first one that differs are
    # written, the length is then set, and a failure puts the old bytes back.
    #
    # The file is opened once, without following a link; what it held, and whether it is an ordinary file (and, when
    # `st` is given, still the one that `st` described), is read from that descriptor.
    def self.rewrite_in_place(path, body, st = nil)
      File.open(path, File::RDWR | File::NOFOLLOW | (File.const_defined?(:NONBLOCK) ? File::NONBLOCK : 0)) do |f|
        now = f.stat
        raise "#{File.basename(path)} is not a regular file; it was left untouched." unless now.file?
        raise "#{File.basename(path)} was replaced while it was being updated; it was left untouched." if st && (now.ino != st.ino || now.dev != st.dev)

        f.binmode
        orig = f.read || +''
        data = body.b
        same = 0
        same += 1 while same < orig.bytesize && same < data.bytesize && orig.getbyte(same) == data.getbyte(same)
        f.sync = true # a write that fails must fail here, not later in a buffer that would also break the way back
        begin
          f.seek(same)
          f.write(data.byteslice(same..-1))
          f.flush
          f.truncate(data.bytesize) if data.bytesize < orig.bytesize
          begin
            f.fsync
          rescue NotImplementedError, Errno::EINVAL, Errno::ENOTSUP
            nil # not supported here
          end
        rescue SystemCallError, IOError
          begin
            f.seek(same)
            f.write(orig.byteslice(same..-1))
            f.flush
          rescue SystemCallError, IOError
            nil # the old bytes could not be put back either
          end
          begin
            f.truncate(orig.bytesize)
          rescue SystemCallError, IOError
            nil
          end
          raise
        end
      end
    end

    # REDME_SHIELD_* settings from the environment and .env: name => [value, from].
    # `canary`: a canary to plant in your own data (a made-up admin row, an unused entry of a secret store). It is
    # derived from the installation seed and the label, so nothing is stored, written or sent: the workers of this
    # installation recognise it because they hold the same seed. The value goes to standard output, the notes to
    # standard error.
    def canary(o, cwd)
      label = o[:rest].length == 1 ? o[:rest][0].to_s : ''
      kind = o[:kind].to_s.empty? ? 'key' : o[:kind].to_s
      unless /\A[a-z0-9][a-z0-9_.-]{0,23}\z/.match?(label) && CANARY_KINDS.key?(kind)
        @err.puts('Usage: redme-shield canary <label> [--kind key|bearer|session|reset] [--json]')
        @err.puts('  <label>: the name you will see when it comes back, 1 to 24 characters of a-z, 0-9, "_", "." and "-".')
        return 2
      end
      settings, = self.class.read_settings(cwd)
      seed = settings['REDME_SHIELD_SEED']
      seed = nil unless seed && seed[0].to_s.strip.length >= 16
      # Without a seed the engine derives its canary key from the pairing secret.
      secret = seed ? nil : settings['REDME_SHIELD_SECRET']
      secret = nil if secret && secret[0].to_s.strip.empty?
      if seed.nil? && secret.nil?
        @err.puts('No REDME_SHIELD_SEED in the environment or in .env: without it an engine would not recognise the value after a restart.')
        @err.puts('Run `bundle exec redme-shield init --offline` first (it writes the seed), or set REDME_SHIELD_SEED (32 or more random characters).')
        return 1
      end
      derived = seed ? 'REDME_SHIELD_SEED' : 'REDME_SHIELD_SECRET'
      from = (seed || secret)[1] == 'environment' ? 'the environment' : (seed || secret)[1]
      shield = Shield.new(seed: seed ? seed[0].strip : '', secret: secret ? secret[0].strip : '', background: false, logger: ->(*) {})
      value = shield.plant_canary(label, kind)
      if o[:json]
        say JSON.generate({ label: label, kind: kind, value: value, derived_from: derived, read_from: from })
        return 0
      end
      say value
      note = ->(line) { @err.puts(self.class.printable(line)) }
      note.call('')
      note.call(%(A canary to plant: "#{label}" (#{CANARY_KINDS[kind]}), derived from #{derived} (#{from}). Nothing was stored or sent.))
      note.call('  • Put it where no honest client reads a credential from: a made-up admin row, an unused entry of your secret store, a config value nothing uses.')
      note.call('  • Not where your sign-in could hand it to a real user: whoever sends it in a credential header is quarantined.')
      note.call("  • When it comes back you are told `planted:#{label}` (on_event, stats[:recent], the log). The value itself is never logged or reported.")
      note.call('  • The workers must run with the same seed. A new seed makes every planted value an ordinary string: plant them again.')
      note.call('  • To check that the running application recognises it: send the value once in an Authorization header together with your QA token (REDME_SHIELD_TEST_TOKEN). The answer is 403 and nobody is blocked.')
      0
    end

    def self.read_settings(cwd)
      out = {}
      env_file = nil
      p = File.join(cwd, '.env')
      begin
        got = RedmeShield.read_regular(p, 1024 * 1024)
        if got.is_a?(Array)
          st, text = got
          env_file = { mode: st.mode & 0o777 }
          text.scrub('').each_line do |ln|
            m = /\A\s*(?:export\s+)?(REDME_SHIELD_[A-Z0-9_]+)\s*=\s*(.*?)\s*\z/.match(ln.chomp)
            next unless m

            v = m[2]
            v = v[1..-2] if v.length >= 2 && ['"', "'"].include?(v[0]) && v[-1] == v[0]
            out[m[1]] = [v, '.env'] unless v.empty?
          end
        end
      rescue StandardError
        nil
      end
      ENV.each { |k, v| out[k] = [v, 'environment'] if k.start_with?('REDME_SHIELD_') && !v.to_s.empty? }
      [out, env_file]
    end

    # ---- init ------------------------------------------------------------------------------------------------------

    def init(o, cwd)
      p = self.class.detect_project(cwd)
      slug = self.class.sanitize_slug(o[:app].empty? ? p[:slug] : o[:app])
      env_path = File.join(cwd, '.env')
      known, = self.class.read_settings(cwd)
      base = (o[:url_explicit] ? o[:url] : (known.dig('REDME_SHIELD_URL', 0) || DEFAULT_BASE)).sub(%r{/+\z}, '')
      raise 'The server address must be https:// (http:// only for 127.0.0.1 or localhost), without a user name or password.' if !o[:offline] && !self.class.ok_base?(base)

      say "  ✓ Detected stack : #{p[:label]} (app: #{slug})"
      say "  ✓ Engine         : redme-shield #{SDK_VERSION} (gem, 0 dependencies)"

      # A per-installation seed keeps canary tokens valid across restarts, workers and servers. Written once; an
      # existing value is never replaced or printed.
      notes = []
      unless known.key?('REDME_SHIELD_SEED')
        r = self.class.upsert_env_file(env_path, { 'REDME_SHIELD_SEED' => SecureRandom.hex(32) })
        if r[:state] == 'symlink'
          say "  ! #{SYMLINK_NOTE} REDME_SHIELD_SEED: 32+ random characters, the same on every instance."
        else
          notes = r[:notes]
          say '  ✓ Installation seed : REDME_SHIELD_SEED written to .env — keep it secret, use the same value on every instance'
        end
      end
      notes.each { |n| say "  ! #{n}" }
      if o[:offline]
        say
        say '✓ Redme Shield (MIT open-source engine) is ready — offline mode, no network calls.'
        say '  Connect to Redme Cloud anytime: bundle exec redme-shield init (plans and prices: https://redme.ai)'
        mount_guide(p)
        return 0
      end

      # .env is checked before the server is asked for anything, so that a key that was issued is never lost to a
      # file that cannot be written.
      if File.symlink?(env_path)
        say
        say "  ! #{SYMLINK_NOTE} Pairing was not started."
        return 1
      end
      raise '.env cannot be written by this user; pairing was not started.' if File.exist?(env_path) ? !(File.file?(env_path) && File.writable?(env_path)) : !File.writable?(cwd)

      # Browser pairing: the CLI shows a code, you approve it in the console, the key arrives here.
      ua = { 'content-type' => 'application/json', 'user-agent' => "redme-shield-cli/#{SDK_VERSION} (ruby)" }
      r = @transport.call('POST', "#{base}/api/shield/cli/start", ua, JSON.generate({ product: slug, stack: 'ruby' }), 10_000, 65_536)
      raise "Could not start CLI pairing (#{r[:status].to_i.zero? ? r[:error] : "HTTP #{r[:status]}"})" unless r[:status].to_i.between?(200, 299)

      sess = begin
        JSON.parse(r[:body])
      rescue StandardError
        nil
      end
      raise 'Could not start CLI pairing (unexpected answer)' unless sess.is_a?(Hash) && sess['device_code'].is_a?(String) && sess['poll_secret'].is_a?(String) && sess['authorize_url'].is_a?(String)

      # The page to approve must be on the server that was asked: an address elsewhere is neither shown nor opened.
      authorize = sess['authorize_url'].dup.force_encoding(Encoding::UTF_8).scrub('').gsub(/[^\x21-\x7e]/, '')
      raise 'Could not start CLI pairing (the server answered with an authorization address on another site)' if authorize.length > 2048 || !self.class.same_origin?(base, authorize)

      say
      say '  -> Pair with Redme Shield Pro / Ultra (approve in the browser, nothing to copy)'
      say "     Verification Code : #{sess['user_code'].to_s.gsub(/[^A-Za-z0-9-]/, '')}"
      say "     Authorization URL : #{authorize}"
      if o[:browser] && open_browser(authorize)
        say '     Opened your browser — click "Authorize" once to finish.'
      else
        say '     Open the URL in a browser on any device and approve the code.'
      end
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + [[sess['expires_in'].to_i.zero? ? 600 : sess['expires_in'].to_i, 30].max, 1800].min
      interval = sess['interval'].is_a?(Numeric) && sess['interval'].positive? ? sess['interval'].to_f.clamp(1.5, 30.0) : 2.0
      paired = nil
      while Process.clock_gettime(Process::CLOCK_MONOTONIC) < deadline
        @sleeper.call(interval)
        pr = @transport.call('POST', "#{base}/api/shield/cli/poll", ua, JSON.generate({ device_code: sess['device_code'], poll_secret: sess['poll_secret'] }), 10_000, 65_536)
        raise 'CLI pairing session expired.' if [404, 410].include?(pr[:status].to_i)

        body = begin
          JSON.parse(pr[:body].to_s)
        rescue StandardError
          nil
        end
        if body.is_a?(Hash) && body['status'] == 'approved' && !body['key_id'].to_s.empty? && !body['secret'].to_s.empty?
          # A key is stored only in the form keys have; anything else (control characters, quotes, a value that is
          # not a string) is refused whole rather than cleaned up.
          unless body['key_id'].is_a?(String) && body['secret'].is_a?(String) && /\Ask_[A-Za-z0-9_-]{3,96}\z/.match?(body['key_id']) && %r{\A[A-Za-z0-9_.~+/=-]{16,256}\z}.match?(body['secret'])
            raise 'The pairing server sent a key in an unexpected form; nothing was stored.'
          end

          paired = body
          break
        end
      end
      raise 'Timed out waiting for browser authorization.' unless paired

      # The paired URL is accepted only when it has the origin that was asked.
      a = URI.parse(base)
      paired_url = "#{a.scheme.downcase}://#{a.host.downcase}#{a.port == a.default_port ? '' : ":#{a.port}"}"
      w = self.class.upsert_env_file(env_path, { 'REDME_SHIELD_URL' => paired_url, 'REDME_SHIELD_KEY_ID' => paired['key_id'], 'REDME_SHIELD_SECRET' => paired['secret'] })
      if w[:state] == 'symlink'
        say
        say "  ! #{SYMLINK_NOTE}"
        say "    REDME_SHIELD_URL=#{paired_url}  REDME_SHIELD_KEY_ID=#{self.class.clean_val(paired['key_id'])}  REDME_SHIELD_SECRET=<create a new key in the console; this one was not stored>"
        return 1
      end
      (w[:notes] - notes).each { |n| say "  ! #{n}" }
      say
      say '[Redme] Paired with Redme Cloud'
      say "  • Active Plan : #{self.class.plan_name(paired['brain_tier'])}"
      say "  • Key ID      : #{self.class.clean_val(paired['key_id'])}"
      say '  • Secret      : written to .env (not shown)'
      say "  • Live SOC    : #{paired_url}/app?tab=shield"
      mount_guide(p)
      0
    end

    def open_browser(url)
      return false unless self.class.ok_base?(url)

      u = URI.parse(url)
      return false if ENV['SSH_CONNECTION'] || (RUBY_PLATFORM.include?('linux') && !ENV['DISPLAY'] && !ENV['WAYLAND_DISPLAY'])

      # On Windows the system's own copy, by full path: a program of that name in the current directory is never run.
      cmd = if RUBY_PLATFORM.include?('darwin') then ['/usr/bin/open', u.to_s]
            elsif RUBY_PLATFORM.match?(/mswin|mingw/) then [File.join(ENV['SystemRoot'] || 'C:\\Windows', 'System32', 'rundll32.exe'), 'url.dll,FileProtocolHandler', u.to_s]
            else ['xdg-open', u.to_s]
            end
      pid = Process.spawn(*cmd, in: File::NULL, out: File::NULL, err: File::NULL)
      Process.detach(pid)
      true
    rescue StandardError
      false
    end

    def mount_guide(p)
      say
      say '  Mount it:'
      case p[:framework]
      when 'rails'
        say '    Nothing to do: the gem adds the middleware first in the stack, and reads REDME_SHIELD_* from .env.'
      when 'sinatra'
        say '    use RedmeShield::Middleware     # first `use` line of your app (or of config.ru)'
      else
        say '    config.ru:  require "redme_shield"; use RedmeShield::Middleware   # before `run`'
      end
      say '    Check: bundle exec redme-shield doctor'
    end

    # ---- crawlers --------------------------------------------------------------------------------------------------

    def crawlers(o, cwd)
      sub = o[:rest][0] || 'list'
      case sub
      when 'list'
        say "Known crawlers (built-in snapshot of #{Crawlers::SNAPSHOT}): requests from these published ranges are never refused, quarantined or deceived."
        Crawlers.operators.each { |op| say format('  %-16s %5d entries  %s', op[:id], op[:entries], op[:url] || '(reverse DNS / registry)') }
        say
        say 'Switch off: REDME_SHIELD_CRAWLERS=off · leave one out: REDME_SHIELD_CRAWLERS_EXCLUDE=<id,…> · newer ranges: `bundle exec redme-shield crawlers update`.'
        0
      when 'check'
        ip = Net.clean_ip(o[:rest][1])
        if ip.empty?
          say 'usage: redme-shield crawlers check <ip> [--dns]'
          return 1
        end
        s = Shield.new(background: false, crawler_dns: o[:dns] ? true : nil, crawler_dns_timeout_ms: 2000, logger: ->(*) {})
        id = o[:dns] ? s.verify_crawler(ip) : s.crawler_of(ip)
        say "#{ip}: #{id.empty? ? "not a known crawler#{o[:dns] ? '' : ' by published range (add --dns to try a reverse-then-forward lookup)'}" : "known crawler (#{id})"}"
        0
      when 'update'
        file = o[:out].empty? ? ENV['REDME_SHIELD_CRAWLERS_FILE'].to_s : o[:out]
        target = file.empty? ? File.join(cwd, 'redme-shield-crawlers.json') : file
        say "Downloading the published lists (the only command that contacts the operators' hosts) …"
        doc = Crawlers.fetch_ranges(timeout_ms: 8000, transport: @transport)
        s = Shield.new(background: false, crawlers_file: '', logger: ->(*) {})
        rep = s.load_crawler_ranges(doc, 'refreshed')
        doc['failed'].each { |id, why| rep[:kept][id] = why }
        say "  updated: #{rep[:updated].empty? ? '(none)' : rep[:updated].join(', ')}"
        rep[:kept].each { |id, why| say "  kept the built-in list for #{id}: #{why}" }
        return 1 if rep[:updated].empty?
        got = RedmeShield.read_regular(target, bytes: false)
        raise 'the output file is a symbolic link; it was left untouched' if got == :link
        raise 'the output file is not an ordinary file; it was left untouched' if got == :other

        st = got&.first
        self.class.write_keeping(target, "#{JSON.generate({ 'format' => 1, 'updated' => doc['updated'], 'ops' => doc['ops'].slice(*rep[:updated]) })}\n", st, st ? st.mode & 0o777 : 0o644)
        say "\nWrote #{target}\nPoint the engine at it and restart: REDME_SHIELD_CRAWLERS_FILE=#{target}"
        0
      else
        say 'usage: redme-shield crawlers list | check <ip> [--dns] | update [--out file]'
        1
      end
    end

    # ---- doctor ----------------------------------------------------------------------------------------------------

    def doctor(o, cwd)
      rows = []
      add = ->(level, area, msg, fix = '') { rows << { level: level, area: area, msg: msg, fix: fix } }
      known, env_file = self.class.read_settings(cwd)
      get = ->(k) { known.dig(k, 0).to_s }
      p = self.class.detect_project(cwd)

      # 1. Runtime & install
      ok = Gem::Version.new(RUBY_VERSION) >= Gem::Version.new('3.1')
      add.call(ok ? 'ok' : 'fail', 'runtime', "Ruby #{RUBY_VERSION} (#{RUBY_ENGINE})", ok ? '' : 'Ruby 3.1 or newer is required.')
      add.call('ok', 'install', "Engine #{SDK_VERSION} (#{p[:label]}); crawler snapshot #{Crawlers::SNAPSHOT}, #{Crawlers::IDS.length} operators; #{EDGE_DECOYS.size} decoy paths")

      # 2. Secrets
      paired = !get.call('REDME_SHIELD_KEY_ID').empty? && !get.call('REDME_SHIELD_SECRET').empty?
      if env_file
        loose = (env_file[:mode] & 0o077).positive?
        from_env = known.dig('REDME_SHIELD_SECRET', 1) == '.env'
        add.call(loose && from_env ? 'fail' : (loose ? 'warn' : 'ok'), 'secrets', ".env permissions #{format('%03o', env_file[:mode])}", loose ? 'chmod 600 .env' : '')
        ignored = self.class.env_ignored?(File.join(cwd, '.env'))
        add.call(ignored ? 'ok' : 'warn', 'secrets', ignored ? '.env is git-ignored' : '.env is not listed in .gitignore', ignored ? '' : 'Add `.env` to .gitignore.')
      end
      add.call('info', 'pairing', paired ? "Paired (key id from #{known['REDME_SHIELD_KEY_ID'][1]}; secret present, not shown)" : 'Not paired: running as the offline open-source engine (no network calls).')
      if !get.call('REDME_SHIELD_KEY_ID').empty? && !/\Ask_[a-z0-9-]{2,40}_[0-9a-f]{12}\z/.match?(get.call('REDME_SHIELD_KEY_ID'))
        add.call('warn', 'pairing', 'REDME_SHIELD_KEY_ID does not look like a key id (sk_<app>_<12 hex>).', 'Re-run `bundle exec redme-shield init`.')
      end
      seed_len = get.call('REDME_SHIELD_SEED').length
      if seed_len >= 16
        add.call('ok', 'seed', "Installation seed present (from #{known['REDME_SHIELD_SEED'][1]}; not shown): canaries survive restarts and are shared by every worker that has the same value. Planted canaries are derived from it too: to check that the running application recognises one, send it once in an Authorization header together with the QA token (REDME_SHIELD_TEST_TOKEN) and expect 403 (enforce mode; nobody is blocked for that request).")
      elsif paired
        add.call('info', 'seed', 'No REDME_SHIELD_SEED: canaries are derived from the pairing secret (shared by every instance of this key).')
      else
        add.call('warn', 'seed', seed_len.positive? ? 'REDME_SHIELD_SEED is shorter than 16 characters and is ignored.' : 'No REDME_SHIELD_SEED: canary tokens are tied to one process (lost on restart, not shared between Puma or Unicorn workers).', 'Run `bundle exec redme-shield init --offline` (writes a seed to .env) or set REDME_SHIELD_SEED to 32+ random characters, the same on every instance.')
      end

      # 3. Mode, switches, workers
      mode = get.call('REDME_SHIELD_MODE').empty? ? 'enforce' : get.call('REDME_SHIELD_MODE').downcase
      mirage = get.call('REDME_SHIELD_MIRAGE').empty? ? 'deceive' : get.call('REDME_SHIELD_MIRAGE').downcase
      if RedmeShield.env_flag(get.call('REDME_SHIELD_DISABLED'))
        add.call('warn', 'mode', 'REDME_SHIELD_DISABLED is set: the middleware passes every request through.', 'Unset it to re-enable protection.')
      else
        add.call('info', 'mode', "mode=#{mode}, mirage=#{mirage}#{mode == 'observe' ? ' — nothing is refused; read shield.stats[:observe] before switching to enforce.' : ''}")
      end
      add.call('info', 'rollback', 'One-line rollback: REDME_SHIELD_MODE=observe (stop refusing) or REDME_SHIELD_DISABLED=1 (pass-through), then restart.')
      widen = RedmeShield.utf8(get.call('REDME_SHIELD_QUARANTINE_WIDEN')).strip.downcase
      if widen == '48'
        add.call('info', 'quarantine', 'REDME_SHIELD_QUARANTINE_WIDEN=48: once 64 IPv6 /64s of one /48 are quarantined, the whole /48 is quarantined for the time of a quarantine, and every other client of that /48 is refused with it. The default (56) stops at the /56.')
      elsif widen == 'off'
        add.call('info', 'quarantine', 'REDME_SHIELD_QUARANTINE_WIDEN=off: every IPv6 /64 is quarantined on its own, at most 64 in one /48. The default (56) quarantines the whole /56 once 8 of its /64s are quarantined.')
      elsif !widen.empty? && widen != '56'
        add.call('warn', 'quarantine', "REDME_SHIELD_QUARANTINE_WIDEN=#{widen.gsub(/[^\x20-\x7e]/, '?')[0, 20]} is not one of 48, 56 or off; the default (56) is used.", 'Set it to 48, 56 or off, or remove it.')
      end
      dir = get.call('REDME_SHIELD_STATE_DIR')
      if dir.empty?
        add.call('info', 'workers', 'Quarantine is kept per process: with several Puma or Unicorn workers a prober is quarantined by each worker it reaches. Set REDME_SHIELD_STATE_DIR to a private directory (mode 0700) to share quarantine between the workers of this server.')
      else
        # Looked at, never made: the directory is made by the application's first request, as the user the server runs as.
        ss = SharedState.new(dir)
        state, owner, dmode = ss.peek
        me = Process.euid
        case state
        when :missing
          add.call('info', 'workers', "REDME_SHIELD_STATE_DIR #{dir} does not exist yet: the application makes it with its first request, as the user the server runs as (mode 0700). This command does not make it.", 'Nothing to do. Run this check again after the first request, as the server user.')
        when :notdir
          add.call('fail', 'workers', "REDME_SHIELD_STATE_DIR #{dir}/q exists and is not a directory (a symbolic link is not followed).", 'Use a directory owned by the server user with mode 0700.')
        when :foreign
          # Another account than the server's was asked to check: whether the workers can use the directory depends on the
          # user the server runs as, and this account cannot tell. A warning, not a failure.
          who = owner ? "uid #{owner}" : 'another user'
          add.call('warn', 'workers', "REDME_SHIELD_STATE_DIR #{dir} belongs to #{who} (or lies in a place of that user), not to uid #{me}, which runs this check. Whether the workers can use it depends on the user the server runs as, and this account cannot tell. Nothing was changed.", 'Run this command as the user the server runs as to see what the workers see.')
        when :loose
          add.call('fail', 'workers', "REDME_SHIELD_STATE_DIR #{dir} can be accessed by other users (mode #{format('%04o', dmode)}); the engine refuses it and keeps quarantine per process.", "chmod 700 #{dir}/q")
        when :writable
          add.call('fail', 'workers', "REDME_SHIELD_STATE_DIR #{dir} can be written to by other users (mode #{format('%04o', dmode)}); the engine refuses it and keeps quarantine per process.", "chmod go-w #{dir}")
        when :rootlink
          add.call('fail', 'workers', "REDME_SHIELD_STATE_DIR #{dir} is not a real directory (a symbolic link is not followed); the engine refuses it and keeps quarantine per process.", 'Name a directory owned by the server user, not a link.')
        else
          add.call(ss.usable? ? 'ok' : 'fail', 'workers', ss.usable? ? "Quarantine is shared between workers through #{dir} (private, mode 0700)." : "REDME_SHIELD_STATE_DIR cannot be used: #{ss.error}", ss.usable? ? '' : 'Use a directory owned by the server user with mode 0700.')
        end
        add.call('info', 'workers', "This check ran as uid #{me}. The workers see what the user the server runs as sees: run it as that user to check exactly that.") unless state == :ok
      end

      # 4. Client address trust
      hops = get.call('REDME_SHIELD_TRUST_PROXY_HOPS')
      proxies = get.call('REDME_SHIELD_TRUSTED_PROXIES')
      hdr = get.call('REDME_SHIELD_CLIENT_IP_HEADER')
      if [hops, proxies, hdr].any? { |x| !x.empty? }
        parts = [hops.empty? ? nil : "hops=#{hops}", proxies.empty? ? nil : "trusted proxies=#{proxies.split(',').length}", hdr.empty? ? nil : "header=#{hdr}"].compact
        add.call('ok', 'client-ip', "Proxy topology declared (#{parts.join(', ')}): forwarded addresses are trusted only from those proxies.")
        add.call('warn', 'client-ip', "REDME_SHIELD_TRUST_PROXY_HOPS=#{hops} assumes every request passed all #{hops} proxies. Anyone who can connect to the last proxy directly can forge the client address (and get a third party quarantined).", 'Restrict the origin to your CDN ranges, or declare them in REDME_SHIELD_TRUSTED_PROXIES instead.') if hops.to_i >= 2
        add.call('warn', 'client-ip', "REDME_SHIELD_CLIENT_IP_HEADER=#{hdr} is honoured from any private-address peer. That is safe only if the proxy overwrites this header and nothing else can reach the app.", 'Also set REDME_SHIELD_TRUSTED_PROXIES so only your CDN can supply it.') if !hdr.empty? && proxies.empty?
        add.call('fail', 'client-ip', 'REDME_SHIELD_TRUST_PROXY_HOPS must be a number from 1 to 16.', 'Set it to the number of proxies in front of the app.') if !hops.empty? && !/\A[1-9]\d?\z/.match?(hops)
      else
        add.call('warn', 'client-ip', "Proxy topology not declared. Default in effect: the socket address is used for direct clients; behind a private-address peer, the right-most X-Forwarded-For entry is used, which is the proxy's own only if that proxy appends it. Quarantine covers that whole address, but is narrowed to the individual forwarded client when X-Forwarded-For has an earlier entry or comes from a public address, so nobody else behind a shared address is locked out. Known limit of this default: a prober can escape the LOCAL quarantine by adding a forged X-Forwarded-For entry (decoys, canary detection and paired blocklists still apply).",
                 'Declare the topology for strict per-address quarantine: exactly one proxy (nginx, a load balancer) and no CDN — REDME_SHIELD_TRUST_PROXY_HOPS=1; Cloudflare — REDME_SHIELD_TRUSTED_PROXIES=<ranges from https://www.cloudflare.com/ips/> (plus "private" behind a load balancer) and REDME_SHIELD_CLIENT_IP_HEADER=cf-connecting-ip.')
        add.call('warn', 'client-ip', 'REDME_SHIELD_ALLOW_IPS is matched against the address settled above: the socket address of a direct client, or behind a private-address peer the right-most X-Forwarded-For entry. If that proxy does not append the address it saw, a client can write that entry and pose as an allow-listed address. An entry further left in the header is never matched.', 'Declare the topology so the allow list is matched only against addresses your own proxies attest.') unless get.call('REDME_SHIELD_ALLOW_IPS').empty?
      end

      # 5. Cloud link, clock, rule signature
      if paired && !o[:offline]
        # The signed request goes to the address that came with the key: an address from another source (a .env in
        # the project while the key is in the environment) is not used.
        url_from = known.dig('REDME_SHIELD_URL', 1).to_s
        key_from = known.dig('REDME_SHIELD_SECRET', 1).to_s
        base = (o[:url_explicit] ? o[:url] : (!url_from.empty? && url_from == key_from ? get.call('REDME_SHIELD_URL') : DEFAULT_BASE)).sub(%r{/+\z}, '')
        if !o[:url_explicit] && !url_from.empty? && url_from != key_from
          add.call('warn', 'cloud', "REDME_SHIELD_URL comes from #{url_from} but the key from #{key_from}; doctor used #{DEFAULT_BASE} for this check.", 'Keep the address and the key in the same place, or pass --url.')
        end
        raise 'The server address must be https:// (http:// only for 127.0.0.1 or localhost), without a user name or password.' unless self.class.ok_base?(base)

        ts = Time.now.to_i.to_s
        nonce = SecureRandom.hex(16)
        sec = get.call('REDME_SHIELD_SECRET')
        sig = OpenSSL::HMAC.hexdigest('SHA256', sec, "#{ts}\n#{nonce}\nGET\n/v1/lists\n#{OpenSSL::Digest::SHA256.hexdigest('')}")
        t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        r = @transport.call('GET', "#{base}/v1/lists", { 'x-shield-key' => get.call('REDME_SHIELD_KEY_ID'), 'x-shield-ts' => ts, 'x-shield-nonce' => nonce, 'x-shield-sig' => sig, 'user-agent' => 'redme-shield-cli-doctor' }, '', 6000, MAX_RESP_BYTES)
        ms = ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0) * 1000).round
        srv = begin
          Time.httpdate(r[:headers]['date'])
        rescue StandardError
          nil
        end
        if srv
          skew = (Time.now - srv).round
          add.call(skew.abs > 120 ? 'fail' : 'ok', 'clock', "Clock differs from the server by #{skew}s", skew.abs > 120 ? 'Fix NTP on this host: signed requests are rejected when the clock is off.' : '')
        end
        case r[:status].to_i
        when 200
          d = begin
            JSON.parse(r[:body])
          rescue StandardError
            {}
          end
          cnt = ->(k) { d[k].respond_to?(:length) ? d[k].length : 0 }
          add.call('ok', 'cloud', "Rule server reachable in #{ms} ms (HTTP 200): #{cnt.call('ip')} addresses, #{cnt.call('cidr')} ranges, #{cnt.call('dynamic_decoys') + cnt.call('dynamic_prefixes')} decoy rules, #{cnt.call('dynamic_uas')} agent signatures.")
          rsig = r[:headers]['x-shield-resp-sig'].to_s
          if rsig.empty?
            add.call('warn', 'rule-signature', 'The rule update carried no response signature this release can check (HMAC, x-shield-resp-sig); without it the engine cannot tell who wrote the rules. The engine does not apply such an update unless REDME_SHIELD_REQUIRE_SIGNED_LISTS=0 is set.')
          else
            want = OpenSSL::HMAC.hexdigest('SHA256', sec, "resp\n#{nonce}\n200\n#{OpenSSL::Digest::SHA256.hexdigest(r[:body])}")
            good = rsig.bytesize == want.bytesize && OpenSSL.fixed_length_secure_compare(rsig, want)
            add.call(good ? 'ok' : 'fail', 'rule-signature', good ? 'Rule update carries a valid response signature.' : 'Rule update carries an INVALID response signature.')
          end
        when 429 then add.call('warn', 'cloud', 'Rule server answered 429 (rate limited). This is not an outage: local rules stay enforced and the engine waits.')
        when 401, 403 then add.call('fail', 'cloud', "Rule server rejected the credentials (HTTP #{r[:status]}).", 'Check the key pair (or the clock); re-run `bundle exec redme-shield init` to re-pair.')
        when 0 then add.call('warn', 'cloud', "Rule server unreachable (#{r[:error].to_s[0, 60]}). Local rules stay enforced.")
        else add.call('warn', 'cloud', "Rule server answered HTTP #{r[:status]} in #{ms} ms. Local rules stay enforced.")
        end
      end

      # 6. Self-test and overhead, on an engine that reads nothing from this project and makes no network call.
      bench = self.class.self_test
      bench[:checks].each { |name, good| add.call(good ? 'ok' : 'fail', 'self-test', name) }
      add.call('info', 'overhead', format('Decision time for an ordinary request through the Rack middleware, on this machine: p50 %.1f µs, p99 %.1f µs over %d requests.', bench[:p50_us], bench[:p99_us], bench[:n]))

      if o[:json]
        say JSON.generate({ sdk: "ruby/#{SDK_VERSION}", rows: rows })
      else
        mark = { 'ok' => '✓', 'warn' => '!', 'fail' => '✗', 'info' => '·' }
        say "Redme Shield doctor (Ruby #{SDK_VERSION})"
        rows.each do |r|
          say format('  %s %-14s %s', mark[r[:level]], r[:area], r[:msg])
          say "      -> #{r[:fix]}" unless r[:fix].empty?
        end
      end
      rows.any? { |r| r[:level] == 'fail' } ? 1 : 0
    end

    # Functional self-test and timing on a throw-away engine (no settings from the project, no network).
    def self.self_test(n = 20_000)
      saved = ENV.select { |k, _| k.start_with?('REDME_SHIELD_') }
      saved.each_key { |k| ENV.delete(k) }
      s = Shield.new(seed: SecureRandom.hex(16), background: false, logger: ->(*) {})
      mw = Middleware.new(->(_env) { [200, {}, []] }, shield: s)
      ua = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'
      envs = Array.new(512) do |i|
        { 'REQUEST_METHOD' => 'GET', 'SCRIPT_NAME' => '', 'PATH_INFO' => '/api/orders', 'QUERY_STRING' => "id=#{i}", 'REMOTE_ADDR' => "198.51.#{i >> 8}.#{i & 255}",
          'HTTP_HOST' => 'app.example.com', 'HTTP_USER_AGENT' => ua, 'HTTP_COOKIE' => 'sid=abc', 'HTTP_ACCEPT' => 'text/html' }
      end
      2000.times { |i| mw.call(envs[i & 511]) }
      t = Array.new(n) do |i|
        t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC, :float_microsecond)
        mw.call(envs[i & 511])
        Process.clock_gettime(Process::CLOCK_MONOTONIC, :float_microsecond) - t0
      end.sort
      checks = []
      d = s.decide_request(path: '/.env', client_ip: '203.0.113.10', host: 'app.example.com')
      checks << ['decoy path answers with a canary', !d.nil? && d.status == 200 && d.body.match?(/[a-z][a-z0-9]{3}_[0-9a-f]{32}/)]
      checks << ['ordinary request passes', s.decide_request(path: '/api/orders', client_ip: '198.51.100.7').nil?]
      checks << ['prober is refused afterwards', s.decide_request(path: '/api/orders', client_ip: '203.0.113.10')&.status == 403]
      forged = "#{s.mint_canary('198.51.100.8', 'env')[0...-4]}0000"
      checks << ['forged canary is ignored', s.decide_request(path: '/api', client_ip: '198.51.100.8', headers: { 'authorization' => "Bearer #{forged}" }).nil?]
      checks << ['a known crawler address is let through', s.decide_request(path: '/.env', client_ip: '66.249.66.1').nil?]
      g = Shield.new(seed: 'doctor-self-test-seed-000', background: false, logger: ->(*) {}, extra_decoys: { '/admin/login' => 'env' }, real_path: ->(path) { path == '/admin/login' })
      checks << ['a path the application serves is never a decoy (a decoy rule on a real route passes)', g.decide_request(path: '/admin/login', client_ip: '203.0.113.11').nil? && !g.blocked(ip: '203.0.113.11')]
      { n: n, p50_us: t[n >> 1], p99_us: t[(n * 0.99).floor], checks: checks }
    ensure
      saved&.each { |k, v| ENV[k] = v }
    end
  end
end
