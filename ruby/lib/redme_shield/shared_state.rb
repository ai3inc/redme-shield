# frozen_string_literal: true

require 'digest'
require 'fileutils'

module RedmeShield
  # Optional (REDME_SHIELD_STATE_DIR / state_dir:): lets the worker processes of one server share their quarantine.
  # Each quarantined address is an empty file whose modification time is the moment the quarantine ends, so asking
  # "is this address quarantined by another worker?" is one stat() call.
  #
  # The directory must be a real directory owned by the server's user with mode 0700 (a symbolic link, another owner
  # or a directory other users can enter is refused, and the engine then runs with per-process state only). At most
  # MAX_ENTRIES files are kept: beyond that, expired ones are removed and then the ones that expire soonest.
  class SharedState
    MAX_ENTRIES = 8192

    attr_reader :dir, :error

    def initialize(dir)
      @dir = File.join(dir.to_s.sub(%r{/+\z}, ''), 'q')
      @ok = nil
      @error = nil
      @adds = 0
    end

    def usable?
      return @ok unless @ok.nil?

      FileUtils.mkdir_p(@dir, mode: 0o700)
      st = File.lstat(@dir)
      raise 'the state directory is not a directory (a symbolic link is not followed)' unless st.directory?
      raise 'the state directory belongs to another user' unless st.uid == Process.euid
      raise 'the state directory can be accessed by other users (expected mode 0700)' unless (st.mode & 0o077).zero?

      @ok = true
    rescue StandardError => e
      @error = e.message.to_s[0, 120]
      warn("[redme-shield] The state directory cannot be used (#{@error}). Quarantine is kept per process until this is fixed.") unless RedmeShield.env_flag(ENV['REDME_SHIELD_QUIET'])
      @ok = false
    end

    # What the directory looks like to this user, without making or changing anything: [state, owner uid, mode] where
    # state is :missing, :notdir, :foreign (another user's), :loose (others can enter it) or :ok.
    def peek
      st = File.lstat(@dir)
      return [:notdir, st.uid, st.mode & 0o777] unless st.directory?
      return [:foreign, st.uid, st.mode & 0o777] unless st.uid == Process.euid
      return [:loose, st.uid, st.mode & 0o777] unless (st.mode & 0o077).zero?

      [:ok, st.uid, st.mode & 0o777]
    rescue Errno::ENOENT, Errno::ENOTDIR
      [:missing, nil, 0]
    rescue Errno::EACCES, Errno::EPERM
      # Behind a directory of another user that this user may not enter.
      parent = begin
        File.lstat(File.dirname(@dir))
      rescue StandardError
        nil
      end
      [:foreign, parent&.uid, parent ? parent.mode & 0o777 : 0]
    end

    def path(key)
      File.join(@dir, Digest::SHA256.hexdigest(key)[0, 40])
    end

    def put(key, ttl_ms)
      return unless usable?

      p = path(key)
      at = Time.now + (ttl_ms / 1000.0)
      File.open(p, File::WRONLY | File::CREAT | File::NOFOLLOW, 0o600) {}
      File.utime(at, at, p)
      @adds += 1
      sweep if (@adds % 256).zero?
    rescue StandardError
      nil
    end

    # Milliseconds the quarantine of `key` still lasts, or nil.
    def remaining_ms(key)
      return nil unless usable?

      left = File.mtime(path(key)) - Time.now
      left.positive? ? left * 1000.0 : nil
    rescue StandardError
      nil
    end

    def drop(key)
      File.delete(path(key)) if usable?
    rescue StandardError
      nil
    end

    def sweep
      now = Time.now
      kept = []
      Dir.each_child(@dir) do |name|
        p = File.join(@dir, name)
        m = begin
          File.mtime(p)
        rescue StandardError
          next
        end
        if m <= now
          File.delete(p)
        else
          kept << [m, p]
        end
      rescue StandardError
        next
      end
      return if kept.length <= MAX_ENTRIES

      kept.sort.first(kept.length - (MAX_ENTRIES * 3 / 4)).each do |_m, p|
        File.delete(p)
      rescue StandardError
        next
      end
    rescue StandardError
      nil
    end
  end
end
