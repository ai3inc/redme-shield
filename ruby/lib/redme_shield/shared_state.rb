# frozen_string_literal: true

require 'digest'
require 'fileutils'

module RedmeShield
  # Optional (REDME_SHIELD_STATE_DIR / state_dir:): lets the worker processes of one server share their quarantine.
  # Each quarantined address is an empty file whose modification time is the moment the quarantine ends, so asking
  # "is this address quarantined by another worker?" is one lstat() call.
  #
  # The directory you name must be a real directory (not a symbolic link) owned by the server's user that group and
  # others cannot write to. The folder `q` inside it must be owned by the same user with mode 0700. Anything else is
  # refused, and the engine then runs with per-process state only. A file is an entry only if it is an ordinary,
  # empty file of the server's user; no entry counts for longer than the longest quarantine the engine itself sets
  # (MAX_QUARANTINE_MS). At most MAX_ENTRIES files are kept: beyond that, expired ones are removed and then the ones
  # that expire soonest.
  class SharedState
    MAX_ENTRIES = 8192
    RECHECK_S = 60 # a directory that was good is looked at again after this long

    attr_reader :dir, :error

    def initialize(dir)
      @root = dir.to_s.sub(%r{/+\z}, '')
      @root = '/' if @root.empty?
      @dir = File.join(@root, 'q')
      @ok = nil
      @error = nil
      @checked = 0.0
      @adds = 0
    end

    def usable?
      unless @ok.nil?
        return @ok unless @ok && mono - @checked >= RECHECK_S
      end
      FileUtils.mkdir_p(@root, mode: 0o700)
      check_root(File.lstat(@root))
      FileUtils.mkdir_p(@dir, mode: 0o700) # nothing is made inside a directory that was refused
      check_entries_dir(File.lstat(@dir))
      @checked = mono
      @ok = true
    rescue StandardError => e
      @error = e.message.to_s[0, 120]
      warn("[redme-shield] The state directory cannot be used (#{@error}). Quarantine is kept per process until this is fixed.") unless RedmeShield.env_flag(ENV['REDME_SHIELD_QUIET'])
      @ok = false
    end

    # What the directory looks like to this user, without making or changing anything: [state, owner uid, mode] where
    # state is :missing, :notdir (`q` is not a directory), :rootlink (the directory itself is not a real directory),
    # :foreign (another user's), :loose (others can enter `q`), :writable (group or others can write to the directory)
    # or :ok.
    def peek
      rst = File.lstat(@root)
      return [:rootlink, rst.uid, rst.mode & 0o777] unless rst.directory?
      return [:foreign, rst.uid, rst.mode & 0o777] unless rst.uid == Process.euid
      return [:writable, rst.uid, rst.mode & 0o777] unless (rst.mode & 0o022).zero?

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
      at = Time.now + ([ttl_ms.to_f, MAX_QUARANTINE_MS].min / 1000.0)
      File.open(p, File::WRONLY | File::CREAT | File::NOFOLLOW, 0o600) {}
      File.utime(at, at, p)
      @adds += 1
      sweep if (@adds % 256).zero?
    rescue StandardError
      nil
    end

    # Milliseconds the quarantine of `key` still lasts, or nil. Only an ordinary, empty file of this user is an entry
    # (a link, a directory, another user's file is not, and is ignored). An entry that claims to last longer than the
    # longest quarantine counts for that long, and its time is set back so that it ends.
    def remaining_ms(key)
      return nil unless usable?

      p = path(key)
      st = File.lstat(p)
      return nil unless st.file? && st.uid == Process.euid && st.size.zero?

      left = (st.mtime - Time.now) * 1000.0
      return nil unless left.positive? && left.finite?
      return left if left <= MAX_QUARANTINE_MS

      at = Time.now + (MAX_QUARANTINE_MS / 1000.0)
      File.utime(at, at, p)
      MAX_QUARANTINE_MS.to_f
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
      limit = now + (MAX_QUARANTINE_MS / 1000.0)
      kept = []
      Dir.each_child(@dir) do |name|
        p = File.join(@dir, name)
        m = begin
          File.lstat(p).mtime
        rescue StandardError
          next
        end
        if m <= now || m > limit # over: not an entry this engine wrote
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

    private

    def mono
      Process.clock_gettime(Process::CLOCK_MONOTONIC)
    end

    def check_root(st)
      raise 'the state directory is not a directory (a symbolic link is not followed)' unless st.directory?
      raise 'the state directory belongs to another user' unless st.uid == Process.euid
      raise 'the state directory can be written to by other users (expected mode 0755 or tighter)' unless (st.mode & 0o022).zero?
    end

    def check_entries_dir(st)
      raise 'the state directory is not a directory (a symbolic link is not followed)' unless st.directory?
      raise 'the state directory belongs to another user' unless st.uid == Process.euid
      raise 'the state directory can be accessed by other users (expected mode 0700)' unless (st.mode & 0o077).zero?
    end
  end
end
