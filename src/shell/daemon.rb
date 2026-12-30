# frozen_string_literal: true

module Shell::Commands::Daemon
  def cmd_restart
    ids = target_ids
    names = ids.map { |i| i[0,8] }.join(", ")
    print "  \e[33mRestart daemon on #{names}? [y/N]\e[0m "
    confirm = $stdin.gets&.chomp
    return unless confirm&.downcase == "y"

    ids.each do |cid|
      reply = request(cid, "daemon_restart", nil, timeout: 5)
      if reply && reply.payload
        p = reply.payload
        p[:error] ? say("[#{cid[0,8]}] #{p[:error]}") : say("[#{cid[0,8]}] #{p[:status]}")
      else
        say "[#{cid[0,8]}] sent restart (client will reconnect)"
      end
    end
  end

  def cmd_migrate(rest)
    return puts COMMAND_HELP["migrate"] if ["-h", "--help", "?"].include?(rest&.strip)
    return say("migrate requires a single client") if multi_target?
    path = rest&.strip
    return say("usage: migrate <target-path>  (e.g. /opt/shisa/client)") if path.nil? || path.empty?

    sid = target_ids.first
    return say("client offline") unless sid

    print "  \e[33mMigrate daemon to #{path}? [y/N]\e[0m "
    confirm = $stdin.gets&.chomp
    return unless confirm&.downcase == "y"

    reply = request(sid, "daemon_migrate", { path: path }, timeout: 15)
    if reply && reply.payload
      p = reply.payload
      p[:error] ? say("migrate: #{p[:error]}") : say(p[:status].to_s)
    else
      say "sent migrate (client will reconnect from #{path})"
    end
  end

  def cmd_kill_daemon
    ids = target_ids
    names = ids.map { |i| i[0,8] }.join(", ")
    print "  \e[31mKill daemon on #{names}? This will NOT restart. [y/N]\e[0m "
    confirm = $stdin.gets&.chomp
    return unless confirm&.downcase == "y"

    ids.each do |cid|
      reply = request(cid, "daemon_kill", nil, timeout: 5)
      if reply && reply.payload
        say "[#{cid[0,8]}] #{reply.payload[:status]}"
      else
        say "[#{cid[0,8]}] sent kill"
      end
    end
  end

  def cmd_daemonize(rest)
    return puts COMMAND_HELP["daemonize"] if ["-h", "--help", "?"].include?(rest&.strip)
    ids = target_ids
    opts = {}
    args = rest&.split || []
    i = 0
    while i < args.size
      case args[i]
      when "--log", "-l"
        opts[:log] = args[i + 1]; i += 2
      when "--pidfile", "-p"
        opts[:pidfile] = args[i + 1]; i += 2
      else
        i += 1
      end
    end

    names = ids.map { |i| i[0,8] }.join(", ")
    print "  \e[33mDaemonize #{names}? Current process will exit and restart detached. [y/N]\e[0m "
    confirm = $stdin.gets&.chomp
    return unless confirm&.downcase == "y"

    payload = opts.empty? ? nil : opts
    ids.each do |cid|
      reply = request(cid, "daemon_daemonize", payload, timeout: 5)
      if reply && reply.payload
        p = reply.payload
        if p[:error]
          say "[#{cid[0,8]}] #{p[:error]}"
        else
          pid = p[:pid]
          log = p[:log]
          say "[#{cid[0,8]}] daemonized (pid #{pid}, log: #{log})"
        end
      else
        say "[#{cid[0,8]}] sent daemonize (client will reconnect)"
      end
    end
  end
end
