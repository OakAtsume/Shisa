# frozen_string_literal: true

module Shell::Commands::Services
  def cmd_service(rest)
    return puts COMMAND_HELP["service"] if ["-h", "--help", "?"].include?(rest&.strip)
    sub, args = rest&.split(" ", 2) || [nil, nil]
    case sub&.downcase
    when "list", "ls", nil
      filter = args&.strip
      payload = filter && !filter.empty? ? { filter: filter } : nil

      if multi_target?
        print_multi(parallel_request("svc_list", payload, timeout: 15)) do |r|
          p = r.payload
          next ["error: #{p[:error]}"] if p&.dig(:error)
          svcs = p&.dig(:services)
          next ["(no services)"] unless svcs && !svcs.empty?
          lines = [format("%-28s %-8s %-8s  %s", "SERVICE", "ACTIVE", "SUB", "DESCRIPTION")]
          svcs.each do |s|
            active_color = s[:active].to_s == "active" ? "\e[32m" : "\e[31m"
            lines << format("%-28s #{active_color}%-8s\e[0m %-8s  %s",
              s[:name].to_s[0,28], s[:active], s[:sub], s[:description].to_s[0,40])
          end
          lines
        end
      else
        reply = request(target_ids.first, "svc_list", payload, timeout: 15)
        return unless reply
        p = reply.payload
        return say("service: #{p[:error]}") if p&.dig(:error)
        svcs = p&.dig(:services)
        return say("no services") unless svcs && !svcs.empty?
        fmt = "  %-28s %-8s %-8s  %s"
        lines = []
        lines << format(fmt, "SERVICE", "ACTIVE", "SUB", "DESCRIPTION")
        lines << "  " + "-" * 76
        svcs.each do |s|
          active_color = s[:active].to_s == "active" ? "\e[32m" : "\e[31m"
          lines << format("  %-28s #{active_color}%-8s\e[0m %-8s  %s",
            s[:name].to_s[0,28], s[:active], s[:sub], s[:description].to_s[0,40])
        end
        paged(lines)
      end

    when "status"
      unit = args&.strip
      return say("usage: service status <unit>") unless unit && !unit.empty?
      return say("service status requires a single client") if multi_target?

      reply = request(target_ids.first, "svc_status", { unit: unit }, timeout: 10)
      return unless reply
      p = reply.payload
      return say("service: #{p[:error]}") if p&.dig(:error)
      puts p[:output].to_s

    when "start", "stop", "restart", "reload", "enable", "disable"
      unit = args&.strip
      return say("usage: service #{sub} <unit>") unless unit && !unit.empty?

      if %w[stop disable].include?(sub) || sub == "restart"
        action_label = sub == "restart" ? "Restart" : sub.capitalize
        ids = target_ids
        names = ids.map { |i| i[0,8] }.join(", ")
        print "  \e[33m#{action_label} #{unit} on #{names}? [y/N]\e[0m "
        confirm = $stdin.gets&.chomp
        return unless confirm&.downcase == "y"
      end

      ids = target_ids
      ids.each do |cid|
        reply = request(cid, "svc_action", { action: sub, unit: unit }, timeout: 15)
        prefix = ids.size > 1 ? "[#{cid[0,8]}] " : ""
        if reply && reply.payload
          p = reply.payload
          if p[:error]
            say "#{prefix}#{p[:error]}"
          elsif p[:exit_code].to_i == 0
            say "#{prefix}#{sub} #{unit}: ok"
          else
            out = p[:stderr]&.to_s
            out = p[:stdout].to_s if out.nil? || out.empty?
            say "#{prefix}#{sub} #{unit}: failed (exit #{p[:exit_code]})"
            say "#{prefix}  #{out.strip}" if out && !out.strip.empty?
          end
        else
          say "#{prefix}timeout"
        end
      end

    when "install"
      if args&.strip =~ /\A(-h|--help|\?)\z/
        puts <<~TXT

          \e[1mservice install\e[0m — install shisa-client as a systemd service

          \e[1mOptions:\e[0m
            --name <name>       unit name            (default: shisa)
            --user <user>       run as this user     (default: root)
            --host <host>       server address       (default: 127.0.0.1)
            --port <port>       server port          (default: 8081)
            --workdir <path>    working directory     (default: binary's directory)
            --description <txt> unit description     (default: Shisa Daemon)

          \e[1mExample:\e[0m
            service install --name shisa --user nobody --port 9090

          \e[1mWorkflow:\e[0m
            escalate sudo              # get root privileges
            migrate /usr/local/bin/shisa  # move binary to system path
            service install             # write unit file + daemon-reload
            service enable shisa      # start on boot
            service start shisa       # start now

        TXT
        return
      end

      return say("service install requires a single client") if multi_target?
      sid = target_ids.first
      return say("client offline") unless sid

      payload = {}
      if args
        parts = args.split
        parts.each_with_index do |a, i|
          case a
          when "--name"        then payload[:name] = parts[i + 1] if parts[i + 1]
          when "--user"        then payload[:user] = parts[i + 1] if parts[i + 1]
          when "--host"        then payload[:host] = parts[i + 1] if parts[i + 1]
          when "--port"        then payload[:port] = parts[i + 1] if parts[i + 1]
          when "--workdir"     then payload[:working_dir] = parts[i + 1] if parts[i + 1]
          when "--description" then payload[:description] = parts[i + 1] if parts[i + 1]
          end
        end
      end

      reply = request(sid, "service_install", payload, timeout: 15)
      return unless reply
      p = reply.payload
      if p&.dig(:error)
        say "install: #{p[:error]}"
      else
        say p[:status].to_s
        puts
        puts "  \e[90mUnit file:\e[0m"
        p[:unit].to_s.each_line { |l| puts "    #{l}" }
        puts
        say "next steps:"
        p[:commands]&.each { |c| puts "    #{c}" }
      end

    else
      puts <<~TXT
        service [list] [filter]        list systemd services
        service status <unit>          show detailed unit status
        service start <unit>           start a service
        service stop <unit>            stop a service (confirmation)
        service restart <unit>         restart a service (confirmation)
        service reload <unit>          reload a service
        service enable <unit>          enable on boot
        service disable <unit>         disable on boot (confirmation)
        service install [--name N] [--user U]  install shisa-client as systemd service
      TXT
    end
  end

  def cmd_cron(rest)
    return puts COMMAND_HELP["cron"] if ["-h", "--help", "?"].include?(rest&.strip)
    sub, args = rest&.split(" ", 2) || [nil, nil]
    case sub&.downcase
    when nil, "list", "ls"
      user = args&.strip
      payload = user && !user.empty? ? { user: user } : nil

      if multi_target?
        print_multi(parallel_request("cron_list", payload, timeout: 10)) do |r|
          p = r.payload
          next ["error: #{p[:error]}"] if p&.dig(:error)
          entries = p&.dig(:entries)
          next ["(empty)"] unless entries && !entries.empty?
          entries.map.with_index { |e, i| format("%3d  %s", i, e) }
        end
      else
        reply = request(target_ids.first, "cron_list", payload, timeout: 10)
        return unless reply
        p = reply.payload
        return say("cron: #{p[:error]}") if p&.dig(:error)
        entries = p&.dig(:entries)
        return say("crontab is empty") unless entries && !entries.empty?
        lines = entries.map.with_index { |e, i| format("  %3d  %s", i, e) }
        paged(lines)
      end

    when "add"
      entry = args&.strip
      return say("usage: cron add <min> <hr> <dom> <mon> <dow> <command>") unless entry && !entry.empty?

      ids = target_ids
      ids.each do |cid|
        reply = request(cid, "cron_add", { entry: entry }, timeout: 10)
        if reply && reply.payload
          p = reply.payload
          prefix = ids.size > 1 ? "[#{cid[0,8]}] " : ""
          p[:error] ? say("#{prefix}cron add: #{p[:error]}") : say("#{prefix}#{p[:status]}")
        end
      end

    when "remove", "rm", "delete"
      idx = args&.strip&.to_i
      return say("usage: cron remove <index>") unless idx
      return say("cron remove requires a single client") if multi_target?

      reply = request(target_ids.first, "cron_remove", { index: idx }, timeout: 10)
      return unless reply
      p = reply.payload
      p&.dig(:error) ? say("cron remove: #{p[:error]}") : say(p[:status].to_s)

    else
      puts <<~TXT
        cron [list] [user]             list cron entries (with index numbers)
        cron add <entry>               add a cron entry (full cron line)
        cron remove <index>            remove entry by index number
      TXT
    end
  end

  def cmd_journal(rest)
    opts = {}
    args = rest&.split || []

    i = 0
    while i < args.size
      case args[i]
      when "-u", "--unit"
        opts[:unit] = args[i + 1]; i += 2
      when "-g", "--grep"
        opts[:grep] = args[i + 1]; i += 2
      when "-n", "--lines"
        opts[:lines] = args[i + 1].to_i; i += 2
      when "-p", "--priority"
        opts[:priority] = args[i + 1]; i += 2
      when "--since"
        opts[:since] = args[i + 1]; i += 2
      when "-b", "--boot"
        opts[:boot] = (args[i + 1] =~ /^-/ || i + 1 >= args.size) ? "0" : args[i += 1]
        i += 1
      when "-h", "--help"
        puts <<~TXT
          journal [-u unit] [-g grep] [-n lines] [-p priority] [--since time] [-b boot]

            -u, --unit <name>      filter by systemd unit (e.g., nginx, sshd)
            -g, --grep <pattern>   filter by regex pattern
            -n, --lines <N>        number of lines (default 100)
            -p, --priority <P>     filter by priority (emerg..debug, or 0..7)
            --since <time>         show entries since (e.g., "1 hour ago", "today")
            -b, --boot [N]         show entries from boot N (default: current)
        TXT
        return
      else
        opts[:unit] ||= args[i]
        i += 1
      end
    end

    payload = opts.empty? ? nil : opts

    if multi_target?
      print_multi(parallel_request("journal_query", payload, timeout: 30)) do |r|
        p = r.payload
        next ["error: #{p[:error]}"] if p&.dig(:error)
        lines = p&.dig(:lines)
        next ["(empty)"] unless lines && !lines.empty?
        lines.map(&:to_s)
      end
    else
      reply = request(target_ids.first, "journal_query", payload, timeout: 30)
      return unless reply
      p = reply.payload
      return say("journal: #{p[:error]}") if p&.dig(:error)
      lines = p&.dig(:lines)
      return say("no log entries") unless lines && !lines.empty?
      paged(lines.map(&:to_s))
    end
  end

  def cmd_watch(rest)
    return puts COMMAND_HELP["watch"] if ["-h", "--help", "?"].include?(rest&.strip)
    args = rest&.split || []
    return say("usage: watch [-n sec] <command>") if args.empty?

    interval = 2
    cmd = rest
    if args[0] == "-n" && args.size > 2
      interval = [args[1].to_i, 1].max
      cmd = args[2..].join(" ")
    end

    sid = target_ids.first
    return say("client offline") unless sid

    begin
      loop do
        system("clear") || print("\e[2J\e[H")
        label = @target ? @target[0, 12] : "@#{@group}"
        puts "  \e[7m Every #{interval}s: #{cmd} on #{label} \e[0m"
        puts

        reply = request(sid, "exec", { cmd: cmd }, timeout: interval + 10)
        if reply && reply.payload
          p = reply.payload
          out = p[:stdout]&.to_s
          err = p[:stderr]&.to_s
          puts out if out && !out.empty?
          $stderr.puts "\e[31m#{err}\e[0m" if err && !err.empty?
        else
          puts "  \e[31m(timeout)\e[0m"
        end

        sleep interval
      end
    rescue Interrupt
      say "watch stopped"
    end
  end

  def cmd_find(rest)
    return puts COMMAND_HELP["find"] if ["-h", "--help", "?"].include?(rest&.strip)
    args_list = rest&.split || []
    payload = {}

    i = 0
    while i < args_list.size
      case args_list[i]
      when "-name"                    then payload[:name] = args_list[i + 1]; i += 2
      when "-type"                    then payload[:type] = args_list[i + 1]; i += 2
      when "-size"                    then payload[:size] = args_list[i + 1]; i += 2
      when "-mtime"                   then payload[:mtime] = args_list[i + 1]; i += 2
      when "-maxdepth", "--depth"     then payload[:maxdepth] = args_list[i + 1].to_i; i += 2
      else
        payload[:path] ||= args_list[i]
        i += 1
      end
    end

    if multi_target?
      print_multi(parallel_request("find_files", payload.empty? ? nil : payload, timeout: 30)) do |r|
        p = r.payload
        next ["error: #{p[:error]}"] if p&.dig(:error)
        files = p&.dig(:files)
        next ["(no results)"] unless files && !files.empty?
        files.map(&:to_s)
      end
    else
      reply = request(target_ids.first, "find_files", payload.empty? ? nil : payload, timeout: 30)
      return unless reply
      p = reply.payload
      return say("find: #{p[:error]}") if p&.dig(:error)
      files = p&.dig(:files)
      return say("no results") unless files && !files.empty?
      paged(files.map { |f| "  #{f}" })
    end
  end

  def cmd_pkg(rest)
    return puts COMMAND_HELP["pkg"] if ["-h", "--help", "?"].include?(rest&.strip)
    sub, args = rest&.split(" ", 2) || [nil, nil]
    case sub&.downcase
    when "list", "ls", nil
      if multi_target?
        print_multi(parallel_request("pkg_action", { action: "list" }, timeout: 30)) do |r|
          p = r.payload
          next ["error: #{p[:error]}"] if p&.dig(:error)
          out = p[:stdout]&.to_s
          next ["(no output)"] unless out && !out.empty?
          ["[#{p[:manager]}]"] + out.lines.first(20).map(&:chomp)
        end
      else
        reply = request(target_ids.first, "pkg_action", { action: "list" }, timeout: 30)
        return unless reply
        p = reply.payload
        return say("pkg: #{p[:error]}") if p&.dig(:error)
        out = p[:stdout]&.to_s
        return say("no output") unless out && !out.empty?
        say "package manager: #{p[:manager]}"
        paged(out.lines.map(&:chomp))
      end

    when "search"
      package = args&.strip
      return say("usage: pkg search <name>") unless package && !package.empty?
      reply = request(target_ids.first, "pkg_action", { action: "search", package: package }, timeout: 30)
      return unless reply
      p = reply.payload
      return say("pkg: #{p[:error]}") if p&.dig(:error)
      out = p[:stdout]&.to_s
      return say("no results") unless out && !out.empty?
      paged(out.lines.map(&:chomp))

    when "install"
      package = args&.strip
      return say("usage: pkg install <name>") unless package && !package.empty?
      ids = target_ids
      names = ids.map { |i| i[0, 8] }.join(", ")
      print "  \e[33mInstall '#{package}' on #{names}? [y/N]\e[0m "
      confirm = $stdin.gets&.chomp
      return unless confirm&.downcase == "y"

      ids.each do |cid|
        reply = request(cid, "pkg_action", { action: "install", package: package }, timeout: 120)
        prefix = ids.size > 1 ? "[#{cid[0, 8]}] " : ""
        if reply && reply.payload
          p = reply.payload
          if p[:error]
            say "#{prefix}#{p[:error]}"
          elsif p[:exit_code].to_i == 0
            say "#{prefix}installed #{package}"
          else
            err = p[:stderr]&.to_s&.strip
            say "#{prefix}install failed (exit #{p[:exit_code]})"
            say "#{prefix}  #{err}" if err && !err.empty?
          end
        else
          say "#{prefix}timeout"
        end
      end

    when "remove", "uninstall"
      package = args&.strip
      return say("usage: pkg remove <name>") unless package && !package.empty?
      ids = target_ids
      names = ids.map { |i| i[0, 8] }.join(", ")
      print "  \e[31mRemove '#{package}' from #{names}? [y/N]\e[0m "
      confirm = $stdin.gets&.chomp
      return unless confirm&.downcase == "y"

      ids.each do |cid|
        reply = request(cid, "pkg_action", { action: "remove", package: package }, timeout: 120)
        prefix = ids.size > 1 ? "[#{cid[0, 8]}] " : ""
        if reply && reply.payload
          p = reply.payload
          if p[:error]
            say "#{prefix}#{p[:error]}"
          elsif p[:exit_code].to_i == 0
            say "#{prefix}removed #{package}"
          else
            err = p[:stderr]&.to_s&.strip
            say "#{prefix}remove failed (exit #{p[:exit_code]})"
            say "#{prefix}  #{err}" if err && !err.empty?
          end
        else
          say "#{prefix}timeout"
        end
      end

    when "update"
      ids = target_ids
      ids.each do |cid|
        reply = request(cid, "pkg_action", { action: "update" }, timeout: 120)
        prefix = ids.size > 1 ? "[#{cid[0, 8]}] " : ""
        if reply && reply.payload
          p = reply.payload
          if p[:error]
            say "#{prefix}#{p[:error]}"
          else
            say "#{prefix}update complete" if p[:exit_code].to_i == 0
          end
        else
          say "#{prefix}timeout"
        end
      end

    when "upgrade"
      ids = target_ids
      names = ids.map { |i| i[0, 8] }.join(", ")
      print "  \e[33mUpgrade all packages on #{names}? [y/N]\e[0m "
      confirm = $stdin.gets&.chomp
      return unless confirm&.downcase == "y"

      ids.each do |cid|
        reply = request(cid, "pkg_action", { action: "upgrade" }, timeout: 300)
        prefix = ids.size > 1 ? "[#{cid[0, 8]}] " : ""
        if reply && reply.payload
          p = reply.payload
          if p[:error]
            say "#{prefix}#{p[:error]}"
          elsif p[:exit_code].to_i == 0
            say "#{prefix}upgrade complete"
          else
            say "#{prefix}upgrade failed (exit #{p[:exit_code]})"
          end
        else
          say "#{prefix}timeout"
        end
      end

    when "info"
      package = args&.strip
      return say("usage: pkg info <name>") unless package && !package.empty?
      reply = request(target_ids.first, "pkg_action", { action: "info", package: package }, timeout: 15)
      return unless reply
      p = reply.payload
      return say("pkg: #{p[:error]}") if p&.dig(:error)
      puts p[:stdout].to_s

    else
      puts <<~TXT
        pkg [list]               list installed packages
        pkg search <name>        search for packages
        pkg install <name>       install a package (confirmation)
        pkg remove <name>        remove a package (confirmation)
        pkg update               update package index
        pkg upgrade              upgrade all packages (confirmation)
        pkg info <name>          show package details
      TXT
    end
  end
end
