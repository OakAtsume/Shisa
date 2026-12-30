# frozen_string_literal: true

module Shell::Commands::Sysadmin
  def cmd_ps(rest)
    filter = rest&.strip
    payload = filter && !filter.empty? ? { filter: filter } : nil

    if multi_target?
      print_multi(parallel_request("sys_ps", payload, timeout: 15)) do |r|
        p = r.payload
        next ["error: #{p[:error]}"] if p&.dig(:error)
        procs = p&.dig(:processes)
        next ["(no data)"] unless procs
        lines = [format("%-12s %7s %5s %5s %9s  %s", "USER", "PID", "%CPU", "%MEM", "RSS", "COMMAND")]
        procs.each do |pr|
          lines << format("%-12s %7s %5s %5s %9s  %s",
            pr[:user].to_s[0,12], pr[:pid], pr[:cpu], pr[:mem],
            fmt_bytes((pr[:rss].to_i rescue 0) * 1024), pr[:command].to_s[0,50])
        end
        lines
      end
    else
      reply = request(target_ids.first, "sys_ps", payload, timeout: 15)
      return unless reply
      p = reply.payload
      return say("ps: #{p[:error]}") if p&.dig(:error)
      procs = p&.dig(:processes)
      return unless procs
      fmt = "  %-12s %7s %5s %5s %9s  %s"
      lines = []
      lines << format(fmt, "USER", "PID", "%CPU", "%MEM", "RSS", "COMMAND")
      lines << "  " + "-" * 72
      procs.each do |pr|
        lines << format(fmt, pr[:user].to_s[0,12], pr[:pid], pr[:cpu], pr[:mem],
          fmt_bytes((pr[:rss].to_i rescue 0) * 1024), pr[:command].to_s[0,50])
      end
      paged(lines)
    end
  end

  def cmd_top
    ids = target_ids
    ids.each do |cid|
      reply = request(cid, "sys_top", nil, timeout: 10)
      unless reply
        puts "\e[90m[#{cid[0,8]}]\e[0m \e[31mtimeout\e[0m" if ids.size > 1
        next
      end
      p = reply.payload
      next say("top: #{p[:error]}") if p&.dig(:error)
      next unless p

      puts "\e[90m[#{cid[0,8]}]\e[0m" if ids.size > 1
      puts
      puts "  \e[1mUptime:\e[0m #{fmt_uptime(p[:uptime].to_f)}    " \
           "\e[1mLoad:\e[0m #{p[:load_1]} #{p[:load_5]} #{p[:load_15]}    " \
           "\e[1mCPUs:\e[0m #{p[:cpu_count]}"
      puts

      cpu = p[:cpu_percent].to_f
      puts "  \e[1mCPU:\e[0m  #{bar(cpu)}  #{'%5.1f' % cpu}%"

      mt = p[:mem_total].to_f; mu = p[:mem_used].to_f
      mp = mt > 0 ? (mu / mt * 100) : 0
      puts "  \e[1mMem:\e[0m  #{bar(mp)}  #{'%5.1f' % mp}%  (#{fmt_bytes(mu)} / #{fmt_bytes(mt)})"

      st = p[:swap_total].to_f
      if st > 0
        su = p[:swap_used].to_f
        sp = st > 0 ? (su / st * 100) : 0
        puts "  \e[1mSwap:\e[0m #{bar(sp)}  #{'%5.1f' % sp}%  (#{fmt_bytes(su)} / #{fmt_bytes(st)})"
      end

      disks = p[:disks]
      if disks && !disks.empty?
        puts
        puts "  \e[1mDisk:\e[0m"
        disks.each do |d|
          pct = d[:percent].to_f rescue 0
          puts "    %-14s #{bar(pct, 16)}  %5.1f%%  (%s / %s)" % [
            d[:mount].to_s[0,14], pct, fmt_bytes(d[:used].to_i), fmt_bytes(d[:total].to_i)]
        end
      end
      puts
    end
  end

  def cmd_df
    reply = request(target_ids.first, "exec", { cmd: "df -h --output=target,fstype,size,used,avail,pcent 2>/dev/null || df -h" }, timeout: 10)
    return unless reply
    p = reply.payload
    return say("df: #{p[:error] || p[:stderr]}") if p&.dig(:error) || (p&.dig(:exit_code).to_i != 0 && p[:stderr] && !p[:stderr].to_s.empty?)
    puts p[:stdout].to_s
  end

  def cmd_free
    reply = request(target_ids.first, "exec", { cmd: "free -h 2>/dev/null || { echo 'Mem:'; head -5 /proc/meminfo; }" }, timeout: 10)
    return unless reply
    p = reply.payload
    puts p[:stdout].to_s
  end

  def cmd_du(rest)
    path = rest&.strip
    path = "." if path.nil? || path.empty?
    reply = request(target_ids.first, "exec", { cmd: "du -sh #{shell_escape(path)} 2>&1" }, timeout: 30)
    return unless reply
    p = reply.payload
    puts p[:stdout].to_s
  end

  def cmd_reboot
    ids = target_ids
    names = ids.map { |i| i[0,8] }.join(", ")
    print "  \e[31mReboot #{names}? [y/N]\e[0m "
    confirm = $stdin.gets&.chomp
    return unless confirm&.downcase == "y"
    ids.each do |cid|
      reply = request(cid, "sys_reboot", nil, timeout: 5)
      status = reply&.payload&.dig(:status) || "no response"
      say "[#{cid[0,8]}] #{status}"
    end
  end

  def cmd_shutdown
    ids = target_ids
    names = ids.map { |i| i[0,8] }.join(", ")
    print "  \e[31mShutdown #{names}? [y/N]\e[0m "
    confirm = $stdin.gets&.chomp
    return unless confirm&.downcase == "y"
    ids.each do |cid|
      reply = request(cid, "sys_shutdown", nil, timeout: 5)
      status = reply&.payload&.dig(:status) || "no response"
      say "[#{cid[0,8]}] #{status}"
    end
  end
end
