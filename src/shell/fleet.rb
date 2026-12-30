# frozen_string_literal: true

module Shell::Commands::Fleet
  def cmd_use(rest)
    id = rest&.strip
    if id.nil? || id.empty?
      say "usage: use <id|alias|hostname|@group>"
      return
    end

    # Group targeting
    if id.start_with?("@")
      gname = id[1..]
      unless @storage.group_names.include?(gname)
        say "no group '#{gname}'"
        return
      end
      members = @storage.group_members(gname).select { |mid| socket_for_id(mid) }
      if members.empty?
        say "group '#{gname}' has no online members"
        return
      end
      @target = nil
      @group  = gname
      say "targeting group \e[1m@#{gname}\e[0m (#{members.size} online)"
      return
    end

    identity = resolve(id)
    return unless identity
    @group  = nil
    @target = identity

    sid = socket_for_id(identity)
    hostname = sid && @server.clients.dig(sid, :sysinfo, :hostname)&.to_s
    label = hostname && !hostname.empty? ? "#{identity[0,12]} (#{hostname})" : identity[0,12]
    say "selected \e[1m#{label}\e[0m"
  end

  def cmd_who
    clients = @server.clients.to_a
    if clients.empty?
      say "no clients connected"
      return
    end
    fmt = "  %1s %-16s %-20s %-12s %-10s %-18s %-8s %s"
    puts format(fmt, "", "KEY", "HOST", "HOSTNAME", "USER", "OS", "PING", "UPTIME")
    puts "  " + "-" * 104
    clients.each do |sid, c|
      host  = "#{c[:host][0]}:#{c[:host][1]}"
      info  = c[:sysinfo] || {}
      key_id = c[:key_id]&.to_s || "-"
      hname = (info[:hostname] || info["hostname"] || "-").to_s
      os    = (info[:os_name]  || info["os_name"]  || "-").to_s
      user  = (info[:sudo_user] || info["sudo_user"])&.to_s
      user  = nil if user == "unknown" || user.nil? || user.empty?
      user ||= "root" if (info[:pid] || info["pid"])&.to_s == "1"
      user ||= "-"
      identity = c[:key_id] || hwid_of(sid)
      marker = (@target && identity == @target) ? "*" : " "

      lat = c[:latency_ms]
      ping_str = lat ? "#{lat}ms" : "-"
      ping_color = if lat.nil? then ""
        elsif lat < 50 then "\e[32m"
        elsif lat < 150 then "\e[33m"
        else "\e[31m"
        end
      ping_str = "#{ping_color}#{ping_str}\e[0m" unless ping_color.empty?

      uptime_str = if c[:connected_at]
        fmt_uptime((Time.now - c[:connected_at]).to_i)
      else
        "-"
      end

      puts format(fmt, marker, key_id[0,16], host, hname[0,12], user[0,10], os[0,18], ping_str, uptime_str)
      ali = @storage.alias_for(identity)
      note = @storage.get_note(identity)
      extra = [ali ? "alias:#{ali}" : nil, note].compact
      puts "    \e[90m#{extra.join(" | ")}\e[0m" unless extra.empty?
    end
    puts
    say "#{clients.size} client(s) connected"
  end

  def cmd_broadcast(rest)
    if rest.nil? || rest.empty?
      say "usage: broadcast <message>"
      return
    end
    sent = @server.broadcast_event("message", { text: rest })
    say "sent to #{sent}/#{@server.clients.size} clients"
  end

  def cmd_kick(rest)
    id = rest&.strip
    hwid = id && resolve(id)
    return unless hwid
    sid = socket_for_hwid(hwid)
    return say("#{hwid[0,12]} is not connected") unless sid
    @target = nil if @target == hwid
    @server.disconnect(sid)
    say "kicked #{hwid[0,12]}"
  end

  def cmd_group(rest)
    return puts COMMAND_HELP["group"] if ["-h", "--help", "?"].include?(rest&.strip)
    sub, args = rest&.split(" ", 2) || [nil, nil]
    case sub&.downcase
    when "create", "new"
      name = args&.strip
      return say("usage: group create <name>") unless name && !name.empty?
      @storage.create_group(name)
      say "created group '#{name}'"

    when "delete", "rm"
      name = args&.strip
      return say("usage: group delete <name>") unless name && !name.empty?
      @storage.delete_group(name)
      say "deleted group '#{name}'"

    when "add"
      parts = args&.split(" ", 2)
      return say("usage: group add <name> <id>") unless parts && parts.size == 2
      gname, cid = parts
      hwid = resolve(cid)
      return unless hwid
      @storage.add_to_group(gname, hwid)
      say "added #{hwid[0,12]} to '#{gname}'"

    when "remove", "rem"
      parts = args&.split(" ", 2)
      return say("usage: group remove <name> <id>") unless parts && parts.size == 2
      gname, id = parts
      hwid = @storage.resolve_alias(id) || id
      @storage.remove_from_group(gname, hwid)
      say "removed from '#{gname}'"

    when "list", "ls", nil
      groups = @storage.groups
      if groups.empty?
        say "no groups defined"
      else
        groups.each do |name, members|
          online = members.count { |hwid| socket_for_hwid(hwid) }
          puts "  \e[1m@#{name}\e[0m  #{members.size} members (#{online} online)"
          members.each do |hwid|
            sid = socket_for_hwid(hwid)
            status = sid ? "\e[32monline\e[0m" : "\e[90moffline\e[0m"
            hostname = sid && @server.clients.dig(sid, :sysinfo, :hostname)&.to_s
            label = hostname && !hostname.empty? ? "#{hwid[0,12]} (#{hostname})" : hwid[0,12]
            puts "    #{label}  #{status}"
          end
        end
      end

    when "show"
      gname = args&.strip
      return say("usage: group show <name>") unless gname
      members = @storage.group_members(gname)
      if members.empty?
        say "group '#{gname}' is empty or doesn't exist"
      else
        members.each do |hwid|
          sid = socket_for_hwid(hwid)
          status = sid ? "\e[32monline\e[0m" : "\e[90moffline\e[0m"
          hostname = sid && @server.clients.dig(sid, :sysinfo, :hostname)&.to_s
          label = hostname && !hostname.empty? ? "#{hwid[0,12]} (#{hostname})" : hwid[0,12]
          puts "  #{label}  #{status}"
        end
      end

    else
      puts <<~TXT
        group create <name>            create a group
        group delete <name>            delete a group
        group add <name> <id>          add client to group (by HWID/alias/hostname)
        group remove <name> <id>       remove client from group
        group list                     list all groups
        group show <name>              show group members
      TXT
    end
  end

  def cmd_alias(rest)
    return puts COMMAND_HELP["alias"] if ["-h", "--help", "?"].include?(rest&.strip)
    sub, args = rest&.split(" ", 2) || [nil, nil]
    case sub&.downcase
    when "set"
      parts = args&.split(" ", 2)
      return say("usage: alias set <name> <id>") unless parts && parts.size == 2
      name, cid = parts
      hwid = resolve(cid)
      return unless hwid
      @storage.set_alias(name, hwid)
      say "alias '#{name}' -> #{hwid[0,12]}"

    when "remove", "rm"
      name = args&.strip
      return say("usage: alias remove <name>") unless name
      @storage.remove_alias(name)
      say "removed alias '#{name}'"

    when "list", "ls", nil
      aliases = @storage.all_aliases
      if aliases.empty?
        say "no aliases"
      else
        aliases.each do |name, hwid|
          sid = socket_for_hwid(hwid)
          status = sid ? "\e[32monline\e[0m" : "\e[90moffline\e[0m"
          hostname = sid && @server.clients.dig(sid, :sysinfo, :hostname)&.to_s
          label = hostname && !hostname.empty? ? "#{hwid[0,12]} (#{hostname})" : hwid[0,12]
          puts "  \e[1m#{name}\e[0m -> #{label}  #{status}"
        end
      end

    else
      puts <<~TXT
        alias set <name> <id>          create an alias (by HWID/hostname)
        alias remove <name>            remove an alias
        alias list                     list all aliases
      TXT
    end
  end

  def cmd_note(rest)
    return puts COMMAND_HELP["note"] if ["-h", "--help", "?"].include?(rest&.strip)
    sub, args = rest&.split(" ", 2) || [nil, nil]
    case sub&.downcase
    when "set"
      parts = args&.split(" ", 2)
      return say("usage: note set <id|alias|hostname> <text>") unless parts && parts.size == 2
      id, text = parts
      hwid = resolve(id)
      return unless hwid
      @storage.set_note(hwid, text)
      say "note set for #{hwid[0,12]}"

    when "remove", "rm", "clear"
      id = args&.strip
      return say("usage: note remove <id>") unless id && !id.empty?
      hwid = resolve(id)
      return unless hwid
      @storage.remove_note(hwid)
      say "note removed for #{hwid[0,12]}"

    when "list", "ls", nil
      notes = @storage.all_notes
      if notes.empty?
        say "no notes"
      else
        notes.each do |hwid, text|
          sid = socket_for_hwid(hwid)
          status = sid ? "\e[32monline\e[0m" : "\e[90moffline\e[0m"
          hostname = sid && @server.clients.dig(sid, :sysinfo, :hostname)&.to_s
          label = hostname && !hostname.empty? ? "#{hwid[0,12]} (#{hostname})" : hwid[0,12]
          puts "  \e[1m#{label}\e[0m  #{status}"
          puts "    #{text}"
        end
      end

    else
      puts <<~TXT
        note set <id> <text>       set a note (by HWID/alias/hostname)
        note remove <id>           remove a note
        note list                  list all notes
      TXT
    end
  end

  def cmd_history(rest)
    return puts COMMAND_HELP["history"] if ["-h", "--help", "?"].include?(rest&.strip)
    n = (rest&.strip&.to_i rescue 20) || 20
    n = [n, 1].max
    entries = @storage.recent_history(n)
    if entries.empty?
      say "no history"
      return
    end
    entries.each_with_index do |e, i|
      target = e["target"] ? " \e[36m#{e["target"].to_s[0,10]}\e[0m" : ""
      puts format("  \e[90m%-20s\e[0m%s  %s", e["time"], target, e["command"])
    end
  end

  def cmd_sweep(rest)
    return puts COMMAND_HELP["sweep"] if ["-h", "--help", "?"].include?(rest&.strip)
    return say("usage: sweep <@group|*> <command>") if rest.nil? || rest.strip.empty?

    target_spec, cmd = rest.strip.split(" ", 2)
    return say("usage: sweep <@group|*> <command>") unless cmd && !cmd.empty?

    sids = resolve_fleet_target(target_spec)
    return unless sids

    say "sweeping #{sids.size} client(s): #{cmd}"
    results = {}
    threads = sids.map do |cid|
      Thread.new do
        req_id = SecureRandom.hex(4)
        queue = @waiter.register(req_id)
        send_req(cid, "exec", { cmd: cmd }, id: req_id)
        begin
          reply = Timeout.timeout(120) { queue.pop }
          results[cid] = reply
        rescue Timeout::Error
          results[cid] = nil
        ensure
          @waiter.unregister(req_id)
        end
      end
    end
    threads.each(&:join)

    results.each do |cid, reply|
      hwid = hwid_of(cid) || cid[0, 12]
      hostname = @server.clients.dig(cid, :sysinfo, :hostname)&.to_s
      label = hostname && !hostname.empty? ? "#{hwid[0,12]} (#{hostname})" : hwid[0, 12]
      prefix = "\e[36m[#{label}]\e[0m "

      unless reply
        puts "#{prefix}\e[31mtimeout\e[0m"
        next
      end

      p = reply.payload
      out = p[:stdout]&.to_s&.rstrip
      err = p[:stderr]&.to_s&.rstrip
      code = p[:exit_code]

      if out && !out.empty?
        out.each_line { |l| puts "#{prefix}#{l.chomp}" }
      end
      puts "#{prefix}\e[31m#{err}\e[0m" if err && !err.empty?
      puts "#{prefix}\e[33m[exit #{code}]\e[0m" if code && code != 0
      puts "#{prefix}\e[90m(no output)\e[0m" if (out.nil? || out.empty?) && (err.nil? || err.empty?) && (code.nil? || code == 0)
    end
    puts
    ok = results.count { |_, r| r && r.payload[:exit_code].to_i == 0 }
    say "sweep complete: #{ok}/#{sids.size} succeeded"
  end

  def cmd_grep(rest)
    return puts COMMAND_HELP["grep"] if ["-h", "--help", "?"].include?(rest&.strip)
    return say("usage: grep <@group|*> <path> <pattern>") if rest.nil? || rest.strip.empty?

    parts = rest.strip.split(" ", 3)
    return say("usage: grep <@group|*> <path> <pattern>") unless parts.size == 3

    target_spec, path, pattern = parts
    sids = resolve_fleet_target(target_spec)
    return unless sids

    cmd = "grep -rnH #{shell_escape(pattern)} #{shell_escape(path)} 2>/dev/null | head -200"
    say "grepping #{sids.size} client(s): #{pattern} in #{path}"
    results = {}
    threads = sids.map do |cid|
      Thread.new do
        req_id = SecureRandom.hex(4)
        queue = @waiter.register(req_id)
        send_req(cid, "exec", { cmd: cmd }, id: req_id)
        begin
          reply = Timeout.timeout(60) { queue.pop }
          results[cid] = reply
        rescue Timeout::Error
          results[cid] = nil
        ensure
          @waiter.unregister(req_id)
        end
      end
    end
    threads.each(&:join)

    total_matches = 0
    results.each do |cid, reply|
      hwid = hwid_of(cid) || cid[0, 12]
      hostname = @server.clients.dig(cid, :sysinfo, :hostname)&.to_s
      label = hostname && !hostname.empty? ? "#{hwid[0,12]} (#{hostname})" : hwid[0, 12]
      prefix = "\e[36m[#{label}]\e[0m "

      unless reply
        puts "#{prefix}\e[31mtimeout\e[0m"
        next
      end

      p = reply.payload
      out = p[:stdout]&.to_s&.rstrip
      if out && !out.empty?
        lines = out.lines
        total_matches += lines.size
        lines.each { |l| puts "#{prefix}#{l.chomp}" }
      else
        puts "#{prefix}\e[90m(no matches)\e[0m"
      end
    end
    puts
    say "grep complete: #{total_matches} match(es) across #{results.count { |_, r| r }} client(s)"
  end

  def resolve_fleet_target(spec)
    if spec == "*"
      sids = @server.clients.keys
      if sids.empty?
        say "no clients connected"
        return nil
      end
      sids
    elsif spec.start_with?("@")
      gname = spec[1..]
      unless @storage.group_names.include?(gname)
        say "no group '#{gname}'"
        return nil
      end
      sids = @storage.group_members(gname).filter_map { |hwid| socket_for_hwid(hwid) }
      if sids.empty?
        say "group '#{gname}' has no online members"
        return nil
      end
      sids
    else
      hwid = resolve(spec)
      return nil unless hwid
      sid = socket_for_hwid(hwid)
      return say("#{spec} is offline") unless sid
      [sid]
    end
  end
end
