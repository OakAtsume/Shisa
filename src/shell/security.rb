# frozen_string_literal: true

module Shell::Commands::Security
  def cmd_escalate(rest)
    return puts COMMAND_HELP["escalate"] if ["-h", "--help", "?"].include?(rest&.strip)
    sub, args = rest&.split(" ", 2) || [nil, nil]
    method = sub&.downcase

    unless method && %w[sudo su setuid script].include?(method)
      puts <<~TXT
        \e[1mUsage:\e[0m
          escalate sudo            restart daemon as root via sudo -S
          escalate su              restart daemon as root via su
          escalate setuid          set SUID bit on binary and restart
          escalate script <path>   run custom escalation script on client
      TXT
      return
    end

    sid = target_ids.first
    return unless sid

    payload = { method: method }

    case method
    when "sudo", "su"
      print "  Password: "
      begin
        system("stty -echo") rescue nil
        password = $stdin.gets&.chomp
      ensure
        system("stty echo") rescue nil
        puts
      end
      return say("cancelled") if password.nil? || password.empty?
      payload[:password] = password

    when "setuid"
      print "  \e[33mSet SUID bit and restart? [y/N]\e[0m "
      confirm = $stdin.gets&.chomp
      return unless confirm&.downcase == "y"

    when "script"
      script_path = args&.strip
      return say("usage: escalate script <path-on-client>") if script_path.nil? || script_path.empty?
      payload[:script] = script_path
    end

    reply = request(sid, "daemon_escalate", payload, timeout: 10)
    if reply && reply.payload
      p = reply.payload
      p[:error] ? say("escalate: #{p[:error]}") : say(p[:status].to_s)
    else
      say "sent escalate (client will reconnect as elevated)"
    end
  end

  def cmd_selinux(rest)
    return puts COMMAND_HELP["selinux"] if ["-h", "--help", "?"].include?(rest&.strip)
    sub, args = rest&.split(" ", 2) || [nil, nil]
    case sub&.downcase
    when nil, "status"
      if multi_target?
        print_multi(parallel_request("exec", { cmd: "getenforce 2>/dev/null && sestatus 2>/dev/null || echo 'SELinux not available'" }, timeout: 10)) do |r|
          p = r.payload
          next ["error: #{p[:error]}"] if p&.dig(:error)
          (p[:stdout]&.to_s || "(no output)").lines.map(&:chomp)
        end
      else
        reply = request(target_ids.first, "exec", { cmd: "getenforce 2>/dev/null && echo '---' && sestatus 2>/dev/null || echo 'SELinux not available'" }, timeout: 10)
        return unless reply
        p = reply.payload
        out = p[:stdout]&.to_s&.strip
        if out&.include?("not available")
          say "SELinux is not available on this system"
        else
          puts out
        end
      end

    when "mode"
      mode = args&.strip&.downcase
      return say("usage: selinux mode <enforcing|permissive>") unless mode && %w[enforcing permissive].include?(mode)

      ids = target_ids
      names = ids.map { |i| i[0, 8] }.join(", ")
      print "  \e[33mSet SELinux to #{mode} on #{names}? [y/N]\e[0m "
      confirm = $stdin.gets&.chomp
      return unless confirm&.downcase == "y"

      ids.each do |cid|
        reply = request(cid, "exec", { cmd: "setenforce #{mode == 'enforcing' ? '1' : '0'} 2>&1 && getenforce" }, timeout: 10)
        prefix = ids.size > 1 ? "[#{cid[0, 8]}] " : ""
        if reply && reply.payload
          p = reply.payload
          if p[:exit_code].to_i == 0
            say "#{prefix}SELinux set to #{p[:stdout]&.to_s&.strip}"
          else
            say "#{prefix}failed: #{(p[:stderr] || p[:stdout]).to_s.strip}"
          end
        else
          say "#{prefix}timeout"
        end
      end

    when "booleans", "bool", "bools"
      filter = args&.strip
      cmd = "getsebool -a 2>/dev/null"
      cmd += " | grep -i #{shell_escape(filter)}" if filter && !filter.empty?

      if multi_target?
        print_multi(parallel_request("exec", { cmd: cmd }, timeout: 15)) do |r|
          p = r.payload
          next ["error: #{p[:error]}"] if p&.dig(:error)
          out = p[:stdout]&.to_s&.strip
          next ["(no output)"] if out.nil? || out.empty?
          out.lines.map(&:chomp)
        end
      else
        reply = request(target_ids.first, "exec", { cmd: cmd }, timeout: 15)
        return unless reply
        p = reply.payload
        out = p[:stdout]&.to_s&.strip
        return say("no results") if out.nil? || out.empty?
        paged(out.lines.map { |l| "  #{l.chomp}" })
      end

    when "setsebool", "setbool"
      parts = args&.split(" ", 2)
      return say("usage: selinux setsebool <name> <on|off>") unless parts && parts.size == 2
      name, val = parts
      val = val.strip.downcase
      return say("value must be on or off") unless %w[on off 1 0].include?(val)

      ids = target_ids
      ids.each do |cid|
        reply = request(cid, "exec", { cmd: "setsebool -P #{shell_escape(name)} #{val} 2>&1" }, timeout: 30)
        prefix = ids.size > 1 ? "[#{cid[0, 8]}] " : ""
        if reply && reply.payload
          p = reply.payload
          if p[:exit_code].to_i == 0
            say "#{prefix}#{name} = #{val}"
          else
            say "#{prefix}failed: #{(p[:stderr] || p[:stdout]).to_s.strip}"
          end
        else
          say "#{prefix}timeout"
        end
      end

    when "context", "ctx"
      path = args&.strip
      return say("usage: selinux context <path>") unless path && !path.empty?

      if multi_target?
        print_multi(parallel_request("exec", { cmd: "ls -lZ #{shell_escape(path)} 2>&1" }, timeout: 10)) do |r|
          p = r.payload
          (p[:stdout]&.to_s || p[:stderr]&.to_s || "(no output)").lines.map(&:chomp)
        end
      else
        reply = request(target_ids.first, "exec", { cmd: "ls -lZ #{shell_escape(path)} 2>&1" }, timeout: 10)
        return unless reply
        puts reply.payload[:stdout].to_s
      end

    when "restorecon"
      path = args&.strip
      return say("usage: selinux restorecon <path>") unless path && !path.empty?

      ids = target_ids
      ids.each do |cid|
        reply = request(cid, "exec", { cmd: "restorecon -Rv #{shell_escape(path)} 2>&1" }, timeout: 30)
        prefix = ids.size > 1 ? "[#{cid[0, 8]}] " : ""
        if reply && reply.payload
          p = reply.payload
          out = p[:stdout]&.to_s&.strip
          if p[:exit_code].to_i == 0
            say "#{prefix}#{out.empty? ? 'no changes needed' : out}"
          else
            say "#{prefix}failed: #{(p[:stderr] || p[:stdout]).to_s.strip}"
          end
        else
          say "#{prefix}timeout"
        end
      end

    when "audit"
      lines = (args&.strip&.to_i rescue 50) || 50
      cmd = "ausearch -m avc -ts recent 2>/dev/null | tail -#{lines}"

      if multi_target?
        print_multi(parallel_request("exec", { cmd: cmd }, timeout: 15)) do |r|
          p = r.payload
          out = p[:stdout]&.to_s&.strip
          next ["(no denials)"] if out.nil? || out.empty?
          out.lines.map(&:chomp)
        end
      else
        reply = request(target_ids.first, "exec", { cmd: cmd }, timeout: 15)
        return unless reply
        p = reply.payload
        out = p[:stdout]&.to_s&.strip
        out && !out.empty? ? paged(out.lines.map(&:chomp)) : say("no recent AVC denials")
      end

    else
      puts <<~TXT
        selinux [status]               show SELinux mode and status
        selinux mode <enforcing|perm>  set SELinux mode (requires root)
        selinux booleans [filter]      list SELinux booleans
        selinux setsebool <name> <val> set a boolean persistently (on/off)
        selinux context <path>         show file security context
        selinux restorecon <path>      restore default contexts (recursive)
        selinux audit [n]              show recent AVC denials
      TXT
    end
  end

  def cmd_firewall(rest)
    return puts COMMAND_HELP["firewall"] if ["-h", "--help", "?"].include?(rest&.strip)
    sub, args = rest&.split(" ", 2) || [nil, nil]
    case sub&.downcase
    when nil, "status"
      cmd = <<~SH.gsub("\n", " ")
        if command -v firewall-cmd >/dev/null 2>&1; then
          echo "backend: firewalld";
          firewall-cmd --state 2>&1;
          echo "---";
          firewall-cmd --get-active-zones 2>/dev/null;
        elif command -v ufw >/dev/null 2>&1; then
          echo "backend: ufw";
          ufw status verbose 2>&1;
        elif command -v nft >/dev/null 2>&1; then
          echo "backend: nftables";
          nft list ruleset 2>&1 | head -60;
        elif command -v iptables >/dev/null 2>&1; then
          echo "backend: iptables";
          iptables -L -n --line-numbers 2>&1 | head -60;
        else
          echo "no firewall backend found";
        fi
      SH

      if multi_target?
        print_multi(parallel_request("exec", { cmd: cmd }, timeout: 15)) do |r|
          p = r.payload
          next ["error: #{p[:error]}"] if p&.dig(:error)
          (p[:stdout]&.to_s || "(no output)").lines.map(&:chomp)
        end
      else
        reply = request(target_ids.first, "exec", { cmd: cmd }, timeout: 15)
        return unless reply
        puts reply.payload[:stdout].to_s
      end

    when "list", "rules"
      cmd = <<~SH.gsub("\n", " ")
        if command -v firewall-cmd >/dev/null 2>&1; then
          firewall-cmd --list-all 2>&1;
        elif command -v ufw >/dev/null 2>&1; then
          ufw status numbered 2>&1;
        elif command -v nft >/dev/null 2>&1; then
          nft list ruleset 2>&1;
        elif command -v iptables >/dev/null 2>&1; then
          iptables -L -n -v --line-numbers 2>&1;
        else
          echo "no firewall backend found";
        fi
      SH

      if multi_target?
        print_multi(parallel_request("exec", { cmd: cmd }, timeout: 15)) do |r|
          p = r.payload
          (p[:stdout]&.to_s || "(no output)").lines.map(&:chomp)
        end
      else
        reply = request(target_ids.first, "exec", { cmd: cmd }, timeout: 15)
        return unless reply
        p = reply.payload
        paged((p[:stdout]&.to_s || "").lines.map(&:chomp))
      end

    when "allow", "open"
      return say("usage: firewall allow <port>[/proto]") unless args && !args.strip.empty?
      port_spec = args.strip
      port, proto = port_spec.split("/", 2)
      proto ||= "tcp"

      cmd = <<~SH.gsub("\n", " ")
        if command -v firewall-cmd >/dev/null 2>&1; then
          firewall-cmd --add-port=#{shell_escape("#{port}/#{proto}")} --permanent 2>&1 &&
          firewall-cmd --reload 2>&1 && echo "OK: allowed #{port}/#{proto} (firewalld)";
        elif command -v ufw >/dev/null 2>&1; then
          ufw allow #{shell_escape("#{port}/#{proto}")} 2>&1 && echo "OK: allowed #{port}/#{proto} (ufw)";
        elif command -v iptables >/dev/null 2>&1; then
          iptables -A INPUT -p #{shell_escape(proto)} --dport #{shell_escape(port)} -j ACCEPT 2>&1 &&
          echo "OK: allowed #{port}/#{proto} (iptables, not persistent)";
        else
          echo "no firewall backend found";
        fi
      SH

      ids = target_ids
      ids.each do |cid|
        reply = request(cid, "exec", { cmd: cmd }, timeout: 15)
        prefix = ids.size > 1 ? "[#{cid[0, 8]}] " : ""
        if reply && reply.payload
          out = (reply.payload[:stdout] || reply.payload[:stderr]).to_s.strip
          say "#{prefix}#{out}"
        else
          say "#{prefix}timeout"
        end
      end

    when "deny", "block", "close"
      return say("usage: firewall deny <port>[/proto]") unless args && !args.strip.empty?
      port_spec = args.strip
      port, proto = port_spec.split("/", 2)
      proto ||= "tcp"

      ids = target_ids
      names = ids.map { |i| i[0, 8] }.join(", ")
      print "  \e[33mBlock port #{port}/#{proto} on #{names}? [y/N]\e[0m "
      confirm = $stdin.gets&.chomp
      return unless confirm&.downcase == "y"

      cmd = <<~SH.gsub("\n", " ")
        if command -v firewall-cmd >/dev/null 2>&1; then
          firewall-cmd --remove-port=#{shell_escape("#{port}/#{proto}")} --permanent 2>&1;
          firewall-cmd --reload 2>&1 && echo "OK: blocked #{port}/#{proto} (firewalld)";
        elif command -v ufw >/dev/null 2>&1; then
          ufw deny #{shell_escape("#{port}/#{proto}")} 2>&1 && echo "OK: blocked #{port}/#{proto} (ufw)";
        elif command -v iptables >/dev/null 2>&1; then
          iptables -A INPUT -p #{shell_escape(proto)} --dport #{shell_escape(port)} -j DROP 2>&1 &&
          echo "OK: blocked #{port}/#{proto} (iptables, not persistent)";
        else
          echo "no firewall backend found";
        fi
      SH

      ids.each do |cid|
        reply = request(cid, "exec", { cmd: cmd }, timeout: 15)
        prefix = ids.size > 1 ? "[#{cid[0, 8]}] " : ""
        if reply && reply.payload
          out = (reply.payload[:stdout] || reply.payload[:stderr]).to_s.strip
          say "#{prefix}#{out}"
        else
          say "#{prefix}timeout"
        end
      end

    when "drop", "rm", "delete"
      return say("usage: firewall drop <rule-number|spec>") unless args && !args.strip.empty?
      rule = args.strip

      ids = target_ids
      names = ids.map { |i| i[0, 8] }.join(", ")
      print "  \e[31mDrop firewall rule '#{rule}' on #{names}? [y/N]\e[0m "
      confirm = $stdin.gets&.chomp
      return unless confirm&.downcase == "y"

      cmd = <<~SH.gsub("\n", " ")
        if command -v ufw >/dev/null 2>&1; then
          yes | ufw delete #{shell_escape(rule)} 2>&1;
        elif command -v iptables >/dev/null 2>&1; then
          iptables -D INPUT #{shell_escape(rule)} 2>&1;
        else
          echo "drop by number supported for ufw/iptables; use firewall-cmd --remove-* for firewalld";
        fi
      SH

      ids.each do |cid|
        reply = request(cid, "exec", { cmd: cmd }, timeout: 10)
        prefix = ids.size > 1 ? "[#{cid[0, 8]}] " : ""
        if reply && reply.payload
          out = (reply.payload[:stdout] || reply.payload[:stderr]).to_s.strip
          say "#{prefix}#{out}"
        else
          say "#{prefix}timeout"
        end
      end

    when "zones"
      cmd = "firewall-cmd --get-zones 2>/dev/null && echo '---' && firewall-cmd --get-active-zones 2>/dev/null || echo 'firewalld not available'"
      if multi_target?
        print_multi(parallel_request("exec", { cmd: cmd }, timeout: 10)) do |r|
          (r.payload[:stdout]&.to_s || "(no output)").lines.map(&:chomp)
        end
      else
        reply = request(target_ids.first, "exec", { cmd: cmd }, timeout: 10)
        return unless reply
        puts reply.payload[:stdout].to_s
      end

    when "reload"
      cmd = <<~SH.gsub("\n", " ")
        if command -v firewall-cmd >/dev/null 2>&1; then
          firewall-cmd --reload 2>&1;
        elif command -v ufw >/dev/null 2>&1; then
          ufw reload 2>&1;
        else
          echo "no reload command for current backend";
        fi
      SH
      ids = target_ids
      ids.each do |cid|
        reply = request(cid, "exec", { cmd: cmd }, timeout: 10)
        prefix = ids.size > 1 ? "[#{cid[0, 8]}] " : ""
        if reply && reply.payload
          say "#{prefix}#{reply.payload[:stdout]&.to_s&.strip}"
        else
          say "#{prefix}timeout"
        end
      end

    else
      puts <<~TXT
        firewall [status]              show firewall status + backend
        firewall list                  list all rules
        firewall allow <port>[/proto]  open a port (default: tcp)
        firewall deny <port>[/proto]   block a port (confirmation)
        firewall drop <rule#>          delete a rule by number (confirmation)
        firewall zones                 list firewalld zones
        firewall reload                reload firewall rules

        Auto-detects: firewalld, ufw, nftables, iptables
      TXT
    end
  end

  def cmd_users(rest)
    return puts COMMAND_HELP["users"] if ["-h", "--help", "?"].include?(rest&.strip)
    sub, args = rest&.split(" ", 2) || [nil, nil]
    case sub&.downcase
    when nil, "list", "ls"
      cmd = "awk -F: '$3 >= 1000 || $3 == 0 { printf \"%-16s %-6s %-6s %-20s %s\\n\", $1, $3, $4, $6, $7 }' /etc/passwd"

      if multi_target?
        print_multi(parallel_request("exec", { cmd: cmd }, timeout: 10)) do |r|
          p = r.payload
          next ["error: #{p[:error]}"] if p&.dig(:error)
          lines = [format("%-16s %-6s %-6s %-20s %s", "USER", "UID", "GID", "HOME", "SHELL")]
          lines += (p[:stdout]&.to_s || "").lines.map(&:chomp)
          lines
        end
      else
        reply = request(target_ids.first, "exec", { cmd: cmd }, timeout: 10)
        return unless reply
        p = reply.payload
        puts format("  %-16s %-6s %-6s %-20s %s", "USER", "UID", "GID", "HOME", "SHELL")
        puts "  " + "-" * 68
        p[:stdout]&.to_s&.each_line { |l| puts "  #{l.chomp}" }
      end

    when "all"
      cmd = "awk -F: '{ printf \"%-16s %-6s %-6s %-20s %s\\n\", $1, $3, $4, $6, $7 }' /etc/passwd"
      reply = request(target_ids.first, "exec", { cmd: cmd }, timeout: 10)
      return unless reply
      p = reply.payload
      puts format("  %-16s %-6s %-6s %-20s %s", "USER", "UID", "GID", "HOME", "SHELL")
      puts "  " + "-" * 68
      paged((p[:stdout]&.to_s || "").lines.map { |l| "  #{l.chomp}" })

    when "add", "create"
      return say("usage: users add <name> [--shell /bin/bash] [--home /home/x] [--groups g1,g2]") unless args && !args.empty?

      tokens = args.split
      username = tokens.shift
      opts = {}
      i = 0
      while i < tokens.size
        case tokens[i]
        when "--shell", "-s"  then opts[:shell] = tokens[i + 1]; i += 2
        when "--home", "-d"   then opts[:home] = tokens[i + 1]; i += 2
        when "--groups", "-G" then opts[:groups] = tokens[i + 1]; i += 2
        when "--uid", "-u"    then opts[:uid] = tokens[i + 1]; i += 2
        when "--system"       then opts[:system] = true; i += 1
        when "--no-home", "-M" then opts[:no_home] = true; i += 1
        else i += 1
        end
      end

      parts = ["useradd"]
      parts << "-s #{shell_escape(opts[:shell])}" if opts[:shell]
      parts << "-d #{shell_escape(opts[:home])}" if opts[:home]
      parts << "-G #{shell_escape(opts[:groups])}" if opts[:groups]
      parts << "-u #{shell_escape(opts[:uid])}" if opts[:uid]
      parts << "-r" if opts[:system]
      parts << "-M" if opts[:no_home]
      parts << "-m" unless opts[:no_home]
      parts << shell_escape(username)

      ids = target_ids
      ids.each do |cid|
        reply = request(cid, "exec", { cmd: "#{parts.join(' ')} 2>&1 && echo 'OK: created #{username}'" }, timeout: 10)
        prefix = ids.size > 1 ? "[#{cid[0, 8]}] " : ""
        if reply && reply.payload
          p = reply.payload
          out = (p[:stdout] || p[:stderr]).to_s.strip
          say "#{prefix}#{out}"
        else
          say "#{prefix}timeout"
        end
      end

    when "delete", "del", "remove", "rm"
      username = args&.strip
      return say("usage: users delete <name>") unless username && !username.empty?

      ids = target_ids
      names = ids.map { |i| i[0, 8] }.join(", ")
      print "  \e[31mDelete user '#{username}' on #{names}? [y/N]\e[0m "
      confirm = $stdin.gets&.chomp
      return unless confirm&.downcase == "y"

      print "  \e[33mAlso remove home directory? [y/N]\e[0m "
      rm_home = $stdin.gets&.chomp&.downcase == "y"

      cmd = rm_home ? "userdel -r #{shell_escape(username)} 2>&1" : "userdel #{shell_escape(username)} 2>&1"

      ids.each do |cid|
        reply = request(cid, "exec", { cmd: "#{cmd} && echo 'OK: deleted #{username}'" }, timeout: 10)
        prefix = ids.size > 1 ? "[#{cid[0, 8]}] " : ""
        if reply && reply.payload
          out = (reply.payload[:stdout] || reply.payload[:stderr]).to_s.strip
          say "#{prefix}#{out}"
        else
          say "#{prefix}timeout"
        end
      end

    when "passwd", "password"
      username = args&.strip
      return say("usage: users passwd <name>") unless username && !username.empty?
      return say("users passwd requires a single client") if multi_target?

      print "  New password: "
      begin
        system("stty -echo") rescue nil
        password = $stdin.gets&.chomp
      ensure
        system("stty echo") rescue nil
        puts
      end
      return say("cancelled") if password.nil? || password.empty?

      print "  Confirm password: "
      begin
        system("stty -echo") rescue nil
        confirm = $stdin.gets&.chomp
      ensure
        system("stty echo") rescue nil
        puts
      end
      return say("passwords don't match") unless password == confirm

      cmd = "echo #{shell_escape("#{username}:#{password}")} | chpasswd 2>&1 && echo 'OK: password set'"
      reply = request(target_ids.first, "exec", { cmd: cmd }, timeout: 10)
      return unless reply
      out = (reply.payload[:stdout] || reply.payload[:stderr]).to_s.strip
      say out

    when "lock"
      username = args&.strip
      return say("usage: users lock <name>") unless username && !username.empty?

      ids = target_ids
      ids.each do |cid|
        reply = request(cid, "exec", { cmd: "usermod -L #{shell_escape(username)} 2>&1 && echo 'OK: locked #{username}'" }, timeout: 10)
        prefix = ids.size > 1 ? "[#{cid[0, 8]}] " : ""
        if reply && reply.payload
          say "#{prefix}#{(reply.payload[:stdout] || reply.payload[:stderr]).to_s.strip}"
        else
          say "#{prefix}timeout"
        end
      end

    when "unlock"
      username = args&.strip
      return say("usage: users unlock <name>") unless username && !username.empty?

      ids = target_ids
      ids.each do |cid|
        reply = request(cid, "exec", { cmd: "usermod -U #{shell_escape(username)} 2>&1 && echo 'OK: unlocked #{username}'" }, timeout: 10)
        prefix = ids.size > 1 ? "[#{cid[0, 8]}] " : ""
        if reply && reply.payload
          say "#{prefix}#{(reply.payload[:stdout] || reply.payload[:stderr]).to_s.strip}"
        else
          say "#{prefix}timeout"
        end
      end

    when "groups"
      username = args&.strip
      return say("usage: users groups <name>") unless username && !username.empty?

      if multi_target?
        print_multi(parallel_request("exec", { cmd: "id #{shell_escape(username)} 2>&1" }, timeout: 10)) do |r|
          [(r.payload[:stdout] || r.payload[:stderr]).to_s.strip]
        end
      else
        reply = request(target_ids.first, "exec", { cmd: "id #{shell_escape(username)} 2>&1" }, timeout: 10)
        return unless reply
        puts "  #{reply.payload[:stdout]&.to_s&.strip}"
      end

    when "addgroup"
      parts = args&.split(" ", 2)
      return say("usage: users addgroup <user> <group>") unless parts && parts.size == 2
      username, group = parts.map(&:strip)

      ids = target_ids
      ids.each do |cid|
        reply = request(cid, "exec", { cmd: "usermod -aG #{shell_escape(group)} #{shell_escape(username)} 2>&1 && echo 'OK: added #{username} to #{group}'" }, timeout: 10)
        prefix = ids.size > 1 ? "[#{cid[0, 8]}] " : ""
        if reply && reply.payload
          say "#{prefix}#{(reply.payload[:stdout] || reply.payload[:stderr]).to_s.strip}"
        else
          say "#{prefix}timeout"
        end
      end

    when "rmgroup"
      parts = args&.split(" ", 2)
      return say("usage: users rmgroup <user> <group>") unless parts && parts.size == 2
      username, group = parts.map(&:strip)

      ids = target_ids
      ids.each do |cid|
        reply = request(cid, "exec", { cmd: "gpasswd -d #{shell_escape(username)} #{shell_escape(group)} 2>&1" }, timeout: 10)
        prefix = ids.size > 1 ? "[#{cid[0, 8]}] " : ""
        if reply && reply.payload
          say "#{prefix}#{(reply.payload[:stdout] || reply.payload[:stderr]).to_s.strip}"
        else
          say "#{prefix}timeout"
        end
      end

    when "sudo", "sudoers"
      if multi_target?
        print_multi(parallel_request("exec", { cmd: "grep -v '^#' /etc/sudoers 2>/dev/null | grep -v '^$' && ls /etc/sudoers.d/ 2>/dev/null" }, timeout: 10)) do |r|
          (r.payload[:stdout]&.to_s || "(no output)").lines.map(&:chomp)
        end
      else
        reply = request(target_ids.first, "exec", { cmd: "echo '=== /etc/sudoers ===' && grep -v '^#' /etc/sudoers 2>/dev/null | grep -v '^$' && echo && echo '=== /etc/sudoers.d/ ===' && ls /etc/sudoers.d/ 2>/dev/null" }, timeout: 10)
        return unless reply
        paged((reply.payload[:stdout]&.to_s || "").lines.map(&:chomp))
      end

    when "lastlog", "last"
      n = (args&.strip&.to_i rescue 20) || 20
      cmd = "lastlog 2>/dev/null | head -#{n + 1} || last -#{n} 2>/dev/null"
      if multi_target?
        print_multi(parallel_request("exec", { cmd: cmd }, timeout: 10)) do |r|
          (r.payload[:stdout]&.to_s || "(no output)").lines.map(&:chomp)
        end
      else
        reply = request(target_ids.first, "exec", { cmd: cmd }, timeout: 10)
        return unless reply
        paged((reply.payload[:stdout]&.to_s || "").lines.map(&:chomp))
      end

    else
      puts <<~TXT
        users [list]                   list users (UID >= 1000 + root)
        users all                      list ALL users (including system)
        users add <name> [opts]        create user (--shell, --home, --groups, --uid, --system, --no-home)
        users delete <name>            delete user (confirmation, optional home removal)
        users passwd <name>            set password (single client only)
        users lock <name>              lock user account
        users unlock <name>            unlock user account
        users groups <name>            show user's groups (id)
        users addgroup <user> <group>  add user to group
        users rmgroup <user> <group>   remove user from group
        users sudo                     show sudoers configuration
        users lastlog [n]              show recent logins
      TXT
    end
  end
end
