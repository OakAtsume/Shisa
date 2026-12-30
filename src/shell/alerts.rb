# frozen_string_literal: true

module Shell::Commands::Alerts
  def cmd_alert(rest)
    return puts COMMAND_HELP["alert"] if ["-h", "--help", "?"].include?(rest&.strip)
    sub, args = rest&.split(" ", 2) || [nil, nil]
    case sub&.downcase
    when "add", "create"
      return say("usage: alert add <name> \"<condition>\" <@group|*>\n  example: alert add diskwarn \"disk / > 90%\" *") unless args && !args.empty?

      if args =~ /\A(\S+)\s+"([^"]+)"\s+(\S+)\z/ || args =~ /\A(\S+)\s+'([^']+)'\s+(\S+)\z/
        name, condition, target = $1, $2, $3
      elsif args =~ /\A"([^"]+)"\s/ || args =~ /\A'([^']+)'\s/
        return say("missing alert name. usage: alert add <name> \"<condition>\" <@group|*>\n  example: alert add diskwarn \"disk / > 90%\" *")
      else
        parts = args.split(" ", 3)
        if parts.size == 3
          name, condition, target = parts[0], parts[1], parts[2]
        else
          return say("usage: alert add <name> \"<condition>\" <@group|*>\n  example: alert add diskwarn \"disk / > 90%\" *")
        end
      end

      parsed = @alert_mon.send(:parse_condition, condition)
      unless parsed
        say "unrecognized condition: #{condition}"
        puts
        puts "  Supported conditions:"
        puts "    disk <mount> > <N>%       disk usage exceeds N%"
        puts "    mem < <N>MB               available memory drops below N MB"
        puts "    load > <N>                1-min load average exceeds N"
        puts "    cpu > <N>%                CPU usage exceeds N%"
        puts "    swap > <N>%               swap usage exceeds N%"
        return
      end

      @storage.set_alert(name, {
        "condition"  => condition,
        "target"     => target,
        "enabled"    => true,
        "triggered"  => {},
        "last_check" => nil,
        "created"    => Time.now.strftime("%Y-%m-%d %H:%M:%S"),
      })
      say "alert '#{name}' added: #{condition} on #{target}"

    when "remove", "rm", "delete"
      name = args&.strip
      return say("usage: alert remove <name>") unless name && !name.empty?
      unless @storage.get_alert(name)
        say "no alert '#{name}'"
        return
      end
      @storage.delete_alert(name)
      say "removed alert '#{name}'"

    when "list", "ls", nil
      alerts = @storage.all_alerts
      if alerts.empty?
        say "no alerts configured"
        return
      end

      puts format("  %-3s %-16s %-7s %-24s %-16s %-20s %s", "#", "NAME", "STATE", "CONDITION", "TARGET", "LAST CHECK", "TRIGGERED")
      puts "  " + "-" * 110
      alerts.each_with_index do |(name, rule), i|
        triggered = rule["triggered"] || {}
        enabled = rule["enabled"] != false
        state = if !enabled
          "\e[90mdisabled\e[0m"
        elsif triggered.empty?
          "\e[32mok\e[0m"
        else
          "\e[31mALERT\e[0m"
        end

        last = rule["last_check"] || "-"
        trig_summary = if triggered.empty?
          "-"
        else
          triggered.map { |hwid, info| "#{hwid[0,8]}(#{info['value']})" }.join(", ")
        end

        puts format("  %-3d %-16s %-16s %-24s %-16s %-20s %s",
          i + 1, name[0, 16], state, rule["condition"][0, 24], rule["target"][0, 16], last, trig_summary[0, 40])
      end

    when "enable"
      name = args&.strip
      return say("usage: alert enable <name>") unless name && !name.empty?
      unless @storage.get_alert(name)
        say "no alert '#{name}'"
        return
      end
      @storage.update_alert_state(name, { "enabled" => true })
      say "enabled alert '#{name}'"

    when "disable"
      name = args&.strip
      return say("usage: alert disable <name>") unless name && !name.empty?
      unless @storage.get_alert(name)
        say "no alert '#{name}'"
        return
      end
      @storage.update_alert_state(name, { "enabled" => false })
      say "disabled alert '#{name}'"

    when "check"
      say "running checks..."
      @alert_mon.check_now
      say "check complete"

    when "history", "log"
      n = (args&.strip&.to_i rescue 50) || 50
      events = @storage.alert_history(n)
      if events.empty?
        say "no alert history"
        return
      end
      puts format("  %-20s %-16s %-14s %-10s %s", "TIME", "ALERT", "CLIENT", "STATUS", "VALUE")
      puts "  " + "-" * 72
      events.reverse.each do |e|
        status_color = e["status"] == "triggered" ? "\e[31m" : "\e[32m"
        puts format("  %-20s %-16s %-14s %s%-10s\e[0m %s",
          e["time"], e["alert"][0, 16], e["client"][0, 14],
          status_color, e["status"], e["value"])
      end

    when "interval"
      seconds = args&.strip&.to_i
      return say("usage: alert interval <seconds>") unless seconds && seconds > 0
      @alert_mon.interval = seconds
      say "alert check interval set to #{seconds}s"

    when "show"
      name = args&.strip
      return say("usage: alert show <name>") unless name && !name.empty?
      rule = @storage.get_alert(name)
      return say("no alert '#{name}'") unless rule

      puts
      puts "  \e[1m#{name}\e[0m"
      puts "    Condition:  #{rule['condition']}"
      puts "    Target:     #{rule['target']}"
      puts "    Enabled:    #{rule['enabled'] != false}"
      puts "    Created:    #{rule['created'] || '-'}"
      puts "    Last check: #{rule['last_check'] || '-'}"

      triggered = rule["triggered"] || {}
      if triggered.empty?
        puts "    Status:     \e[32mok\e[0m"
      else
        puts "    Status:     \e[31mtriggered (#{triggered.size})\e[0m"
        triggered.each do |hwid, info|
          hostname = nil
          @server.clients.each do |sid, c|
            hw = (c.dig(:sysinfo, :hwid) || c.dig(:sysinfo, "hwid"))&.to_s
            if hw == hwid
              hostname = (c.dig(:sysinfo, :hostname) || c.dig(:sysinfo, "hostname"))&.to_s
              break
            end
          end
          label = hostname && !hostname.empty? ? "#{hwid[0,12]} (#{hostname})" : hwid[0, 12]
          puts "      #{label}: #{info['value']} at #{info['time']}"
        end
      end
      puts

    else
      puts <<~TXT
        alert add <name> "<condition>" <target>   create an alert rule
        alert remove <name>                       delete an alert
        alert list                                show all alerts and status
        alert show <name>                         show alert details
        alert enable <name>                       enable an alert
        alert disable <name>                      disable an alert
        alert check                               run all checks now
        alert history [n]                         show alert event history
        alert interval <seconds>                  set check interval (default: 60s)

        Conditions:
          "disk / > 90%"            disk usage on mount exceeds N%
          "mem < 500MB"             available memory below N MB
          "load > 4"                1-min load average exceeds N
          "cpu > 80%"               CPU usage exceeds N%
          "swap > 50%"              swap usage exceeds N%

        Targets:
          @group                    check members of a group
          @all / *                  check all connected clients
      TXT
    end
  end
end
