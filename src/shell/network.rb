# frozen_string_literal: true

module Shell::Commands::Network
  def cmd_ifconfig
    ids = target_ids
    ids.each do |cid|
      reply = request(cid, "net_ifconfig", nil, timeout: 10)
      unless reply
        puts "\e[90m[#{cid[0,8]}]\e[0m \e[31mtimeout\e[0m" if ids.size > 1
        next
      end
      p = reply.payload
      next say("ifconfig: #{p[:error]}") if p&.dig(:error)

      puts "\e[90m[#{cid[0,8]}]\e[0m" if ids.size > 1
      ifaces = p[:interfaces]
      next unless ifaces

      ifaces.each do |name, info|
        state_color = info[:state].to_s == "up" ? "\e[32m" : "\e[90m"
        puts "  \e[1m#{name}:\e[0m  #{state_color}#{info[:state]}\e[0m  MTU #{info[:mtu]}"

        if info[:mac] && info[:mac].to_s != "00:00:00:00:00:00"
          puts "    MAC:  #{info[:mac]}"
        end
        if info[:ipv4]
          Array(info[:ipv4]).each { |a| puts "    IPv4: #{a}" }
        end
        if info[:ipv6]
          Array(info[:ipv6]).each { |a| puts "    IPv6: #{a}" }
        end

        rx = info[:rx_bytes].to_i rescue 0
        tx = info[:tx_bytes].to_i rescue 0
        rp = info[:rx_packets].to_i rescue 0
        tp = info[:tx_packets].to_i rescue 0
        if rx > 0 || tx > 0
          puts "    RX:   #{fmt_bytes(rx)} (#{rp} pkts)    TX: #{fmt_bytes(tx)} (#{tp} pkts)"
        end
        puts
      end
    end
  end

  def cmd_netstat(rest)
    mode = rest&.strip&.downcase
    mode = "listening" if mode.nil? || mode.empty?

    ids = target_ids
    ids.each do |cid|
      reply = request(cid, "net_netstat", { mode: mode }, timeout: 10)
      unless reply
        puts "\e[90m[#{cid[0,8]}]\e[0m \e[31mtimeout\e[0m" if ids.size > 1
        next
      end
      p = reply.payload
      next say("netstat: #{p[:error]}") if p&.dig(:error)

      puts "\e[90m[#{cid[0,8]}]\e[0m" if ids.size > 1
      sockets = p[:sockets]
      next unless sockets

      fmt = "  %-6s %-28s %-28s %s"
      lines = []
      lines << format(fmt, "PROTO", "LOCAL ADDRESS", "PEER ADDRESS", "PROCESS")
      lines << "  " + "-" * 76
      sockets.each do |s|
        lines << format(fmt,
          s[:proto].to_s,
          s[:local].to_s[0,28],
          s[:peer].to_s[0,28],
          s[:process].to_s)
      end
      paged(lines)
    end
  end

  def cmd_forward(rest)
    return puts COMMAND_HELP["forward"] if ["-h", "--help", "?"].include?(rest&.strip)
    return say("usage: forward -L <local_port>:<remote_host>:<remote_port>") unless rest

    args = rest.strip.split(" ", 2)
    flag = args[0]
    spec = args[1]

    case flag
    when "-L"
      return say("usage: forward -L <local_port>:<host>:<port>") unless spec
      parts = spec.split(":")
      return say("format: <local_port>:<remote_host>:<remote_port>") unless parts.size == 3
      local_port  = parts[0].to_i
      remote_host = parts[1]
      remote_port = parts[2].to_i

      begin
        sid = target_ids.first
        return say("client offline") unless sid
        num = @tunnel_mgr.forward_local(sid, local_port, remote_host, remote_port)
        say "tunnel ##{num}: 127.0.0.1:#{local_port} -> #{remote_host}:#{remote_port} via #{@target[0,8]}"
      rescue => e
        say "forward failed: #{e.message}"
      end

    when "-R"
      return say("usage: forward -R <remote_port>:<local_host>:<local_port>") unless spec
      parts = spec.split(":")
      return say("format: <remote_port>:<local_host>:<local_port>") unless parts.size == 3
      remote_port = parts[0].to_i
      local_host  = parts[1]
      local_port  = parts[2].to_i

      begin
        sid = target_ids.first
        return say("client offline") unless sid
        num = @tunnel_mgr.forward_remote(sid, remote_port, local_host, local_port)
        say "tunnel ##{num}: client:#{remote_port} -> #{local_host}:#{local_port} via #{@target[0,8]}"
      rescue => e
        say "forward failed: #{e.message}"
      end

    else
      say "usage: forward -L <local_port>:<host>:<port>  or  forward -R <remote_port>:<host>:<port>"
    end
  end

  def cmd_tunnels
    local_tunnels  = @tunnel_mgr.list
    remote_tunnels = @tunnel_mgr.list_remote
    socks_proxies  = @tunnel_mgr.list_socks
    if local_tunnels.empty? && remote_tunnels.empty? && socks_proxies.empty?
      say "no active tunnels"
      return
    end
    fmt = "  %3s  %-5s %-24s %-24s %-10s %s"
    puts format(fmt, "#", "TYPE", "LISTEN", "TARGET", "CLIENT", "CONNS")
    puts "  " + "-" * 80
    local_tunnels.each do |t|
      conns = @tunnel_mgr.connection_count(t.num)
      puts format(fmt, t.num, "-L",
        "server:#{t.local_port}",
        "#{t.remote_host}:#{t.remote_port}",
        t.client_id[0,10],
        conns.to_s)
    end
    remote_tunnels.each do |t|
      conns = @tunnel_mgr.connection_count(t.num)
      puts format(fmt, t.num, "-R",
        "client:#{t.remote_port}",
        "#{t.local_host}:#{t.local_port}",
        t.client_id[0,10],
        conns.to_s)
    end
    socks_proxies.each do |s|
      conns = @tunnel_mgr.connection_count(s.num)
      puts format(fmt, s.num, "SOCKS",
        "127.0.0.1:#{s.local_port}",
        "(dynamic)",
        s.client_id[0,10],
        conns.to_s)
    end
  end

  def cmd_tunnel(rest)
    sub, args = rest&.split(" ", 2) || [nil, nil]
    case sub&.downcase
    when "close", "kill"
      num = args&.strip&.to_i
      return say("usage: tunnel close <#>") unless num && num > 0
      if @tunnel_mgr.close_listener(num)
        say "closed tunnel ##{num}"
      else
        say "tunnel ##{num} not found"
      end
    else
      say "usage: tunnel close <#>"
    end
  end

  def cmd_socks(rest)
    return puts COMMAND_HELP["socks"] if ["-h", "--help", "?"].include?(rest&.strip)
    sub, args = rest&.split(" ", 2) || [nil, nil]
    case sub&.downcase
    when "start", nil
      port = (args || sub)&.strip&.to_i
      return say("usage: socks <port>  or  socks start <port>") unless port && port > 0

      sid = target_ids.first
      return say("client offline") unless sid

      begin
        num = @tunnel_mgr.socks_start(sid, port)
        say "SOCKS5 proxy ##{num}: 127.0.0.1:#{port} via #{@target[0,8]}"
        say "  configure your app: SOCKS5 proxy at 127.0.0.1:#{port}"
      rescue => e
        say "socks failed: #{e.message}"
      end

    when "stop", "close"
      num = args&.strip&.to_i
      return say("usage: socks stop <#>") unless num && num > 0
      if @tunnel_mgr.socks_stop(num)
        say "stopped SOCKS5 proxy ##{num}"
      else
        say "SOCKS5 proxy ##{num} not found"
      end

    when "list", "ls"
      proxies = @tunnel_mgr.list_socks
      if proxies.empty?
        say "no active SOCKS5 proxies"
      else
        fmt = "  %3s  %-24s %-12s %s"
        puts format(fmt, "#", "LISTEN", "CLIENT", "CONNS")
        puts "  " + "-" * 55
        proxies.each do |p|
          conns = @tunnel_mgr.connection_count(p.num)
          puts format(fmt, p.num, "127.0.0.1:#{p.local_port}", p.client_id[0,10], conns.to_s)
        end
      end

    else
      if sub =~ /\A\d+\z/
        cmd_socks("start #{sub}")
        return
      end
      puts <<~TXT
        socks <port>               start SOCKS5 proxy on port (via selected client)
        socks stop <#>             stop a SOCKS5 proxy
        socks list                 list active SOCKS5 proxies
      TXT
    end
  end

  def cmd_route(rest)
    sub, args = rest&.split(" ", 2) || [nil, nil]

    case sub&.downcase
    when nil, "show", "list"
      reply = request(target_ids.first, "exec", { cmd: "ip route show" }, timeout: 10)
      return unless reply
      p = reply.payload
      return say("route: #{p[:error]}") if p&.dig(:error)
      puts p[:stdout].to_s

    when "add"
      return say("usage: route add <destination> via <gateway> [dev <iface>]") unless args && !args.empty?

      if args.include?("default") || args.match?(/\b0\.0\.0\.0\/0\b/)
        puts "  \e[31m[!] WARNING: Modifying the default route may disconnect this client!\e[0m"
        print "  \e[33mProceed? [y/N]\e[0m "
        confirm = $stdin.gets&.chomp
        return unless confirm&.downcase == "y"
      end

      cmd = "ip route add #{args}"
      reply = request(target_ids.first, "exec", { cmd: cmd }, timeout: 10)
      return unless reply
      p = reply.payload
      if p&.dig(:exit_code).to_i == 0
        say "route added"
      else
        say "route add failed: #{(p[:stderr] || p[:stdout]).to_s.strip}"
      end

    when "del", "delete"
      return say("usage: route del <destination> [via <gateway>]") unless args && !args.empty?

      if args.include?("default") || args.match?(/\b0\.0\.0\.0\/0\b/)
        puts "  \e[31m[!] WARNING: Deleting the default route WILL disconnect this client!\e[0m"
        print "  \e[33mAre you sure? [y/N]\e[0m "
        confirm = $stdin.gets&.chomp
        return unless confirm&.downcase == "y"
      end

      client_host = @server.clients[target_ids.first]&.dig(:host, 0)
      if client_host && args.include?(client_host.to_s)
        puts "  \e[31m[!] WARNING: This route appears to carry the client's connection to us (#{client_host})!\e[0m"
        print "  \e[33mThis will likely kill the connection. Proceed? [y/N]\e[0m "
        confirm = $stdin.gets&.chomp
        return unless confirm&.downcase == "y"
      end

      cmd = "ip route del #{args}"
      reply = request(target_ids.first, "exec", { cmd: cmd }, timeout: 10)
      return unless reply
      p = reply.payload
      if p&.dig(:exit_code).to_i == 0
        say "route deleted"
      else
        say "route del failed: #{(p[:stderr] || p[:stdout]).to_s.strip}"
      end

    when "replace"
      return say("usage: route replace <destination> via <gateway> [dev <iface>]") unless args && !args.empty?

      if args.include?("default") || args.match?(/\b0\.0\.0\.0\/0\b/)
        puts "  \e[31m[!] WARNING: Replacing the default route may disconnect this client!\e[0m"
        print "  \e[33mProceed? [y/N]\e[0m "
        confirm = $stdin.gets&.chomp
        return unless confirm&.downcase == "y"
      end

      cmd = "ip route replace #{args}"
      reply = request(target_ids.first, "exec", { cmd: cmd }, timeout: 10)
      return unless reply
      p = reply.payload
      if p&.dig(:exit_code).to_i == 0
        say "route replaced"
      else
        say "route replace failed: #{(p[:stderr] || p[:stdout]).to_s.strip}"
      end

    when "-h", "--help", "?"
      puts <<~TXT

        \e[1mroute\e[0m — manage client routing table (ip route wrapper)

        \e[1mCommands:\e[0m
          route [show]                      display routing table
          route add <dst> via <gw> [dev X]  add a route
          route del <dst> [via <gw>]        delete a route
          route replace <dst> via <gw>      add or replace a route

        \e[1mExamples:\e[0m
          route                                   show all routes
          route add 10.0.0.0/8 via 192.168.1.1    add a static route
          route del 10.0.0.0/8                     remove a route
          route replace default via 192.168.1.1    change default gateway

        \e[1mGuardrails:\e[0m
          - Warns before modifying the default route
          - Warns if a route carries the client's connection to this server
          - All changes require confirmation for dangerous operations

      TXT

    else
      say "unknown route subcommand '#{sub}'. Use: show, add, del, replace, -h"
    end
  end
end
