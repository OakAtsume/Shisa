# frozen_string_literal: true

module Shell::Commands::Sessions
  def handle_session_data(env)
    listen_id = env.id.to_s
    return unless @listen_sessions.key?(listen_id)

    b64 = env.payload&.dig(:data)&.to_s
    return unless b64 && !b64.empty?

    data = Base64.decode64(b64)
    print data
  end

  def handle_shell_output(env)
    return unless @shell_active == env.id
    b64 = env.payload&.dig(:data)&.to_s
    return unless b64 && !b64.empty?
    print Base64.decode64(b64)
  end

  def handle_binary_shell_output(session_id, data)
    return unless @shell_active == session_id
    $stdout.write(data.b)
    $stdout.flush
  end

  def handle_shell_closed(env)
    if @shell_active == env.id
      @shell_closed = true
    end
  end

  def cmd_sessions(rest)
    return puts COMMAND_HELP["sessions"] if ["-h", "--help", "?"].include?(rest&.strip)
    sub, args = rest&.split(" ", 2) || [nil, nil]
    case sub&.downcase
    when nil, "list"
      if multi_target?
        print_multi(parallel_request("sys_who", nil, timeout: 10)) do |r|
          p = r.payload
          next ["error: #{p[:error]}"] if p&.dig(:error)
          sessions = p&.dig(:sessions)
          next ["(no sessions)"] unless sessions && !sessions.empty?
          lines = [format("%-12s %-10s %-18s %-8s %s", "USER", "TTY", "LOGIN", "IDLE", "PID")]
          sessions.each do |s|
            lines << format("%-12s %-10s %-18s %-8s %s",
              s[:user], s[:tty], "#{s[:date]} #{s[:time]}", s[:idle], s[:pid])
          end
          lines
        end
      else
        reply = request(target_ids.first, "sys_who", nil, timeout: 10)
        return unless reply
        p = reply.payload
        return say("sessions: #{p[:error]}") if p&.dig(:error)
        sessions = p&.dig(:sessions)
        return say("no sessions") unless sessions && !sessions.empty?
        fmt = "  %-12s %-10s %-18s %-8s %s"
        puts format(fmt, "USER", "TTY", "LOGIN", "IDLE", "PID")
        puts "  " + "-" * 56
        sessions.each do |s|
          puts format(fmt, s[:user], s[:tty], "#{s[:date]} #{s[:time]}", s[:idle], s[:pid])
        end
      end

    when "kill"
      tty = args&.strip
      return say("usage: sessions kill <tty>") unless tty && !tty.empty?
      return say("sessions kill requires a single client") if multi_target?

      print "  \e[31mKill all processes on #{tty}? [y/N]\e[0m "
      confirm = $stdin.gets&.chomp
      return unless confirm&.downcase == "y"

      reply = request(target_ids.first, "session_kill", { tty: tty }, timeout: 10)
      return unless reply
      p = reply.payload
      p&.dig(:error) ? say("kill: #{p[:error]}") : say(p[:status].to_s)

    when "write"
      parts = args&.split(" ", 2)
      return say("usage: sessions write <tty> <message>") unless parts && parts.size == 2
      return say("sessions write requires a single client") if multi_target?
      tty, message = parts
      reply = request(target_ids.first, "session_write", { tty: tty, message: message }, timeout: 10)
      return unless reply
      p = reply.payload
      p&.dig(:error) ? say("write: #{p[:error]}") : say(p[:status].to_s)

    when "listen"
      if args&.strip&.downcase == "stop"
        if @listen_sessions.empty?
          say "no active listen sessions"
        else
          @listen_sessions.each do |listen_id, info|
            send_req(info[:client_id], "session_listen_stop", { listen_id: listen_id })
          end
          say "stopped #{@listen_sessions.size} listen session(s)"
          @listen_sessions.clear
        end
      else
        tty = args&.strip
        return say("usage: sessions listen <tty> | sessions listen stop") unless tty && !tty.empty?
        return say("sessions listen requires a single client") if multi_target?

        req_id = SecureRandom.hex(4)
        queue = @waiter.register(req_id)
        send_req(target_ids.first, "session_listen", { tty: tty }, id: req_id)

        begin
          reply = Timeout.timeout(10) { queue.pop }
          p = reply.payload
          if p&.dig(:error)
            say "listen: #{p[:error]}"
          else
            listen_id = p[:listen_id].to_s
            @listen_sessions[listen_id] = { client_id: target_ids.first, tty: tty }
            say "listening on #{tty} — type 'sessions listen stop' to end"
          end
        rescue Timeout::Error
          say "listen: timeout"
        ensure
          @waiter.unregister(req_id)
        end
      end

    else
      puts <<~TXT
        sessions                       list logged-in users
        sessions kill <tty>            kill all processes on tty
        sessions write <tty> <msg>     write message to user's terminal
        sessions listen <tty>          spy on terminal output (needs root + strace)
        sessions listen stop           stop all listen sessions
      TXT
    end
  end

  def cmd_shell
    sid = target_ids.first
    return say("client offline") unless sid

    session_id = SecureRandom.hex(6)
    queue = @waiter.register(session_id)
    send_req(sid, "shell_open", { term: "xterm-256color" }, id: session_id)

    begin
      reply = Timeout.timeout(10) { queue.pop }
      p = reply.payload
      if p&.dig(:error)
        say "shell: #{p[:error]}"
        return
      end
    rescue Timeout::Error
      say "shell: timeout opening shell"
      return
    ensure
      @waiter.unregister(session_id)
    end

    # Send initial window size
    rows, cols = IO.console&.winsize || [24, 80]
    send_req(sid, "shell_resize", { rows: rows, cols: cols }, id: session_id)

    @shell_active = session_id
    @shell_closed = false
    $current_prompt = ""

    puts "shell opened — press ~. on a new line to return to shisa"

    # SIGWINCH handler for terminal resize
    prev_winch = trap("WINCH") do
      if @shell_active
        r, c = IO.console&.winsize || [24, 80]
        send_req(sid, "shell_resize", { rows: r, cols: c }, id: @shell_active) rescue nil
      end
    end

    begin
      IO.console.raw do
        after_newline = true
        got_tilde = false

        loop do
          break if @shell_closed

          readable = IO.select([$stdin], nil, nil, 0.1)
          next unless readable

          begin
            chunk = $stdin.read_nonblock(4096)
          rescue IO::WaitReadable
            next
          rescue EOFError
            break
          end

          break unless chunk && !chunk.empty?

          out = String.new(capacity: chunk.bytesize)
          done = false

          chunk.each_byte do |b|
            if got_tilde
              got_tilde = false
              if b == '.'.ord
                done = true
                break
              elsif b == '~'.ord
                out << '~'
                after_newline = false
              else
                out << '~'
                out << b.chr
                after_newline = (b == 0x0D || b == 0x0A)
              end
            elsif after_newline && b == '~'.ord
              got_tilde = true
            else
              out << b.chr
              after_newline = (b == 0x0D || b == 0x0A)
            end
          end

          break if done

          @server.send_shell_data(sid, session_id, out) unless out.empty?
        end
      end
    rescue Interrupt
      @server.send_shell_data(sid, session_id, "\x03")
      retry
    ensure
      @shell_active = nil
      send_req(sid, "shell_close", nil, id: session_id) rescue nil
      trap("WINCH", prev_winch || "DEFAULT") rescue trap("WINCH", "DEFAULT")
      $current_prompt = prompt_string
      puts "\nshell closed"
    end
  end
end
