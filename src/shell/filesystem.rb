# frozen_string_literal: true

module Shell::Commands::Filesystem
  def cmd_cd(rest)
    path = rest&.strip
    return say("usage: cd <path>") if path.nil? || path.empty?
    reply = request(target_ids.first, "fs_cd", { path: path })
    return unless reply
    p = reply.payload
    return unless p
    p[:error] ? say("cd: #{p[:error]}") : say(p[:cwd].to_s)
  end

  def cmd_pwd
    if multi_target?
      print_multi(parallel_request("fs_pwd")) { |r| [r.payload&.dig(:cwd).to_s] }
    else
      reply = request(target_ids.first, "fs_pwd")
      say reply.payload[:cwd].to_s if reply&.payload
    end
  end

  def cmd_ls(rest)
    path = rest&.strip
    cmd = "ls -lhA --color=never"
    cmd += " #{shell_escape(path)}" if path && !path.empty?
    reply = request(target_ids.first, "exec", { cmd: cmd }, timeout: 10)
    return unless reply
    p = reply.payload
    return unless p
    if p[:exit_code].to_i != 0
      say "ls: #{(p[:stderr] || p[:stdout]).to_s.strip}"
    else
      puts p[:stdout].to_s
    end
  end

  def cmd_cat(rest)
    path = rest&.strip
    return say("usage: cat <path>") if path.nil? || path.empty?
    reply = request(target_ids.first, "fs_cat", { path: path })
    return unless reply
    p = reply.payload
    return unless p
    p[:error] ? say("cat: #{p[:error]}") : puts(p[:content].to_s)
  end

  def cmd_exec(rest)
    return puts COMMAND_HELP["exec"] if ["-h", "--help", "?"].include?(rest&.strip)
    return say("usage: exec <command>") if rest.nil? || rest.empty?

    if multi_target?
      print_multi(parallel_request("exec", { cmd: rest }, timeout: 120)) do |r|
        p = r.payload
        next nil unless p
        lines = []
        out = p[:stdout]&.to_s; lines << out if out && !out.empty?
        err = p[:stderr]&.to_s; lines << "\e[31m#{err}\e[0m" if err && !err.empty?
        code = p[:exit_code]; lines << "\e[33m[exit #{code}]\e[0m" if code && code != 0
        lines.empty? ? ["(no output)"] : lines
      end
    else
      reply = request(target_ids.first, "exec", { cmd: rest }, timeout: 120)
      return unless reply
      p = reply.payload
      return unless p
      out = p[:stdout]&.to_s
      err = p[:stderr]&.to_s
      puts out if out && !out.empty?
      $stderr.puts "\e[31m#{err}\e[0m" if err && !err.empty?
      code = p[:exit_code]
      say "\e[33m[exit #{code}]\e[0m" if code && code != 0
    end
  end

  def cmd_info
    ids = target_ids
    ids.each do |sid|
      c = @server.clients[sid]
      next unless c
      kid = key_id_of(sid)
      hwid = hwid_of(sid)
      identity = kid || hwid || sid
      puts "\e[1m#{identity}\e[0m" if ids.size > 1
      puts format("  \e[1m%-18s\e[0m %s", "key_id", kid) if kid
      info = c[:sysinfo] || {}
      if info.empty?
        say "  no system info"
      else
        info.each { |k, v| puts format("  \e[1m%-18s\e[0m %s", k, v) }
      end
      note = @storage.get_note(identity)
      puts format("  \e[1m%-18s\e[0m %s", "note", note) if note
      ali = @storage.alias_for(identity)
      puts format("  \e[1m%-18s\e[0m %s", "alias", ali) if ali
      puts if ids.size > 1
    end
  end

  def cmd_edit(rest)
    path = rest&.strip
    return say("usage: edit <remote-path>") if path.nil? || path.empty?

    tmpfile = Tempfile.new(["shisa_edit_", File.extname(path)])
    begin
      say "downloading #{path}..."
      sid = target_ids.first
      result = transfer_download(sid, path, tmpfile.path)
      unless result[:success]
        say "download failed: #{result[:error]}"
        return
      end
      editor = ENV["EDITOR"] || ENV["VISUAL"] || "nano"
      system(editor, tmpfile.path)
      say "uploading changes..."
      result = transfer_upload(sid, tmpfile.path, path)
      if result[:success]
        say "saved #{path} (#{fmt_bytes(result[:size])})"
      else
        say "upload failed: #{result[:error]}"
      end
    ensure
      tmpfile.close
      tmpfile.unlink
    end
  end

  def cmd_mkdir(rest)
    path = rest&.strip
    return say("usage: mkdir <path>") if path.nil? || path.empty?
    reply = request(target_ids.first, "exec", { cmd: "mkdir -p #{shell_escape(path)} && echo OK" }, timeout: 10)
    return unless reply
    p = reply.payload
    p&.dig(:exit_code).to_i == 0 ? say("created #{path}") : say("mkdir: #{(p[:stderr] || p[:stdout]).to_s.strip}")
  end

  def cmd_rm(rest)
    args = rest&.strip
    return say("usage: rm <path> [-r] [-f]") if args.nil? || args.empty?

    flags = []
    paths = []
    args.split.each do |a|
      case a
      when "-r", "-rf", "-fr", "--recursive" then flags << "-r"
      when "-f", "--force" then flags << "-f"
      when "-d", "--dir" then flags << "-d"
      else paths << a
      end
    end

    return say("rm: no path specified") if paths.empty?
    target_desc = paths.join(", ")

    if flags.include?("-r")
      print "  \e[31m[!] Recursively delete #{target_desc}? [y/N]\e[0m "
      confirm = $stdin.gets&.chomp
      return unless confirm&.downcase == "y"
    end

    flag_str = flags.uniq.join(" ")
    cmd = "rm #{flag_str} #{paths.map { |p| shell_escape(p) }.join(' ')} 2>&1 && echo OK"
    reply = request(target_ids.first, "exec", { cmd: cmd }, timeout: 15)
    return unless reply
    p = reply.payload
    out = (p[:stdout] || p[:stderr]).to_s.strip
    out.include?("OK") ? say("removed #{target_desc}") : say("rm: #{out}")
  end

  def cmd_mv(rest)
    parts = rest&.split(" ", 2)
    return say("usage: mv <source> <dest>") unless parts && parts.size == 2
    src, dst = parts.map(&:strip)
    reply = request(target_ids.first, "exec", { cmd: "mv #{shell_escape(src)} #{shell_escape(dst)} 2>&1 && echo OK" }, timeout: 15)
    return unless reply
    p = reply.payload
    out = (p[:stdout] || p[:stderr]).to_s.strip
    out.include?("OK") ? say("moved #{src} -> #{dst}") : say("mv: #{out}")
  end

  def cmd_cp(rest)
    args = rest&.strip
    return say("usage: cp [-r] <source> <dest>") if args.nil? || args.empty?
    tokens = args.split
    flags = tokens.select { |t| t.start_with?("-") }.join(" ")
    paths = tokens.reject { |t| t.start_with?("-") }
    return say("usage: cp [-r] <source> <dest>") unless paths.size == 2
    reply = request(target_ids.first, "exec", { cmd: "cp #{flags} #{shell_escape(paths[0])} #{shell_escape(paths[1])} 2>&1 && echo OK" }, timeout: 15)
    return unless reply
    p = reply.payload
    out = (p[:stdout] || p[:stderr]).to_s.strip
    out.include?("OK") ? say("copied #{paths[0]} -> #{paths[1]}") : say("cp: #{out}")
  end

  def cmd_chmod(rest)
    parts = rest&.split(" ", 2)
    return say("usage: chmod <mode> <path>") unless parts && parts.size == 2
    mode, path = parts.map(&:strip)
    reply = request(target_ids.first, "exec", { cmd: "chmod #{shell_escape(mode)} #{shell_escape(path)} 2>&1 && echo OK" }, timeout: 10)
    return unless reply
    p = reply.payload
    out = (p[:stdout] || p[:stderr]).to_s.strip
    out.include?("OK") ? say("chmod #{mode} #{path}") : say("chmod: #{out}")
  end
end
