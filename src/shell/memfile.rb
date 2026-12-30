# frozen_string_literal: true

module Shell::Commands::Memfile
  def cmd_memfile(rest)
    return puts COMMAND_HELP["memfile"] if ["-h", "--help", "?"].include?(rest&.strip)
    sub, args = rest&.split(" ", 2) || [nil, nil]
    case sub&.downcase
    when "create", "edit"
      name = args&.strip
      return say("usage: memfile edit <name>") unless name && !name.empty?

      tmpfile = Tempfile.new(["shisa_memfile_", File.extname(name)])
      begin
        # Download existing content if any
        reply = request(target_ids.first, "memfile_read", { name: name }, timeout: 10)
        if reply && reply.payload && reply.payload[:data]
          content = Base64.decode64(reply.payload[:data].to_s)
          File.binwrite(tmpfile.path, content)
        end

        editor = ENV["EDITOR"] || ENV["VISUAL"] || "nano"
        system(editor, tmpfile.path)

        content = File.binread(tmpfile.path)
        b64 = Base64.strict_encode64(content)
        reply = request(target_ids.first, "memfile_write", { name: name, data: b64 }, timeout: 10)
        if reply && reply.payload
          p = reply.payload
          p[:error] ? say("memfile: #{p[:error]}") : say(p[:status].to_s)
        end
      ensure
        tmpfile.close
        tmpfile.unlink
      end

    when "exec", "run"
      parts = args&.split(" ", 2) || []
      name = parts[0]
      return say("usage: memfile exec <name> [interpreter]") unless name && !name.empty?
      interpreter = parts[1]&.strip
      payload = { name: name }
      payload[:interpreter] = interpreter if interpreter && !interpreter.empty?
      reply = request(target_ids.first, "memfile_exec", payload, timeout: 120)
      return unless reply
      p = reply.payload
      return say("memfile exec: #{p[:error]}") if p&.dig(:error)
      out = p[:stdout]&.to_s
      err = p[:stderr]&.to_s
      puts out if out && !out.empty?
      $stderr.puts "\e[31m#{err}\e[0m" if err && !err.empty?
      code = p[:exit_code]
      say "\e[33m[exit #{code}]\e[0m" if code && code != 0

    when "cat", "show"
      name = args&.strip
      return say("usage: memfile cat <name>") unless name && !name.empty?
      reply = request(target_ids.first, "memfile_read", { name: name }, timeout: 10)
      return unless reply
      p = reply.payload
      return say("memfile: #{p[:error]}") if p&.dig(:error)
      content = Base64.decode64(p[:data].to_s)
      puts content

    when "list", "ls", nil
      reply = request(target_ids.first, "memfile_list", nil, timeout: 10)
      return unless reply
      p = reply.payload
      files = p&.dig(:files)
      return say("no memfiles") unless files && !files.empty?
      files.each do |f|
        puts "  %-24s %s" % [f[:name], fmt_bytes(f[:size].to_i)]
      end

    when "delete", "rm"
      name = args&.strip
      return say("usage: memfile delete <name>") unless name && !name.empty?
      reply = request(target_ids.first, "memfile_delete", { name: name }, timeout: 10)
      return unless reply
      p = reply.payload
      p&.dig(:error) ? say("memfile: #{p[:error]}") : say(p[:status].to_s)

    when "upload", "ul"
      parts = args&.split(" ", 2)
      return say("usage: memfile upload <local-path> <name>") unless parts && parts.size == 2
      local_path, name = parts
      return say("local file not found: #{local_path}") unless File.exist?(local_path)

      content = File.binread(local_path)
      b64 = Base64.strict_encode64(content)
      reply = request(target_ids.first, "memfile_write", { name: name, data: b64 }, timeout: 30)
      if reply && reply.payload
        p = reply.payload
        p[:error] ? say("memfile: #{p[:error]}") : say("uploaded #{fmt_bytes(content.bytesize)} -> memfile '#{name}'")
      end

    else
      puts <<~TXT
        memfile edit <name>            create/edit in local editor, store in memory
        memfile upload <path> <name>   upload local file to client's memory
        memfile exec <name> [interp]   execute (default: bash). Never touches disk.
        memfile cat <name>             view contents
        memfile list                   list all in-memory files
        memfile delete <name>          delete from memory
      TXT
    end
  end
end
