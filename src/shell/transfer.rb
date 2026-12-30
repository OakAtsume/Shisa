# frozen_string_literal: true

require "extlz4"

module Shell::Commands::Transfer
  LZ4_MAX_CHUNK = 65_536
  def cmd_download(rest)
    return puts COMMAND_HELP["download"] if ["-h", "--help", "?"].include?(rest&.strip)
    parts = rest&.split(" ", 2)
    return say("usage: download <remote-path> <local-path>") unless parts && parts.size >= 2
    remote_path, local_path = parts

    reply = request(target_ids.first, "exec", { cmd: "if [ -d #{shell_escape(remote_path)} ]; then echo DIR; elif ls -d #{shell_escape(remote_path)} 2>/dev/null | wc -l | tr -d ' '; then true; fi" }, timeout: 10)
    if reply
      out = reply.payload[:stdout].to_s.strip
      if out.start_with?("DIR")
        return download_directory(target_ids.first, remote_path, local_path)
      end
      count = out.lines.last&.strip.to_i rescue 0
      if count > 1
        return download_glob(target_ids.first, remote_path, local_path)
      end
    end

    say "downloading #{remote_path}..."
    result = transfer_download(target_ids.first, remote_path, local_path)
    result[:success] ? say("downloaded #{fmt_bytes(result[:size])} -> #{local_path}") : say("failed: #{result[:error]}")
  end

  def cmd_upload(rest)
    return puts COMMAND_HELP["upload"] if ["-h", "--help", "?"].include?(rest&.strip)
    parts = rest&.split(" ", 2)
    return say("usage: upload <local-path> <remote-path>") unless parts && parts.size >= 2
    local_path, remote_path = parts

    local_files = Dir.glob(local_path)
    if local_files.empty?
      return say("no files matching: #{local_path}")
    elsif local_files.size == 1 && File.file?(local_files.first)
      say "uploading #{local_files.first}..."
      result = transfer_upload(target_ids.first, local_files.first, remote_path)
      return result[:success] ? say("uploaded #{fmt_bytes(result[:size])} -> #{remote_path}") : say("failed: #{result[:error]}")
    end

    files = local_files.select { |f| File.file?(f) }
    if files.empty?
      if local_files.size == 1 && File.directory?(local_files.first)
        files = Dir.glob(File.join(local_files.first, "**", "*")).select { |f| File.file?(f) }
        base = local_files.first
      else
        return say("no regular files found")
      end
    else
      base = File.dirname(local_path.sub(/\*.*/, ""))
    end

    say "uploading #{files.size} file(s)..."
    ok = 0
    fail_count = 0
    files.each_with_index do |f, i|
      rel = f.sub(%r{^#{Regexp.escape(base)}/?}, "")
      dest = File.join(remote_path, rel)
      dir = File.dirname(dest)
      request(target_ids.first, "exec", { cmd: "mkdir -p #{shell_escape(dir)}" }, timeout: 5) if dir != "." && dir != remote_path
      print "\r  [#{i + 1}/#{files.size}] #{rel}"
      result = transfer_upload(target_ids.first, f, dest)
      result[:success] ? ok += 1 : fail_count += 1
    end
    puts
    say "uploaded #{ok}/#{files.size} file(s) -> #{remote_path}#{fail_count > 0 ? " (#{fail_count} failed)" : ""}"
  end

  def cmd_update(rest)
    return puts COMMAND_HELP["update"] if ["-h", "--help", "?"].include?(rest&.strip)
    local_file = rest&.strip
    return say("usage: update <local-file>  — push a file to the client's install path") if local_file.nil? || local_file.empty?
    return say("local file not found: #{local_file}") unless File.exist?(local_file)

    sid = target_ids.first
    info = @server.clients.dig(sid, :sysinfo)
    remote_path = (info[:executable_path] || info["executable_path"])&.to_s&.strip rescue nil
    if remote_path.nil? || remote_path.empty? || remote_path == "unknown"
      reply = request(sid, "exec", { cmd: "readlink -f /proc/self/exe 2>/dev/null" }, timeout: 5)
      remote_path = reply&.payload&.dig(:stdout)&.to_s&.strip
    end
    return say("couldn't determine client install path") if remote_path.nil? || remote_path.empty?

    say "pushing #{local_file} -> #{remote_path} (#{fmt_bytes(File.size(local_file))})"
    print "  \e[33mThis will overwrite the running binary. Continue? [y/N]\e[0m "
    confirm = $stdin.gets&.chomp
    return unless confirm&.downcase == "y"

    esc_path = shell_escape(remote_path)
    backup = "/tmp/shisa.bak.#{Time.now.to_i}"
    esc_backup = shell_escape(backup)

    say "backing up to #{backup}..."
    reply = request(sid, "exec", { cmd: "cp #{esc_path} #{esc_backup} 2>&1" }, timeout: 10)
    cp_out = reply&.payload&.dig(:stdout)&.to_s&.strip
    if cp_out && !cp_out.empty? && cp_out.include?("No such file")
      say "warning: backup failed (#{cp_out}), continuing anyway"
    end

    say "removing old binary..."
    request(sid, "exec", { cmd: "rm -f #{esc_path}" }, timeout: 5)

    say "uploading..."
    result = transfer_upload(sid, local_file, remote_path)
    if result[:success]
      request(sid, "exec", { cmd: "chmod +x #{esc_path}" }, timeout: 5)
      say "updated #{remote_path} (#{fmt_bytes(result[:size])}). Restart client to use the new version."
      say "backup at #{backup} (rm when confirmed working)"
    else
      say "upload failed: #{result[:error]}"
      say "restoring from backup..."
      restore = request(sid, "exec", { cmd: "mv #{esc_backup} #{esc_path} && chmod +x #{esc_path} 2>&1" }, timeout: 10)
      if restore&.payload&.dig(:stdout)&.to_s&.strip&.empty?
        say "restored from backup"
      else
        say "restore result: #{restore&.payload&.dig(:stdout)&.to_s&.strip}"
      end
    end
  end

  def cmd_scp(rest)
    return puts COMMAND_HELP["scp"] if ["-h", "--help", "?"].include?(rest&.strip)
    parts = rest&.split
    return say("usage: scp <src-id>:<path> <dst-id>:<path>") unless parts && parts.size == 2

    src_spec, dst_spec = parts
    src_parts = src_spec.split(":", 2)
    dst_parts = dst_spec.split(":", 2)

    unless src_parts.size == 2 && dst_parts.size == 2
      return say("format: <id>:<path> <id>:<path>")
    end

    src_id, src_path = src_parts
    dst_id, dst_path = dst_parts

    src_hwid = resolve(src_id)
    return unless src_hwid
    dst_hwid = resolve(dst_id)
    return unless dst_hwid

    src_sid = socket_for_hwid(src_hwid)
    dst_sid = socket_for_hwid(dst_hwid)
    return say("source client offline") unless src_sid
    return say("destination client offline") unless dst_sid

    reply = request(src_sid, "exec", { cmd: "if [ -d #{shell_escape(src_path)} ]; then find #{shell_escape(src_path)} -type f 2>/dev/null; else ls -d #{src_path} 2>/dev/null; fi" }, timeout: 15)
    return say("failed to resolve source path") unless reply
    files = reply.payload[:stdout].to_s.strip.lines.map(&:strip).reject(&:empty?)
    return say("no files matching #{src_path}") if files.empty?

    is_multi = files.size > 1
    if is_multi
      say "transferring #{files.size} file(s): #{src_id}:#{src_path} -> #{dst_id}:#{dst_path}"
      request(dst_sid, "exec", { cmd: "mkdir -p #{shell_escape(dst_path)}" }, timeout: 5)
    end

    ok = 0
    files.each_with_index do |f, i|
      tmpfile = Tempfile.new("shisa_scp_")
      begin
        rel = is_multi ? File.basename(f) : nil
        dest = is_multi ? File.join(dst_path, rel) : dst_path
        label = is_multi ? "[#{i + 1}/#{files.size}] #{File.basename(f)}" : f
        print "\r  #{label}: downloading..."

        result = transfer_download(src_sid, f, tmpfile.path)
        unless result[:success]
          say "\n  #{label}: download failed: #{result[:error]}"
          next
        end

        print "\r  #{label}: uploading...   "
        result = transfer_upload(dst_sid, tmpfile.path, dest)
        if result[:success]
          ok += 1
          print "\r  #{label}: #{fmt_bytes(result[:size])}     \n" if is_multi
        else
          say "\n  #{label}: upload failed: #{result[:error]}"
        end
      ensure
        tmpfile.close
        tmpfile.unlink
      end
    end

    if is_multi
      fail_count = files.size - ok
      say "transferred #{ok}/#{files.size} file(s)#{fail_count > 0 ? " (#{fail_count} failed)" : ""}"
    else
      say "transferred: #{src_spec} -> #{dst_spec}" if ok > 0
    end
  end

  def transfer_download(client_id, remote_path, local_path)
    req_id = SecureRandom.hex(4)
    queue  = @waiter.register(req_id)
    chunk_queue = transfer_chunks_register(req_id)
    send_req(client_id, "transfer_request", { path: remote_path }, id: req_id)

    meta = nil
    begin
      Timeout.timeout(15) do
        env = queue.pop
        case env.event
        when "transfer_error"
          return { success: false, error: env.payload&.dig(:error) || "remote error" }
        when "transfer_start"
          meta = env.payload
        else
          return { success: false, error: "unexpected: #{env.event}" }
        end
      end
    rescue Timeout::Error
      return { success: false, error: "timeout waiting for transfer start" }
    end

    total_size   = meta[:total_size].to_i
    expected_sha = meta[:sha256].to_s
    compressed   = meta[:compressed] == true
    received     = 0
    chunks       = []
    done         = false

    # Drain JSON events (transfer_done/transfer_error) in a background thread
    done_error = nil
    drain = Thread.new do
      begin
        Timeout.timeout(600) do
          env = queue.pop
          case env.event
          when "transfer_done"
            done = true
          when "transfer_error"
            done_error = env.payload&.dig(:error) || "transfer error"
            done = true
          end
        end
      rescue Timeout::Error
        done_error = "transfer timed out"
        done = true
      end
    end

    begin
      Timeout.timeout(600) do
        until done && chunk_queue.empty?
          data = nil
          begin
            Timeout.timeout(1) { data = chunk_queue.pop }
          rescue Timeout::Error
            next
          end
          next unless data
          chunk = compressed ? LZ4.block_decode(data, LZ4_MAX_CHUNK) : data
          raise "decompressed chunk exceeds max size" if chunk.bytesize > LZ4_MAX_CHUNK
          chunks << chunk
          received += chunk.bytesize
          raise "total decompressed size exceeds declared total_size" if received > total_size
          pct = total_size > 0 ? (received * 100.0 / total_size).round(1) : 100
          print "\r  #{fmt_bytes(received)} / #{fmt_bytes(total_size)} (#{pct}%)"
        end
      end
    rescue Timeout::Error
      puts
      return { success: false, error: "transfer timed out" }
    ensure
      @waiter.unregister(req_id)
      transfer_chunks_unregister(req_id)
    end
    puts

    return { success: false, error: done_error } if done_error

    file_data = chunks.join.b
    sha = Digest::SHA256.hexdigest(file_data)
    if sha != expected_sha
      return { success: false, error: "SHA256 mismatch (expected #{expected_sha[0,8]}…, got #{sha[0,8]}…)" }
    end

    File.binwrite(local_path, file_data)
    { success: true, size: file_data.bytesize }
  end

  def transfer_upload(client_id, local_path, remote_path)
    data       = File.binread(local_path)
    sha        = Digest::SHA256.hexdigest(data)
    total_size = data.bytesize
    req_id     = SecureRandom.hex(4)
    queue      = @waiter.register(req_id)

    send_req(client_id, "transfer_push", {
      path: remote_path, total_size: total_size, chunk_size: CHUNK_SIZE, sha256: sha,
      compressed: true,
    }, id: req_id)

    offset = 0
    while offset < total_size
      chunk_end = [offset + CHUNK_SIZE, total_size].min
      chunk     = data.byteslice(offset, chunk_end - offset)
      compressed = LZ4.block_encode(chunk)
      send_binary_transfer(client_id, req_id, compressed)
      offset = chunk_end
      pct = total_size > 0 ? (offset * 100.0 / total_size).round(1) : 100
      print "\r  #{fmt_bytes(offset)} / #{fmt_bytes(total_size)} (#{pct}%)"
    end

    send_req(client_id, "transfer_done", nil, id: req_id)
    puts

    begin
      Timeout.timeout(30) do
        env = queue.pop
        if env.event == "transfer_ack"
          p = env.payload
          ok = p && (p[:success] == true || p[:success] == "true")
          ok ? { success: true, size: total_size } : { success: false, error: p&.dig(:error) || "rejected" }
        else
          { success: false, error: "unexpected: #{env.event}" }
        end
      end
    rescue Timeout::Error
      { success: false, error: "timeout waiting for ack" }
    ensure
      @waiter.unregister(req_id)
    end
  end

  def download_directory(sid, remote_path, local_path)
    say "listing remote directory #{remote_path}..."
    reply = request(sid, "exec", { cmd: "find #{shell_escape(remote_path)} -type f 2>/dev/null" }, timeout: 30)
    return say("failed to list directory") unless reply
    files = reply.payload[:stdout].to_s.strip.lines.map(&:strip).reject(&:empty?)
    return say("no files found in #{remote_path}") if files.empty?

    say "downloading #{files.size} file(s)..."
    FileUtils.mkdir_p(local_path)
    ok = 0
    files.each_with_index do |f, i|
      rel = f.sub(%r{^#{Regexp.escape(remote_path)}/?}, "")
      dest = File.join(local_path, rel)
      FileUtils.mkdir_p(File.dirname(dest))
      print "\r  [#{i + 1}/#{files.size}] #{rel}"
      result = transfer_download(sid, f, dest)
      ok += 1 if result[:success]
    end
    puts
    fail_count = files.size - ok
    say "downloaded #{ok}/#{files.size} file(s) -> #{local_path}#{fail_count > 0 ? " (#{fail_count} failed)" : ""}"
  end

  def download_glob(sid, pattern, local_path)
    say "resolving #{pattern}..."
    reply = request(sid, "exec", { cmd: "ls -d #{pattern} 2>/dev/null" }, timeout: 10)
    return say("no matches for #{pattern}") unless reply
    files = reply.payload[:stdout].to_s.strip.lines.map(&:strip).reject(&:empty?)
    return say("no matches for #{pattern}") if files.empty?

    say "downloading #{files.size} file(s)..."
    FileUtils.mkdir_p(local_path)
    ok = 0
    files.each_with_index do |f, i|
      dest = File.join(local_path, File.basename(f))
      print "\r  [#{i + 1}/#{files.size}] #{File.basename(f)}"
      result = transfer_download(sid, f, dest)
      ok += 1 if result[:success]
    end
    puts
    fail_count = files.size - ok
    say "downloaded #{ok}/#{files.size} file(s) -> #{local_path}#{fail_count > 0 ? " (#{fail_count} failed)" : ""}"
  end
end
