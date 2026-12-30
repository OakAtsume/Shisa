# frozen_string_literal: true

# Interactive shell for the Shisa control server.
# Command implementations are split into modules under src/shell/.

require "openssl"
require "securerandom"
require "digest"
require "tempfile"
require "fileutils"
require "base64"
require "timeout"
require "readline"
require "io/console"
require_relative "storage"
require_relative "tunnel_server"
require_relative "alert_monitor"

# Thread-safe request-reply synchronization.
class ReplyWaiter
  def initialize
    @mutex = Mutex.new
    @pending = {}
  end

  def register(request_id)
    queue = Queue.new
    @mutex.synchronize { @pending[request_id] = queue }
    queue
  end

  def resolve(request_id, value)
    @mutex.synchronize { @pending[request_id]&.push(value) }
  end

  def unregister(request_id)
    @mutex.synchronize { @pending.delete(request_id) }
  end
end

class Shell
  CHUNK_SIZE = 65_536

  GLOBAL_COMMANDS = %w[
    use who list broadcast kick group alias note history script scp keys sweep grep alert help quit exit
  ].freeze

  CLIENT_COMMANDS = %w[
    cd pwd ls cat edit exec download upload ps top reboot shutdown
    ifconfig netstat forward tunnels tunnel socks sessions shell memfile
    cron journal restart migrate daemonize kill-daemon escalate
    service watch find pkg script scp route selinux firewall users
    who info back help quit exit update
  ].freeze

  REPLY_EVENTS = %w[
    fs_reply exec_reply sys_reply net_reply session_reply
    memfile_reply cron_reply journal_reply daemon_reply svc_reply shell_ready
    find_reply pkg_reply
    transfer_start transfer_done transfer_error transfer_ack
  ].freeze

  module Commands; end

  # ── command modules ──────────────────────────────────────────────────────
  require_relative "shell/help"
  require_relative "shell/filesystem"
  require_relative "shell/sysadmin"
  require_relative "shell/network"
  require_relative "shell/transfer"
  require_relative "shell/fleet"
  require_relative "shell/security"
  require_relative "shell/services"
  require_relative "shell/sessions"
  require_relative "shell/daemon"
  require_relative "shell/memfile"
  require_relative "shell/alerts"
  require_relative "shell/keys"
  require_relative "shell/scripts"

  include Commands::Help
  include Commands::Filesystem
  include Commands::Sysadmin
  include Commands::Network
  include Commands::Transfer
  include Commands::Fleet
  include Commands::Security
  include Commands::Services
  include Commands::Sessions
  include Commands::Daemon
  include Commands::Memfile
  include Commands::Alerts
  include Commands::Keys
  include Commands::Scripts

  attr_reader :storage

  # ── lifecycle ────────────────────────────────────────────────────────────

  def initialize(server)
    @server     = server
    @waiter     = ReplyWaiter.new
    @storage    = ServerStorage.new
    @tunnel_mgr = TunnelManager.new(server)
    @alert_mon  = AlertMonitor.new(self, server, @storage)
    @target     = nil
    @group      = nil
    @listen_sessions = {}
    @shell_active = nil
    @shell_closed = false
    @recording = false
    @recording_name = nil
    @recording_commands = []
    @transfer_chunks = {}
    @transfer_chunks_mutex = Mutex.new
    register_reply_handlers
    setup_readline
    @alert_mon.start
  end

  def run
    puts help_text
    catch(:quit) do
      loop do
        begin
          $current_prompt = prompt_string
          $current_prompt = "\e[31m[REC:#{@recording_name}]\e[0m #{$current_prompt}" if @recording
          line = Readline.readline($current_prompt, false)
          break if line.nil?
          line = line.strip
          next if line.empty?

          Readline::HISTORY.push(line)
          @storage.add_history(line, target: @target || (@group && "@#{@group}"))

          cmd, rest = line.split(" ", 2)

          @recording_commands << line if @recording && cmd.downcase != "script"

          if @target || @group
            dispatch_client(cmd, rest)
          else
            dispatch_global(cmd, rest)
          end
        rescue Interrupt
          puts
          next
        rescue => e
          say "error: #{e.message}"
        end
      end
    end
    cleanup
  end

  def handle_reply(env)
    @waiter.resolve(env.id, env) if env.id
  end

  def on_client_disconnect(client_id)
    @tunnel_mgr.close_client_tunnels(client_id)
    removed = @listen_sessions.select { |_id, info| info[:client_id] == client_id }
    removed.each_key { |id| @listen_sessions.delete(id) }
  end

  # ── readline ─────────────────────────────────────────────────────────────

  SUBCOMMANDS = {
    "group"   => %w[create delete add remove list rename],
    "tunnel"  => %w[close],
    "socks"   => %w[start stop list],
    "alert"   => %w[add remove list history clear],
    "keys"    => %w[list add remove reload],
    "note"    => %w[set clear],
    "script"  => %w[save run list delete stop],
    "service" => %w[status start stop restart enable disable list],
    "cron"    => %w[list add remove],
    "users"   => %w[list lock unlock lastlog],
    "selinux" => %w[status],
    "firewall"=> %w[status list add remove],
    "memfile" => %w[write read list delete exec],
    "escalate"=> %w[sudo su setuid script],
    "pkg"     => %w[list install remove search update],
    "sessions"=> %w[list listen stop],
    "forward" => %w[-L -R],
  }.freeze

  ID_COMMANDS = %w[use kick alias group broadcast scp].freeze

  LOCAL_PATH_COMMANDS = %w[upload update scp].freeze
  REMOTE_PATH_COMMANDS = %w[cd cat ls download mkdir rm mv cp chmod du edit find].freeze

  def setup_readline
    shell = self
    Readline.completion_proc = proc do |input|
      buf = Readline.line_buffer rescue input
      parts = buf.strip.split(" ", -1)
      cmd = parts[0]&.downcase
      word_idx = parts.size - 1

      if word_idx == 0
        # Completing the command name
        candidates = if shell.instance_variable_get(:@target) || shell.instance_variable_get(:@group)
          CLIENT_COMMANDS
        else
          GLOBAL_COMMANDS
        end
        matches = candidates.select { |c| c.start_with?(input.downcase) }
      elsif word_idx == 1
        # Completing first argument
        if ID_COMMANDS.include?(cmd)
          ids = shell.send(:completable_ids)
          matches = ids.select { |c| c.start_with?(input) }
        elsif SUBCOMMANDS.key?(cmd)
          matches = SUBCOMMANDS[cmd].select { |s| s.start_with?(input.downcase) }
        elsif LOCAL_PATH_COMMANDS.include?(cmd)
          matches = shell.send(:complete_local_path, input)
        elsif REMOTE_PATH_COMMANDS.include?(cmd)
          matches = shell.send(:complete_remote_path, input)
        end
      elsif word_idx >= 2
        # Completing later arguments
        sub = parts[1]&.downcase
        if cmd == "group" && %w[add remove].include?(sub) && word_idx == 2
          ids = shell.send(:completable_ids)
          matches = ids.select { |c| c.start_with?(input) }
        elsif cmd == "group" && %w[delete rename].include?(sub) && word_idx == 2
          groups = shell.instance_variable_get(:@storage).group_names
          matches = groups.select { |g| g.start_with?(input) }
        elsif cmd == "alias" && word_idx == 2
          ids = shell.send(:completable_ids)
          matches = ids.select { |c| c.start_with?(input) }
        elsif LOCAL_PATH_COMMANDS.include?(cmd)
          matches = shell.send(:complete_local_path, input)
        elsif REMOTE_PATH_COMMANDS.include?(cmd)
          matches = shell.send(:complete_remote_path, input)
        elsif cmd == "tunnel" && sub == "close"
          matches = shell.send(:completable_tunnel_ids, input)
        elsif cmd == "socks" && sub == "stop"
          matches = shell.send(:completable_tunnel_ids, input)
        end
      end

      matches = [] if matches.nil?
      if matches.size == 1 && matches.first.end_with?("/")
        Readline.completion_append_character = ""
      else
        Readline.completion_append_character = " "
      end
      matches.empty? ? nil : matches
    end
    Readline.completion_append_character = " "
  end

  private

  def completable_ids
    ids = []
    @server.clients.each do |sid, c|
      kid = c[:key_id]&.to_s
      ids << kid if kid && !kid.empty?
      info = c[:sysinfo] || {}
      hwid = (info[:hwid] || info["hwid"])&.to_s
      hostname = (info[:hostname] || info["hostname"])&.to_s
      ids << hwid if hwid && !hwid.empty?
      ids << hostname if hostname && !hostname.empty?
    end
    @storage.all_aliases.each { |a, _| ids << a }
    @storage.all_groups.each { |g, _| ids << "@#{g}" }
    ids.uniq
  end

  def complete_local_path(input)
    Dir.glob("#{input}*").map { |p| File.directory?(p) ? "#{p}/" : p }
  rescue
    []
  end

  def complete_remote_path(input)
    return [] unless @target
    sid = socket_for_id(@target)
    return [] unless sid
    begin
      dir = input.empty? ? "." : input
      is_partial = !input.end_with?("/") && !input.empty?
      if is_partial
        dir = File.dirname(input)
        prefix = File.basename(input)
      end
      cmd = is_partial ?
        "ls -1 #{shell_escape(dir)} 2>/dev/null | grep ^#{shell_escape(prefix)}" :
        "ls -1 #{shell_escape(dir)} 2>/dev/null"
      reply = request(sid, "exec", { cmd: cmd }, timeout: 3)
      return [] unless reply
      entries = reply.payload[:stdout].to_s.strip.lines.map(&:strip).reject(&:empty?)
      base = is_partial ? dir : input
      base = "" if base == "."
      base = "#{base}/" unless base.empty? || base.end_with?("/")
      entries.map { |e| "#{base}#{e}" }
    rescue
      []
    end
  end

  def completable_tunnel_ids(input)
    ids = []
    @tunnel_mgr.list.each { |t| ids << t.num.to_s }
    @tunnel_mgr.list_remote.each { |t| ids << t.num.to_s }
    @tunnel_mgr.list_socks.each { |s| ids << s.num.to_s }
    ids.select { |id| id.start_with?(input) }
  end

  # ── prompt ───────────────────────────────────────────────────────────────

  def prompt_string
    if @group
      members = alive_group_members
      "\e[35m[@#{@group} (#{members.size})]\e[0m> "
    elsif @target
      sid = socket_for_id(@target)
      label = if sid
        hostname = @server.clients.dig(sid, :sysinfo, :hostname)&.to_s
        al = @storage.alias_for(@target)
        if al
          al
        elsif hostname && !hostname.empty?
          hostname
        else
          @target[0, 12]
        end
      else
        @target[0, 12]
      end
      "\e[36m[#{label}]\e[0m> "
    else
      "\e[33mshisa\e[0m> "
    end
  end

  # ── identity helpers ──────────────────────────────────────────────────────

  def key_id_of(socket_id)
    @server.clients.dig(socket_id, :key_id)&.to_s
  end

  def hwid_of(socket_id)
    c = @server.clients[socket_id]
    return nil unless c
    info = c[:sysinfo]
    return nil unless info
    (info[:hwid] || info["hwid"])&.to_s
  end

  # Primary lookup: match by key_id, then fall back to HWID.
  # Accepts key_id, HWID, or prefix of either.
  def socket_for_id(identity)
    return nil unless identity
    # Exact key_id match
    @server.clients.each do |sid, c|
      return sid if c[:key_id] == identity
    end
    # Exact HWID match
    @server.clients.each do |sid, _|
      return sid if hwid_of(sid) == identity
    end
    # Prefix match (key_id first, then HWID)
    @server.clients.each do |sid, c|
      return sid if c[:key_id]&.start_with?(identity)
    end
    @server.clients.each do |sid, _|
      h = hwid_of(sid)
      return sid if h&.start_with?(identity)
    end
    nil
  end

  def socket_for_hwid(hwid)
    socket_for_id(hwid)
  end

  # ── target helpers ───────────────────────────────────────────────────────

  def target_ids
    if @group
      alive_group_members
    elsif @target
      sid = socket_for_id(@target)
      sid ? [sid] : []
    else
      []
    end
  end

  def alive_group_members
    @storage.group_members(@group).filter_map { |id| socket_for_id(id) }
  end

  def multi_target?
    @group != nil
  end

  def parallel_request(event, payload = nil, timeout: 30)
    ids = target_ids
    results = {}
    threads = ids.map do |cid|
      Thread.new do
        reply = request(cid, event, payload, timeout: timeout)
        results[cid] = reply
      end
    end
    threads.each(&:join)
    results
  end

  def print_multi(results, &block)
    results.each do |cid, reply|
      label = @server.clients.dig(cid, :sysinfo, :hostname)&.to_s
      label = @server.clients.dig(cid, :key_id)&.to_s&.slice(0, 8) if label.nil? || label.empty?
      label ||= cid[0, 8]
      prefix = "\e[90m[#{label}]\e[0m "
      if reply
        lines = block.call(reply)
        lines.each { |l| puts "#{prefix}#{l}" } if lines
      else
        puts "#{prefix}\e[31mtimeout\e[0m"
      end
    end
  end

  # ── dispatch ─────────────────────────────────────────────────────────────

  def dispatch_global(cmd, rest)
    case cmd.downcase
    when "use", "u"         then cmd_use(rest)
    when "who", "list"      then cmd_who
    when "broadcast", "bc"  then cmd_broadcast(rest)
    when "kick"             then cmd_kick(rest)
    when "group", "g"       then cmd_group(rest)
    when "alias"            then cmd_alias(rest)
    when "note", "notes"    then cmd_note(rest)
    when "history"          then cmd_history(rest)
    when "script"           then cmd_script(rest)
    when "scp"              then cmd_scp(rest)
    when "keys"             then cmd_keys(rest)
    when "sweep"            then cmd_sweep(rest)
    when "grep"             then cmd_grep(rest)
    when "alert", "alerts"  then cmd_alert(rest)
    when "help", "h", "?"   then (rest.nil? || rest.strip.empty?) ? puts(help_text) : cmd_help_topic(rest.strip)
    when "refresh"          then cmd_keys("reload")
    when "clear"            then printf("\033[2J\033[H")
    when "quit", "exit", "q" then throw :quit
    else say "unknown command '#{cmd}' — type 'help'"
    end
  end

  def dispatch_client(cmd, rest)
    if @target && !socket_for_id(@target)
      say "client #{@target[0,12]} disconnected"
      @target = nil
      return
    end

    case cmd.downcase
    # filesystem
    when "cd"                then require_single!(:cd) && cmd_cd(rest)
    when "pwd"               then cmd_pwd
    when "ls", "dir"         then cmd_ls(rest)
    when "cat", "type"       then require_single!(:cat) && cmd_cat(rest)
    when "edit"              then require_single!(:edit) && cmd_edit(rest)
    when "exec", "run", "!"  then cmd_exec(rest)
    when "download", "dl"    then require_single!(:download) && cmd_download(rest)
    when "upload", "ul"      then require_single!(:upload) && cmd_upload(rest)
    when "mkdir"             then cmd_mkdir(rest)
    when "rm"                then cmd_rm(rest)
    when "mv"                then cmd_mv(rest)
    when "cp"                then cmd_cp(rest)
    when "chmod"             then cmd_chmod(rest)
    # sysadmin
    when "ps"                then cmd_ps(rest)
    when "top"               then cmd_top
    when "df"                then cmd_df
    when "free"              then cmd_free
    when "du"                then cmd_du(rest)
    when "reboot"            then cmd_reboot
    when "shutdown"          then cmd_shutdown
    # network
    when "ifconfig", "ip"    then cmd_ifconfig
    when "netstat", "ss"     then cmd_netstat(rest)
    # tunnels
    when "forward", "fwd"    then require_single!(:forward) && cmd_forward(rest)
    when "tunnels"           then cmd_tunnels
    when "tunnel"            then cmd_tunnel(rest)
    when "socks"             then require_single!(:socks) && cmd_socks(rest)
    # sessions
    when "sessions", "session" then cmd_sessions(rest)
    # interactive shell
    when "shell"             then require_single!(:shell) && cmd_shell
    # memfile
    when "memfile", "mf"     then require_single!(:memfile) && cmd_memfile(rest)
    # cron
    when "cron"              then cmd_cron(rest)
    # journal / syslog
    when "journal", "log", "syslog" then cmd_journal(rest)
    # daemon control
    when "restart"           then cmd_restart
    when "migrate"           then cmd_migrate(rest)
    when "daemonize"         then cmd_daemonize(rest)
    when "kill-daemon"       then cmd_kill_daemon
    when "escalate"          then require_single!(:escalate) && cmd_escalate(rest)
    # systemd services
    when "service", "svc"    then cmd_service(rest)
    when "systemctl"         then cmd_service(rest)
    # watch / find / pkg
    when "watch"             then require_single!(:watch) && cmd_watch(rest)
    when "find"              then cmd_find(rest)
    when "pkg", "apt", "dnf", "pacman" then cmd_pkg(rest)
    when "route"             then require_single!(:route) && cmd_route(rest)
    when "update"            then require_single!(:update) && cmd_update(rest)
    # security / admin
    when "selinux", "se"     then cmd_selinux(rest)
    when "firewall", "fw"    then cmd_firewall(rest)
    when "users", "user"     then cmd_users(rest)
    # script / scp
    when "script"            then cmd_script(rest)
    when "scp"               then cmd_scp(rest)
    # meta
    when "who"               then cmd_who
    when "info"              then cmd_info
    when "back", "deselect"  then @target = nil; @group = nil
    when "help", "h", "?"    then (rest.nil? || rest.strip.empty?) ? puts(client_help_text) : cmd_help_topic(rest.strip)
    when "quit", "exit", "q" then throw :quit
    else say "unknown command '#{cmd}' — type 'help'"
    end
  end

  def require_single!(cmd)
    if multi_target?
      say "#{cmd} requires a single client (use <id>)"
      false
    else
      true
    end
  end

  # ── communication helpers ────────────────────────────────────────────────

  def register_reply_handlers
    shell = self
    REPLY_EVENTS.each do |evt|
      @server.on(evt) do |_client_id, _srv, env|
        shell.handle_reply(env)
      end
    end

    @server.on("session_data") do |_client_id, _srv, env|
      shell.handle_session_data(env)
    end

    @server.on("shell_output") do |_client_id, _srv, env|
      shell.handle_shell_output(env)
    end

    @server.on_binary_shell do |_client_id, _srv, session_id, data|
      shell.handle_binary_shell_output(session_id, data)
    end

    @server.on("shell_closed") do |_client_id, _srv, env|
      shell.handle_shell_closed(env)
    end

    @server.on_binary_transfer do |_client_id, _srv, req_id, data|
      shell.handle_binary_transfer_chunk(req_id, data)
    end
  end

  def request(client_id, event, payload = nil, timeout: 30)
    req_id = SecureRandom.hex(4)
    queue  = @waiter.register(req_id)
    send_req(client_id, event, payload, id: req_id)
    begin
      Timeout.timeout(timeout) { queue.pop }
    rescue Timeout::Error
      say "timed out waiting for #{event} reply"
      nil
    ensure
      @waiter.unregister(req_id)
    end
  end

  def send_req(client_id, event, payload = nil, id: nil)
    @server.send_envelope(
      client_id,
      Protocol::Envelope.new(event: event, id: id, payload: payload)
    )
  end

  # Resolve a user-provided identifier to a stable identity (key_id or HWID).
  # Priority: alias → exact key_id → exact HWID → prefix key_id → prefix HWID
  #           → exact hostname → prefix hostname → socket_id prefix
  def resolve(id)
    if (aliased = @storage.resolve_alias(id))
      if socket_for_id(aliased)
        return aliased
      else
        say "alias '#{id}' → #{aliased[0,12]} (offline)"
        return nil
      end
    end

    key_map = {}
    hwid_map = {}
    hostname_map = {}
    @server.clients.each do |sid, c|
      kid = c[:key_id]
      key_map[kid] = sid if kid
      hw = hwid_of(sid)
      hwid_map[hw] = sid if hw
      hname = c.dig(:sysinfo, :hostname)&.to_s
      hostname_map[hname] = (kid || hw) if hname && !hname.empty?
    end

    # Exact matches
    return id if key_map.key?(id)
    return id if hwid_map.key?(id)

    # Prefix matches — key_id first
    kid_matches = key_map.keys.select { |k| k.start_with?(id) }
    return kid_matches.first if kid_matches.size == 1

    hw_matches = hwid_map.keys.select { |h| h.start_with?(id) }
    return hw_matches.first if hw_matches.size == 1

    # Hostname
    hostname_map.each do |h, identity|
      return identity if h.downcase == id.downcase
    end
    hn_matches = hostname_map.select { |h, _| h.downcase.start_with?(id.downcase) }
    return hn_matches.values.first if hn_matches.size == 1

    # Socket ID prefix (backward compat)
    @server.clients.each do |sid, c|
      return (c[:key_id] || hwid_of(sid)) if sid == id || sid.start_with?(id)
    end

    if kid_matches.size > 1
      say "ambiguous key: #{kid_matches.map { |k| k[0,12] }.join(', ')}"
    elsif hw_matches.size > 1
      say "ambiguous HWID: #{hw_matches.map { |h| h[0,12] }.join(', ')}"
    elsif hn_matches.size > 1
      say "ambiguous hostname: #{hn_matches.keys.join(', ')}"
    else
      say "no client matching '#{id}'"
    end
    nil
  end

  # ── formatting helpers ──────────────────────────────────────────────────

  def paged(lines)
    if lines.size > 30 && $stdout.tty?
      IO.popen("less -R", "w") do |pager|
        lines.each { |l| pager.puts l }
      end
    else
      lines.each { |l| puts l }
    end
  rescue Errno::EPIPE
  end

  def bar(percent, width = 20)
    pct = [[percent, 0].max, 100].min
    filled = (pct / 100.0 * width).round.to_i
    color = pct > 90 ? "\e[31m" : (pct > 70 ? "\e[33m" : "\e[32m")
    "#{color}#{"█" * filled}\e[90m#{"░" * (width - filled)}\e[0m"
  end

  def fmt_bytes(n)
    n = n.to_i
    return "#{n} B"                       if n < 1024
    return "#{'%.1f' % (n / 1024.0)} KB"  if n < 1024**2
    return "#{'%.1f' % (n / 1024.0**2)} MB" if n < 1024**3
    "#{'%.1f' % (n / 1024.0**3)} GB"
  end

  def fmt_uptime(seconds)
    d = (seconds / 86400).to_i
    h = ((seconds % 86400) / 3600).to_i
    m = ((seconds % 3600) / 60).to_i
    parts = []
    parts << "#{d}d" if d > 0
    parts << "#{h}h" if h > 0
    parts << "#{m}m"
    parts.join(" ")
  end

  def shell_escape(s)
    "'" + s.gsub("'", "'\\''") + "'"
  end

  def say(line)
    print("\r\e[K#{line}\n")
  end

  def waiter_register(req_id)
    @waiter.register(req_id)
  end

  def waiter_unregister(req_id)
    @waiter.unregister(req_id)
  end

  def handle_binary_transfer_chunk(req_id, data)
    queue = @transfer_chunks_mutex.synchronize { @transfer_chunks[req_id] }
    queue&.push(data.b)
  end

  def transfer_chunks_register(req_id)
    q = Queue.new
    @transfer_chunks_mutex.synchronize { @transfer_chunks[req_id] = q }
    q
  end

  def transfer_chunks_unregister(req_id)
    @transfer_chunks_mutex.synchronize { @transfer_chunks.delete(req_id) }
  end

  def send_binary_transfer(client_id, req_id, data)
    @server.send_transfer_data(client_id, req_id, data)
  end

  def cleanup
    @alert_mon.stop
    @tunnel_mgr.list.each { |t| @tunnel_mgr.close_listener(t.num) }
    @server.clients.keys.each { |id| @server.disconnect(id) }
    puts "bye"
  end
end
