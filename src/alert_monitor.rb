# frozen_string_literal: true

require "timeout"

class AlertMonitor
  CHECK_TYPES = {
    "disk"  => { unit: "%",  direction: :above },
    "mem"   => { unit: "MB", direction: :below },
    "load"  => { unit: "",   direction: :above },
    "cpu"   => { unit: "%",  direction: :above },
    "swap"  => { unit: "%",  direction: :above },
  }.freeze

  def initialize(shell, server, storage)
    @shell    = shell
    @server   = server
    @storage  = storage
    @running  = false
    @thread   = nil
    @interval = 60
    @mutex    = Mutex.new
  end

  def start
    return if @running
    @running = true
    @thread = Thread.new { monitor_loop }
  end

  def stop
    @running = false
    @thread&.join(5)
    @thread = nil
  end

  def running?
    @running
  end

  def interval=(seconds)
    @interval = [seconds, 10].max
  end

  def check_now
    run_checks
  end

  private

  def monitor_loop
    while @running
      begin
        run_checks
      rescue => ex
        $stderr.puts "[alert] monitor error: #{ex.message}"
      end
      wait_interval
    end
  end

  def wait_interval
    elapsed = 0
    while elapsed < @interval && @running
      sleep 1
      elapsed += 1
    end
  end

  def run_checks
    alerts = @storage.all_alerts
    return if alerts.empty?

    alerts.each do |name, rule|
      next unless rule["enabled"] != false

      target = rule["target"]
      sids = resolve_target(target)
      next if sids.empty?

      check = parse_condition(rule["condition"])
      next unless check

      triggered = {}
      sids.each do |sid|
        hwid = hwid_of(sid)
        next unless hwid

        begin
          value = run_check(sid, check)
          next if value.nil?

          tripped = evaluate(value, check[:threshold], check[:direction])
          if tripped
            triggered[hwid] = { "value" => format_value(value, check), "time" => Time.now.strftime("%Y-%m-%d %H:%M:%S") }
            was_triggered = rule.dig("triggered", hwid)
            unless was_triggered
              @storage.add_alert_event(name, hwid, format_value(value, check), "triggered")
              hostname = @server.clients.dig(sid, :sysinfo, :hostname)&.to_s
              label = hostname && !hostname.empty? ? "#{hwid[0,12]} (#{hostname})" : hwid[0,12]
              @shell.send(:say, "\e[31m[ALERT] #{name}: #{label} — #{check[:type]} #{format_value(value, check)} (threshold: #{format_threshold(check)})\e[0m")
            end
          end
        rescue => ex
          # skip client on error
        end
      end

      old_triggered = rule["triggered"] || {}
      old_triggered.each_key do |hwid|
        unless triggered.key?(hwid)
          @storage.add_alert_event(name, hwid, "resolved", "resolved")
        end
      end

      @storage.update_alert_state(name, {
        "triggered"  => triggered,
        "last_check" => Time.now.strftime("%Y-%m-%d %H:%M:%S"),
      })
    end
  end

  def parse_condition(condition)
    return nil unless condition.is_a?(String)
    cond = condition.strip.downcase

    if cond =~ /\Adisk\s+(\S+)\s*>\s*(\d+)%?\z/
      { type: "disk", mount: $1, threshold: $2.to_f, direction: :above, unit: "%" }
    elsif cond =~ /\A(?:mem|free|memory)\s*<\s*(\d+)\s*(mb|gb)?\z/
      val = $1.to_f
      val *= 1024 if $2 == "gb"
      { type: "mem", threshold: val, direction: :below, unit: "MB" }
    elsif cond =~ /\Aload\s*>\s*([\d.]+)\z/
      { type: "load", threshold: $1.to_f, direction: :above, unit: "" }
    elsif cond =~ /\Acpu\s*>\s*(\d+)%?\z/
      { type: "cpu", threshold: $1.to_f, direction: :above, unit: "%" }
    elsif cond =~ /\Aswap\s*>\s*(\d+)%?\z/
      { type: "swap", threshold: $1.to_f, direction: :above, unit: "%" }
    end
  end

  def run_check(sid, check)
    cmd = case check[:type]
    when "disk"
      "df #{shell_escape(check[:mount])} --output=pcent 2>/dev/null | tail -1 | tr -d '% '"
    when "mem"
      "free -m 2>/dev/null | awk '/Mem:/ {print $7}'"
    when "load"
      "awk '{print $1}' /proc/loadavg 2>/dev/null"
    when "cpu"
      "awk '/^cpu / {u=$2+$4; t=$2+$3+$4+$5+$6+$7+$8; if(t>0) printf \"%.1f\", u/t*100}' /proc/stat 2>/dev/null"
    when "swap"
      "free 2>/dev/null | awk '/Swap:/ {if($2>0) printf \"%.0f\", $3/$2*100; else print 0}'"
    end
    return nil unless cmd

    reply = exec_on(sid, cmd, timeout: 10)
    return nil unless reply

    out = reply.payload[:stdout]&.to_s&.strip
    return nil if out.nil? || out.empty?
    out.to_f
  end

  def evaluate(value, threshold, direction)
    case direction
    when :above then value > threshold
    when :below then value < threshold
    else false
    end
  end

  def format_value(value, check)
    case check[:unit]
    when "%" then "#{value.round(1)}%"
    when "MB" then "#{value.round(0)}MB"
    else value.to_s
    end
  end

  def format_threshold(check)
    op = check[:direction] == :above ? ">" : "<"
    "#{op} #{check[:threshold]}#{check[:unit]}"
  end

  def resolve_target(spec)
    return [] unless spec
    if spec == "*" || spec == "@all"
      @server.clients.keys
    elsif spec.start_with?("@")
      gname = spec[1..]
      @storage.group_members(gname).filter_map { |hwid| socket_for_hwid(hwid) }
    else
      hwid = @storage.resolve_alias(spec) || spec
      sid = socket_for_hwid(hwid)
      return [sid] if sid
      @server.clients.each do |s, c|
        hostname = c.dig(:sysinfo, :hostname)&.to_s
        return [s] if hostname == spec
      end
      []
    end
  end

  def hwid_of(sid)
    c = @server.clients[sid]
    return nil unless c
    info = c[:sysinfo]
    return nil unless info
    (info[:hwid] || info["hwid"])&.to_s
  end

  def socket_for_hwid(identity)
    return nil unless identity
    # Exact key_id match
    @server.clients.each do |sid, c|
      return sid if c[:key_id] == identity
    end
    # Exact HWID match
    match = nil
    @server.clients.each do |sid, c|
      kid = c[:key_id]
      h = hwid_of(sid)
      if kid&.start_with?(identity)
        return sid if kid == identity
        match = sid
      end
      if h && (h == identity || h.start_with?(identity))
        return sid if h == identity
        match ||= sid
      end
    end
    match
  end

  def exec_on(sid, cmd, timeout: 10)
    req_id = SecureRandom.hex(4)
    queue = @shell.send(:waiter_register, req_id)
    @shell.send(:send_req, sid, "exec", { cmd: cmd }, id: req_id)
    begin
      Timeout.timeout(timeout) { queue.pop }
    rescue Timeout::Error
      nil
    ensure
      @shell.send(:waiter_unregister, req_id)
    end
  end

  def shell_escape(s)
    "'" + s.to_s.gsub("'", "'\\''") + "'"
  end
end
