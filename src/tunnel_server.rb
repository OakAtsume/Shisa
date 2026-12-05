# frozen_string_literal: true

require "socket"
require "securerandom"
require "timeout"

class TunnelManager
  TUNNEL_BUF = 32768

  TunnelListener = Struct.new(
    :num, :client_id, :tcp_server, :local_port,
    :remote_host, :remote_port, :accept_thread,
    :connections, :active,
    keyword_init: true
  )

  TunnelConn = Struct.new(
    :conn_id, :listener_num, :socket, :client_id, :reader_thread,
    keyword_init: true
  )

  RemoteTunnel = Struct.new(
    :num, :client_id, :listener_id, :remote_port,
    :local_host, :local_port, :connections, :active,
    keyword_init: true
  )

  SocksProxy = Struct.new(
    :num, :client_id, :tcp_server, :local_port,
    :accept_thread, :connections, :active,
    keyword_init: true
  )

  def initialize(server)
    @server    = server
    @listeners = {}
    @rlisteners = {}
    @socks     = {}
    @conns     = {}
    @next_num  = 1
    @mutex     = Mutex.new
    @ready     = {}
    register_handlers
  end

  def forward_local(client_id, local_port, remote_host, remote_port)
    tcp = TCPServer.new("127.0.0.1", local_port)

    num = @mutex.synchronize do
      n = @next_num
      @next_num += 1
      n
    end

    listener = TunnelListener.new(
      num:         num,
      client_id:   client_id,
      tcp_server:  tcp,
      local_port:  local_port,
      remote_host: remote_host,
      remote_port: remote_port,
      connections: [],
      active:      true,
    )

    listener.accept_thread = Thread.new { accept_loop(listener) }
    @mutex.synchronize { @listeners[num] = listener }
    num
  rescue Errno::EADDRINUSE
    raise "port #{local_port} already in use"
  end

  def forward_remote(client_id, remote_port, local_host, local_port)
    listener_id = SecureRandom.hex(6)

    num = @mutex.synchronize do
      n = @next_num
      @next_num += 1
      n
    end

    rt = RemoteTunnel.new(
      num:         num,
      client_id:   client_id,
      listener_id: listener_id,
      remote_port: remote_port,
      local_host:  local_host,
      local_port:  local_port,
      connections: [],
      active:      true,
    )

    @mutex.synchronize do
      @rlisteners[num] = rt
      @ready[listener_id] = Queue.new
    end

    @server.send_envelope(client_id, Protocol::Envelope.new(
      event: "rtunnel_listen", id: listener_id,
      payload: { port: remote_port }
    ))

    ready_q = @mutex.synchronize { @ready[listener_id] }
    begin
      Timeout.timeout(15) do
        status = ready_q.pop
        unless status == :ready
          @mutex.synchronize { @rlisteners.delete(num) }
          raise "client rejected remote listen"
        end
      end
    rescue Timeout::Error
      @mutex.synchronize { @rlisteners.delete(num) }
      raise "client timed out starting remote listener"
    ensure
      @mutex.synchronize { @ready.delete(listener_id) }
    end

    num
  end

  def list
    @mutex.synchronize { @listeners.values.map(&:dup) }
  end

  def list_remote
    @mutex.synchronize { @rlisteners.values.map(&:dup) }
  end

  def connection_count(listener_num)
    @mutex.synchronize do
      l = @listeners[listener_num] || @rlisteners[listener_num] || @socks[listener_num]
      l ? l.connections.size : 0
    end
  end

  def close_listener(num)
    listener = @mutex.synchronize { @listeners.delete(num) }
    if listener
      listener.active = false
      listener.tcp_server.close rescue nil
      listener.connections.dup.each { |cid| close_conn(cid) }
      return true
    end

    rt = @mutex.synchronize { @rlisteners.delete(num) }
    if rt
      rt.active = false
      @server.send_envelope(rt.client_id, Protocol::Envelope.new(
        event: "rtunnel_stop", id: rt.listener_id
      )) rescue nil
      rt.connections.dup.each { |cid| close_conn(cid) }
      return true
    end

    return socks_stop(num) if @mutex.synchronize { @socks.key?(num) }

    false
  end

  def close_client_tunnels(client_id)
    nums = @mutex.synchronize do
      local  = @listeners.select  { |_, l| l.client_id == client_id }.keys
      remote = @rlisteners.select { |_, r| r.client_id == client_id }.keys
      socks  = @socks.select      { |_, s| s.client_id == client_id }.keys
      local + remote + socks
    end
    nums.each { |n| close_listener(n) }
  end

  # ── SOCKS5 proxy ──────────────────────────────────────────────────────

  def socks_start(client_id, local_port, bind_addr: "127.0.0.1")
    tcp = TCPServer.new(bind_addr, local_port)

    num = @mutex.synchronize do
      n = @next_num
      @next_num += 1
      n
    end

    proxy = SocksProxy.new(
      num:         num,
      client_id:   client_id,
      tcp_server:  tcp,
      local_port:  local_port,
      connections: [],
      active:      true,
    )

    proxy.accept_thread = Thread.new { socks_accept_loop(proxy) }
    @mutex.synchronize { @socks[num] = proxy }
    num
  rescue Errno::EADDRINUSE
    raise "port #{local_port} already in use"
  end

  def socks_stop(num)
    proxy = @mutex.synchronize { @socks.delete(num) }
    return false unless proxy
    proxy.active = false
    proxy.tcp_server.close rescue nil
    proxy.connections.dup.each { |cid| close_conn(cid) }
    true
  end

  def list_socks
    @mutex.synchronize { @socks.values.map(&:dup) }
  end

  # ── event handlers ────────────────────────────────────────────────────

  def on_tunnel_ready(conn_id)
    @mutex.synchronize do
      @ready[conn_id]&.push(:ready)
    end
  end

  def on_tunnel_error(conn_id, payload)
    @mutex.synchronize do
      @ready[conn_id]&.push(:error)
    end
    close_conn(conn_id)
  end

  def on_tunnel_data_binary(conn_id, data)
    conn = @mutex.synchronize { @conns[conn_id] }
    return unless conn
    begin
      conn.socket.write(data)
    rescue => ex
      $stderr.puts "[tunnel] write error on #{conn_id}: #{ex.message}"
      close_conn(conn_id)
    end
  end

  def on_tunnel_close(conn_id)
    close_conn(conn_id)
  end

  private

  def register_handlers
    mgr = self

    %w[tunnel_ready tunnel_error tunnel_close].each do |evt|
      @server.on(evt) do |_client_id, _srv, env|
        next unless env.id
        begin
          case evt
          when "tunnel_ready" then mgr.on_tunnel_ready(env.id)
          when "tunnel_error" then mgr.on_tunnel_error(env.id, env.payload)
          when "tunnel_close" then mgr.on_tunnel_close(env.id)
          end
        rescue => ex
          $stderr.puts "[tunnel] handler error (#{evt}): #{ex.message}"
        end
      end
    end

    # Binary tunnel data handler
    @server.on_binary_tunnel do |client_id, _srv, conn_id, data|
      begin
        mgr.on_tunnel_data_binary(conn_id, data)
      rescue => ex
        $stderr.puts "[tunnel] binary data error on #{conn_id}: #{ex.message}"
        mgr.on_tunnel_close(conn_id)
      end
    end

    @server.on("rtunnel_ready") do |_client_id, _srv, env|
      mgr.on_tunnel_ready(env.id) if env.id
    end

    @server.on("rtunnel_error") do |_client_id, _srv, env|
      mgr.on_tunnel_error(env.id, env.payload) if env.id
    end

    @server.on("rtunnel_accept") do |client_id, _srv, env|
      next unless env.id && env.payload
      Thread.new do
        begin
          mgr.send(:handle_rtunnel_accept, client_id, env.id, env.payload)
        rescue => ex
          $stderr.puts "[tunnel] rtunnel_accept error: #{ex.message}"
        end
      end
    end
  end

  def accept_loop(listener)
    while listener.active
      begin
        socket = listener.tcp_server.accept
      rescue IOError, Errno::EBADF
        break
      end
      Thread.new do
        begin
          handle_connection(listener, socket)
        rescue => ex
          $stderr.puts "[tunnel] connection handler error: #{ex.message}"
          socket.close rescue nil
        end
      end
    end
  end

  def handle_connection(listener, local_socket)
    conn_id = SecureRandom.hex(6)
    conn = TunnelConn.new(
      conn_id:      conn_id,
      listener_num: listener.num,
      socket:       local_socket,
      client_id:    listener.client_id,
    )

    @mutex.synchronize do
      @conns[conn_id] = conn
      listener.connections << conn_id
      @ready[conn_id] = Queue.new
    end

    @server.send_envelope(listener.client_id, Protocol::Envelope.new(
      event: "tunnel_open", id: conn_id,
      payload: { host: listener.remote_host, port: listener.remote_port }
    ))

    ready_q = @mutex.synchronize { @ready[conn_id] }
    begin
      Timeout.timeout(15) do
        status = ready_q.pop
        unless status == :ready
          close_conn(conn_id)
          return
        end
      end
    rescue Timeout::Error
      close_conn(conn_id)
      return
    ensure
      @mutex.synchronize { @ready.delete(conn_id) }
    end

    # Relay: local socket → binary tunnel → client
    begin
      loop do
        chunk = local_socket.recv(TUNNEL_BUF)
        break if chunk.nil? || chunk.empty?
        @server.send_tunnel_data(listener.client_id, conn_id, chunk)
      end
    rescue IOError, Errno::EBADF, Errno::ECONNRESET
    rescue => ex
      $stderr.puts "[tunnel] relay error on #{conn_id}: #{ex.message}"
    ensure
      @server.send_envelope(listener.client_id, Protocol::Envelope.new(
        event: "tunnel_close", id: conn_id
      )) rescue nil
      close_conn(conn_id)
    end
  end

  def handle_rtunnel_accept(client_id, conn_id, payload)
    listener_id = payload[:listener] || payload["listener"]
    return unless listener_id

    rt = @mutex.synchronize do
      @rlisteners.values.find { |r| r.listener_id == listener_id.to_s }
    end
    return unless rt && rt.active

    begin
      local_socket = TCPSocket.new(rt.local_host, rt.local_port)
      local_socket.setsockopt(Socket::IPPROTO_TCP, Socket::TCP_NODELAY, 1)
    rescue => e
      @server.send_envelope(client_id, Protocol::Envelope.new(
        event: "tunnel_close", id: conn_id
      )) rescue nil
      return
    end

    conn = TunnelConn.new(
      conn_id:      conn_id,
      listener_num: rt.num,
      socket:       local_socket,
      client_id:    client_id,
    )

    @mutex.synchronize do
      @conns[conn_id] = conn
      rt.connections << conn_id
    end

    begin
      loop do
        chunk = local_socket.recv(TUNNEL_BUF)
        break if chunk.nil? || chunk.empty?
        @server.send_tunnel_data(client_id, conn_id, chunk)
      end
    rescue IOError, Errno::EBADF, Errno::ECONNRESET
    rescue => ex
      $stderr.puts "[tunnel] rtunnel relay error on #{conn_id}: #{ex.message}"
    ensure
      @server.send_envelope(client_id, Protocol::Envelope.new(
        event: "tunnel_close", id: conn_id
      )) rescue nil
      close_conn(conn_id)
    end
  end

  def close_conn(conn_id)
    conn = @mutex.synchronize { @conns.delete(conn_id) }
    return unless conn
    conn.socket.close rescue nil
    @mutex.synchronize do
      @listeners[conn.listener_num]&.connections&.delete(conn_id)
      @rlisteners[conn.listener_num]&.connections&.delete(conn_id)
      @socks[conn.listener_num]&.connections&.delete(conn_id)
    end
  end

  # ── SOCKS5 internals ─────────────────────────────────────────────────

  def socks_accept_loop(proxy)
    while proxy.active
      begin
        socket = proxy.tcp_server.accept
      rescue IOError, Errno::EBADF
        break
      end
      Thread.new do
        begin
          handle_socks_connection(proxy, socket)
        rescue => ex
          $stderr.puts "[socks] connection error: #{ex.message}"
          socket.close rescue nil
        end
      end
    end
  end

  def handle_socks_connection(proxy, socket)
    socket.setsockopt(Socket::IPPROTO_TCP, Socket::TCP_NODELAY, 1)

    # Phase 1: method negotiation
    ver = socket.read(1)&.unpack1("C")
    unless ver == 0x05
      socket.close rescue nil
      return
    end

    nmethods = socket.read(1)&.unpack1("C") || 0
    methods = socket.read(nmethods) || ""
    unless methods.bytes.include?(0x00)
      socket.write([0x05, 0xFF].pack("CC")) rescue nil
      socket.close rescue nil
      return
    end
    socket.write([0x05, 0x00].pack("CC"))

    # Phase 2: connection request
    header = socket.read(4)
    unless header && header.bytesize == 4
      socket.close rescue nil
      return
    end

    _ver, cmd, _rsv, atyp = header.unpack("CCCC")
    unless cmd == 0x01
      socks_reply(socket, 0x07)
      socket.close rescue nil
      return
    end

    host = case atyp
    when 0x01
      raw = socket.read(4)
      raw ? raw.unpack("CCCC").join(".") : nil
    when 0x03
      len = socket.read(1)&.unpack1("C") || 0
      socket.read(len)
    when 0x04
      raw = socket.read(16)
      raw ? raw.unpack("n8").map { |w| "%x" % w }.join(":") : nil
    end

    port_raw = socket.read(2)
    unless host && port_raw && port_raw.bytesize == 2
      socks_reply(socket, 0x01)
      socket.close rescue nil
      return
    end
    port = port_raw.unpack1("n")

    # Phase 3: open tunnel through the client
    conn_id = SecureRandom.hex(6)
    conn = TunnelConn.new(
      conn_id:      conn_id,
      listener_num: proxy.num,
      socket:       socket,
      client_id:    proxy.client_id,
    )

    @mutex.synchronize do
      @conns[conn_id] = conn
      proxy.connections << conn_id
      @ready[conn_id] = Queue.new
    end

    @server.send_envelope(proxy.client_id, Protocol::Envelope.new(
      event: "tunnel_open", id: conn_id,
      payload: { host: host, port: port }
    ))

    ready_q = @mutex.synchronize { @ready[conn_id] }
    begin
      Timeout.timeout(15) do
        status = ready_q.pop
        unless status == :ready
          socks_reply(socket, 0x05)
          close_conn(conn_id)
          socket.close rescue nil
          return
        end
      end
    rescue Timeout::Error
      socks_reply(socket, 0x04)
      close_conn(conn_id)
      socket.close rescue nil
      return
    ensure
      @mutex.synchronize { @ready.delete(conn_id) }
    end

    socks_reply(socket, 0x00)

    # Phase 4: relay
    begin
      loop do
        chunk = socket.recv(TUNNEL_BUF)
        break if chunk.nil? || chunk.empty?
        @server.send_tunnel_data(proxy.client_id, conn_id, chunk)
      end
    rescue IOError, Errno::EBADF, Errno::ECONNRESET
    rescue => ex
      $stderr.puts "[socks] relay error on #{conn_id}: #{ex.message}"
    ensure
      @server.send_envelope(proxy.client_id, Protocol::Envelope.new(
        event: "tunnel_close", id: conn_id
      )) rescue nil
      close_conn(conn_id)
    end
  end

  def socks_reply(socket, status)
    socket.write([0x05, status, 0x00, 0x01, 0, 0, 0, 0, 0, 0].pack("CCCCNn"))
  rescue IOError, Errno::EPIPE
  end
end
