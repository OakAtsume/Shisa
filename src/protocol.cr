require "json"

module MessageType
  MSG_JSON          = 0x00_u8
  MSG_TUNNEL_DATA   = 0x01_u8
  MSG_SHELL_DATA    = 0x02_u8
  MSG_TRANSFER_DATA = 0x03_u8
end

struct Envelope
  include JSON::Serializable
  property event : String
  property id : String? = nil
  property payload : JSON::Any? = nil

  def initialize(@event, @id = nil, @payload = nil)
  end
end

alias BinaryTunnelHandler = (String, Bytes) ->
alias BinaryShellHandler = (String, Bytes) ->
alias BinaryTransferHandler = (String, Bytes) ->

class Dispatcher
  alias Handler = Envelope ->

  @handlers = {} of String => Array(Handler)
  @fallback : Handler? = nil
  @binary_tunnel_handler : BinaryTunnelHandler? = nil
  @binary_shell_handler : BinaryShellHandler? = nil
  @binary_transfer_handler : BinaryTransferHandler? = nil

  def initialize
  end

  def on(action : String, &block : Handler)
    (@handlers[action] ||= [] of Handler) << block
  end

  def on_unhandled(&block : Handler)
    @fallback = block
  end

  def on_binary_tunnel(&block : BinaryTunnelHandler)
    @binary_tunnel_handler = block
  end

  def on_binary_shell(&block : BinaryShellHandler)
    @binary_shell_handler = block
  end

  def on_binary_transfer(&block : BinaryTransferHandler)
    @binary_transfer_handler = block
  end

  def dispatch(raw : Bytes) : Nil
    return if raw.empty?

    type_byte = raw[0]
    payload = raw[1, raw.size - 1]

    case type_byte
    when MessageType::MSG_JSON
      dispatch_json(payload)
    when MessageType::MSG_TUNNEL_DATA
      dispatch_binary_tunnel(payload)
    when MessageType::MSG_SHELL_DATA
      dispatch_binary_shell(payload)
    when MessageType::MSG_TRANSFER_DATA
      dispatch_binary_transfer(payload)
    else
      STDERR.puts "[dispatch] unknown message type 0x#{type_byte.to_s(16).rjust(2, '0')}, dropping"
    end
  end

  private def dispatch_json(payload : Bytes) : Nil
    env = Envelope.from_json(String.new(payload))
    if list = @handlers[env.event]?
      list.each &.call(env)
    elsif fb = @fallback
      fb.call(env)
    end
  rescue ex : JSON::ParseException
    STDERR.puts "[dispatch] invalid JSON in MSG_JSON payload"
  end

  private def dispatch_binary_tunnel(payload : Bytes) : Nil
    if payload.size < 13
      STDERR.puts "[dispatch] binary tunnel too short (#{payload.size + 1} bytes)"
      return
    end

    conn_id = String.new(payload[0, 12])
    data = payload[12, payload.size - 12]

    if handler = @binary_tunnel_handler
      begin
        handler.call(conn_id, data)
      rescue ex
        STDERR.puts "[tunnel] handler error on #{conn_id}: #{ex.message}"
      end
    end
  end

  private def dispatch_binary_shell(payload : Bytes) : Nil
    if payload.size < 13
      STDERR.puts "[dispatch] binary shell too short (#{payload.size + 1} bytes)"
      return
    end

    session_id = String.new(payload[0, 12])
    data = payload[12, payload.size - 12]

    if handler = @binary_shell_handler
      begin
        handler.call(session_id, data)
      rescue ex
        STDERR.puts "[shell] handler error on #{session_id}: #{ex.message}"
      end
    end
  end

  # Binary transfer frame: 8-byte request_id + raw file data
  private def dispatch_binary_transfer(payload : Bytes) : Nil
    if payload.size < 9
      STDERR.puts "[dispatch] binary transfer too short (#{payload.size + 1} bytes)"
      return
    end

    req_id = String.new(payload[0, 8])
    data = payload[8, payload.size - 8]

    if handler = @binary_transfer_handler
      begin
        handler.call(req_id, data)
      rescue ex
        STDERR.puts "[transfer] handler error on #{req_id}: #{ex.message}"
      end
    end
  end
end
