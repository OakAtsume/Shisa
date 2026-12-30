# frozen_string_literal: true

require "json"
require_relative "transport"

module MessageType
  MSG_JSON          = 0x00
  MSG_TUNNEL_DATA   = 0x01
  MSG_SHELL_DATA    = 0x02
  MSG_TRANSFER_DATA = 0x03
end

# =============================================================================
# Protocol layer: envelope + dispatcher
# =============================================================================

module Protocol
  Envelope = Struct.new(:event, :id, :payload, keyword_init: true) do
    def self.from_json(raw)
      data = JSON.parse(raw, symbolize_names: true)
      new(
        event:  data[:event],
        id:      data[:id],
        payload: data[:payload]
      )
    end

    def to_json(*)
      hash = { event: event }
      hash[:id]      = id      if id
      hash[:payload] = payload if payload
      hash.to_json
    end
  end

  class Dispatcher
    def initialize
      @handlers = Hash.new { |h, k| h[k] = [] }
      @fallback = nil
      @binary_tunnel_handler   = nil
      @binary_shell_handler    = nil
      @binary_transfer_handler = nil
    end

    def on(event, &block)
      @handlers[event.to_s] << block
    end

    def on_unhandled(&block)
      @fallback = block
    end

    def on_binary_tunnel(&block)
      @binary_tunnel_handler = block
    end

    def on_binary_shell(&block)
      @binary_shell_handler = block
    end

    def on_binary_transfer(&block)
      @binary_transfer_handler = block
    end

    def dispatch(client_id, server, raw)
      raw = raw.b if raw.is_a?(String)
      return if raw.empty?

      type_byte = raw.getbyte(0)
      payload = raw.byteslice(1, raw.bytesize - 1)

      case type_byte
      when MessageType::MSG_JSON
        dispatch_json(client_id, server, payload)
      when MessageType::MSG_TUNNEL_DATA
        dispatch_binary_tunnel(client_id, server, payload)
      when MessageType::MSG_SHELL_DATA
        dispatch_binary_shell(client_id, server, payload)
      when MessageType::MSG_TRANSFER_DATA
        dispatch_binary_transfer(client_id, server, payload)
      else
        $stderr.puts "[dispatch] unknown message type 0x#{type_byte.to_s(16).rjust(2, '0')} from #{client_id}, dropping"
      end
    end

    private

    def dispatch_json(client_id, server, payload)
      env = Envelope.from_json(payload)
      list = @handlers[env.event]
      if list && !list.empty?
        list.each { |h| h.call(client_id, server, env) }
      elsif @fallback
        @fallback.call(client_id, server, env)
      end
    rescue JSON::ParserError
      $stderr.puts "[dispatch] invalid JSON from #{client_id}"
    end

    def dispatch_binary_tunnel(client_id, server, payload)
      if payload.bytesize < 13
        $stderr.puts "[dispatch] binary tunnel too short from #{client_id} (#{payload.bytesize + 1} bytes)"
        return
      end

      conn_id = payload.byteslice(0, 12)
      data = payload.byteslice(12, payload.bytesize - 12)

      if @binary_tunnel_handler
        begin
          @binary_tunnel_handler.call(client_id, server, conn_id, data)
        rescue => ex
          $stderr.puts "[tunnel] handler error on #{conn_id}: #{ex.message}"
        end
      end
    end

    def dispatch_binary_shell(client_id, server, payload)
      if payload.bytesize < 13
        $stderr.puts "[dispatch] binary shell too short from #{client_id} (#{payload.bytesize + 1} bytes)"
        return
      end

      session_id = payload.byteslice(0, 12)
      data = payload.byteslice(12, payload.bytesize - 12)

      if @binary_shell_handler
        begin
          @binary_shell_handler.call(client_id, server, session_id, data)
        rescue => ex
          $stderr.puts "[shell] handler error on #{session_id}: #{ex.message}"
        end
      end
    end

    def dispatch_binary_transfer(client_id, server, payload)
      if payload.bytesize < 9
        $stderr.puts "[dispatch] binary transfer too short from #{client_id} (#{payload.bytesize + 1} bytes)"
        return
      end

      req_id = payload.byteslice(0, 8)
      data = payload.byteslice(8, payload.bytesize - 8)

      if @binary_transfer_handler
        begin
          @binary_transfer_handler.call(client_id, server, req_id, data)
        rescue => ex
          $stderr.puts "[transfer] handler error on #{req_id}: #{ex.message}"
        end
      end
    end
  end
end

# =============================================================================
# ProtocolServer: wires transport + dispatcher together
# =============================================================================

class ProtocolServer
  attr_reader :dispatcher, :transport

  def initialize(port)
    @transport  = SocketServer.new(port)
    @dispatcher = Protocol::Dispatcher.new

    wire_transport_events
  end

  def on(event, &block)
    @dispatcher.on(event, &block)
  end

  def on_unhandled(&block)
    @dispatcher.on_unhandled(&block)
  end

  def on_binary_tunnel(&block)
    @dispatcher.on_binary_tunnel(&block)
  end

  def on_binary_shell(&block)
    @dispatcher.on_binary_shell(&block)
  end

  def on_binary_transfer(&block)
    @dispatcher.on_binary_transfer(&block)
  end

  def send_envelope(client_id, env)
    json = env.to_json
    msg = (MessageType::MSG_JSON.chr.b + json.b)
    @transport.write(client_id, msg)
  end

  def send_tunnel_data(client_id, conn_id, data)
    msg = String.new(capacity: 1 + 12 + data.bytesize)
    msg << MessageType::MSG_TUNNEL_DATA.chr.b
    msg << conn_id.b[0, 12]
    msg << data.b
    @transport.write(client_id, msg)
  end

  def send_shell_data(client_id, session_id, data)
    msg = String.new(capacity: 1 + 12 + data.bytesize)
    msg << MessageType::MSG_SHELL_DATA.chr.b
    msg << session_id.b[0, 12]
    msg << data.b
    @transport.write(client_id, msg)
  end

  def send_transfer_data(client_id, req_id, data)
    msg = String.new(capacity: 1 + 8 + data.bytesize)
    msg << MessageType::MSG_TRANSFER_DATA.chr.b
    msg << req_id.b[0, 8]
    msg << data.b
    @transport.write(client_id, msg)
  end

  def send_event(client_id, event)
    send_envelope(client_id, Protocol::Envelope.new(event: event))
  end

  def send_eventPayload(client_id, event, payload)
    send_envelope(client_id, Protocol::Envelope.new(event: event, payload: payload))
  end

  def broadcast(env)
    ids = @transport.clients.keys
    ids.count { |id| send_envelope(id, env) }
  end

  def broadcast_event(event, payload = nil)
    broadcast(Protocol::Envelope.new(event: event, payload: payload))
  end

  def clients
    @transport.clients
  end

  def disconnect(client_id)
    @transport.disconnect(client_id)
  end

  def start
    @transport.start
  end

  private

  def wire_transport_events
    @transport.on(:onMessage) do |client_id, _socket, raw|
      @dispatcher.dispatch(client_id, self, raw)
    end

    @transport.on(:onConnect) do |client_id, _socket|
      @dispatcher.dispatch(client_id, self,
        (MessageType::MSG_JSON.chr.b + Protocol::Envelope.new(event: "_connect").to_json.b))
    end

    @transport.on(:onDisconnect) do |client_id, _socket|
      @dispatcher.dispatch(client_id, self,
        (MessageType::MSG_JSON.chr.b + Protocol::Envelope.new(event: "_disconnect").to_json.b))
    end

    @transport.on(:onProtocolError) do |client_id, _socket, error_id, message|
      say "[PROTOCOL-ERROR] #{client_id} (#{error_id}): #{message}"
    end

    @transport.on(:onHandshakeError) do |host, error_id, message|
      say "[HANDSHAKE-ERROR] #{host} (#{error_id}): #{message}"
    end
  end
end

# =============================================================================
# Helpers
# =============================================================================

$stdout.sync = true
$current_prompt = "> "

def say(line)
  print("\r\e[K#{line}\n#{$current_prompt}")
end

def resolve(server, id)
  ids = server.clients.keys
  return id if ids.include?(id)

  matches = ids.select { |c| c.start_with?(id) }
  case matches.size
  when 1 then matches.first
  when 0 then (puts("no client matching '#{id}'"); nil)
  else (puts("ambiguous id '#{id}': #{matches.join(', ')}"); nil)
  end
end
