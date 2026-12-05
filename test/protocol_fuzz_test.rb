# frozen_string_literal: true

require_relative "test_helper"
require_relative "../src/diffie"
require_relative "../src/services"

class ProtocolFuzzTest < Minitest::Test
  def make_pair
    s = Diffie::Session.new(:client)
    r = Diffie::Session.new(:server)
    s.complete_handshake(r.local_public_key)
    r.complete_handshake(s.local_public_key)
    [s, r]
  end

  def make_dispatcher
    d = Protocol::Dispatcher.new
    received_json = []
    received_binary = []

    d.on("test") { |cid, srv, env| received_json << env }
    d.on_binary_tunnel { |cid, srv, conn_id, data| received_binary << [conn_id, data] }

    [d, received_json, received_binary]
  end

  # =========================================================================
  # Frame parser fuzzing
  # =========================================================================

  def test_frame_parser_random_bytes
    parser = Diffie::FrameParser.new
    errors = 0
    1000.times do
      junk = Random.urandom(rand(1..256))
      begin
        parser.feed(junk) { |_record| }
      rescue Diffie::Error
        errors += 1
        parser = Diffie::FrameParser.new
      end
    end
    assert errors > 0, "random bytes should trigger at least some frame errors"
  end

  def test_frame_parser_zero_length
    parser = Diffie::FrameParser.new
    assert_raises(Diffie::Error) do
      parser.feed([0, 0, 0, 0].pack("C*")) { |_| }
    end
  end

  def test_frame_parser_oversized_length
    parser = Diffie::FrameParser.new
    too_big = [Diffie::Framing::MAX_FRAME + 1].pack("N")
    assert_raises(Diffie::Error) do
      parser.feed(too_big) { |_| }
    end
  end

  def test_frame_parser_truncated_frame
    parser = Diffie::FrameParser.new
    # Claim 100 bytes but only provide 10
    partial = [100].pack("N") + ("A" * 10)
    records = []
    parser.feed(partial) { |r| records << r }
    assert_empty records, "truncated frame should not yield any records"
  end

  def test_frame_parser_valid_then_garbage
    parser = Diffie::FrameParser.new
    # Valid frame
    data = "hello"
    valid = [data.bytesize].pack("N") + data
    # Then garbage with zero-length header
    garbage = [0, 0, 0, 0].pack("C*")

    records = []
    parser.feed(valid) { |r| records << r }
    assert_equal 1, records.size
    assert_equal "hello", records[0]

    assert_raises(Diffie::Error) do
      parser.feed(garbage) { |_| }
    end
  end

  # =========================================================================
  # Type byte dispatch
  # =========================================================================

  def test_valid_json_message
    d, json_rx, _ = make_dispatcher
    msg = (MessageType::MSG_JSON.chr.b + { event: "test", payload: { foo: "bar" } }.to_json.b)
    d.dispatch("client1", nil, msg)
    assert_equal 1, json_rx.size
    assert_equal "test", json_rx[0].event
  end

  def test_valid_binary_tunnel_message
    d, _, bin_rx = make_dispatcher
    conn_id = "abcdef012345"
    data = "hello world!!"
    msg = (MessageType::MSG_TUNNEL_DATA.chr.b + conn_id.b + data.b)
    d.dispatch("client1", nil, msg)
    assert_equal 1, bin_rx.size
    assert_equal conn_id, bin_rx[0][0]
    assert_equal data, bin_rx[0][1]
  end

  def test_unknown_type_byte_dropped
    d, json_rx, bin_rx = make_dispatcher
    msg = (0x42.chr.b + "whatever".b)
    d.dispatch("client1", nil, msg)
    assert_empty json_rx
    assert_empty bin_rx
  end

  def test_all_invalid_type_bytes_dropped
    d, json_rx, bin_rx = make_dispatcher
    (2..255).each do |byte|
      msg = (byte.chr.b + "payload".b)
      d.dispatch("client1", nil, msg)
    end
    assert_empty json_rx
    assert_empty bin_rx
  end

  def test_empty_message_dropped
    d, json_rx, bin_rx = make_dispatcher
    d.dispatch("client1", nil, "")
    assert_empty json_rx
    assert_empty bin_rx
  end

  # =========================================================================
  # Type confusion attacks
  # =========================================================================

  def test_json_type_with_binary_payload
    d, json_rx, bin_rx = make_dispatcher
    # 0x00 prefix but payload is raw binary, not JSON
    msg = (MessageType::MSG_JSON.chr.b + Random.urandom(64))
    d.dispatch("client1", nil, msg)
    # Should fail JSON parse silently — no crash, no dispatch
    assert_empty json_rx
    assert_empty bin_rx
  end

  def test_binary_type_with_json_payload
    d, json_rx, bin_rx = make_dispatcher
    # 0x01 prefix but payload is JSON text — treated as binary
    json_body = { event: "test" }.to_json
    # Pad to at least 12 bytes for conn_id
    padded = json_body.ljust(13, "\x00")
    msg = (MessageType::MSG_TUNNEL_DATA.chr.b + padded.b)
    d.dispatch("client1", nil, msg)
    # Should route to binary handler, NOT json
    assert_empty json_rx
    assert_equal 1, bin_rx.size
  end

  def test_binary_too_short_for_conn_id
    d, _, bin_rx = make_dispatcher
    # 0x01 + only 11 bytes (need at least 13: 12 conn_id + 1 data)
    msg = (MessageType::MSG_TUNNEL_DATA.chr.b + ("A" * 11).b)
    d.dispatch("client1", nil, msg)
    assert_empty bin_rx
  end

  def test_binary_exactly_conn_id_no_data
    d, _, bin_rx = make_dispatcher
    # 0x01 + exactly 12 bytes conn_id, no data = too short (< 13)
    msg = (MessageType::MSG_TUNNEL_DATA.chr.b + ("A" * 12).b)
    d.dispatch("client1", nil, msg)
    assert_empty bin_rx
  end

  def test_binary_conn_id_plus_one_byte
    d, _, bin_rx = make_dispatcher
    # Minimum valid: 12 conn_id + 1 byte data
    conn_id = "abcdef012345"
    msg = (MessageType::MSG_TUNNEL_DATA.chr.b + conn_id.b + "X".b)
    d.dispatch("client1", nil, msg)
    assert_equal 1, bin_rx.size
    assert_equal "X", bin_rx[0][1]
  end

  # =========================================================================
  # Crypto layer fuzzing
  # =========================================================================

  def test_decrypt_random_garbage
    _, recv = make_pair
    100.times do
      junk = Random.urandom(rand(1..1024))
      assert_raises(Diffie::DecryptError) { recv.decrypt(junk) }
    end
  end

  def test_decrypt_too_short
    _, recv = make_pair
    assert_raises(Diffie::DecryptError) { recv.decrypt("short") }
  end

  def test_decrypt_tampered_ciphertext
    send_s, recv_s = make_pair
    record = send_s.encrypt("hello")
    # Flip a byte in the middle of the ciphertext
    tampered = record.dup
    mid = tampered.bytesize / 2
    tampered[mid] = (tampered.getbyte(mid) ^ 0xFF).chr
    assert_raises(Diffie::DecryptError) { recv_s.decrypt(tampered) }
  end

  def test_decrypt_tampered_tag
    send_s, recv_s = make_pair
    record = send_s.encrypt("hello")
    # Flip the last byte (inside the Poly1305 tag)
    tampered = record.dup
    tampered[-1] = (tampered.getbyte(-1) ^ 0xFF).chr
    assert_raises(Diffie::DecryptError) { recv_s.decrypt(tampered) }
  end

  def test_replay_rejected
    send_s, recv_s = make_pair
    record = send_s.encrypt("hello")
    recv_s.decrypt(record)
    assert_raises(Diffie::ReplayError) { recv_s.decrypt(record) }
  end

  def test_out_of_order_nonce_rejected
    send_s, recv_s = make_pair
    r1 = send_s.encrypt("first")
    r2 = send_s.encrypt("second")
    # Decrypt r2 first
    recv_s.decrypt(r2)
    # r1 has a lower nonce — should be rejected
    assert_raises(Diffie::ReplayError) { recv_s.decrypt(r1) }
  end

  def test_wrong_key_rejected
    send_s, _ = make_pair
    _, wrong_recv = make_pair
    record = send_s.encrypt("hello")
    assert_raises(Diffie::DecryptError) { wrong_recv.decrypt(record) }
  end

  # =========================================================================
  # Binary tunnel handler resilience
  # =========================================================================

  def test_binary_handler_exception_contained
    d = Protocol::Dispatcher.new
    d.on_binary_tunnel { |cid, srv, conn_id, data| raise "boom" }

    conn_id = "abcdef012345"
    msg = (MessageType::MSG_TUNNEL_DATA.chr.b + conn_id.b + "data".b)
    # Should NOT raise — exception is caught inside dispatch
    d.dispatch("client1", nil, msg)
  end

  def test_json_handler_exception_contained
    d = Protocol::Dispatcher.new
    d.on("explode") { |cid, srv, env| raise "kaboom" }

    msg = (MessageType::MSG_JSON.chr.b + { event: "explode" }.to_json.b)
    # JSON handler exceptions propagate (by design — only tunnel errors are contained)
    # This tests that the JSON path still works
    assert_raises(RuntimeError) { d.dispatch("client1", nil, msg) }
  end

  # =========================================================================
  # Internet noise simulation
  # =========================================================================

  def test_random_tcp_garbage_through_full_stack
    send_s, recv_s = make_pair
    parser = Diffie::FrameParser.new

    # Simulate random internet noise hitting the frame parser
    errors = 0
    100.times do
      garbage = Random.urandom(rand(1..512))
      begin
        parser.feed(garbage) do |record|
          begin
            recv_s.decrypt(record)
          rescue Diffie::DecryptError, Diffie::ReplayError
            errors += 1
          end
        end
      rescue Diffie::Error
        errors += 1
        parser = Diffie::FrameParser.new
      end
    end
    # Nothing should crash — errors are caught
    assert errors >= 0
  end

  def test_valid_frames_with_garbage_records
    # Properly framed records but with random encrypted content
    _, recv_s = make_pair
    parser = Diffie::FrameParser.new

    50.times do
      junk_record = Random.urandom(rand(28..256))
      framed = [junk_record.bytesize].pack("N") + junk_record
      parser.feed(framed) do |record|
        assert_raises(Diffie::DecryptError) { recv_s.decrypt(record) }
      end
    end
  end

  # =========================================================================
  # MAX_FRAME enforcement
  # =========================================================================

  def test_max_frame_rejects_oversized
    parser = Diffie::FrameParser.new
    # 1MB + 1 byte should be rejected
    over = [Diffie::Framing::MAX_FRAME + 1].pack("N")
    assert_raises(Diffie::Error) { parser.feed(over) { |_| } }
  end

  def test_max_frame_accepts_at_limit
    parser = Diffie::FrameParser.new
    # Exactly at limit — frame header accepted, but won't yield until full data arrives
    at_limit = [Diffie::Framing::MAX_FRAME].pack("N")
    records = []
    parser.feed(at_limit) { |r| records << r }
    assert_empty records, "should wait for full frame data"
  end
end
