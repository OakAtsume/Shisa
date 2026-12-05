#!/usr/bin/env ruby
# frozen_string_literal: true

# Benchmark the Shisa tunnel data path: JSON+Base64 (legacy) vs Binary (new).
#
# Usage:
#   ruby tools/bench_tunnel.rb                # default: 4096 byte chunks, 50_000 iterations
#   ruby tools/bench_tunnel.rb 65536 10000    # 64KB chunks, 10K iterations

require "openssl"
require "json"
require "base64"
require "benchmark"

require_relative "../src/diffie"

CHUNK_SIZE  = (ARGV[0] || 4096).to_i
ITERATIONS  = (ARGV[1] || 50_000).to_i
PAYLOAD     = Random.urandom(CHUNK_SIZE)
CONN_ID     = "abcdef012345"
MSG_JSON    = 0x00
MSG_TUNNEL  = 0x01

def fmt(bytes)
  return "%.1f B" % bytes if bytes < 1024
  return "%.1f KB" % (bytes / 1024.0) if bytes < 1024**2
  "%.1f MB" % (bytes / 1024.0**2)
end

def make_pair
  s = Diffie::Session.new(:client)
  r = Diffie::Session.new(:server)
  s.complete_handshake(r.local_public_key)
  r.complete_handshake(s.local_public_key)
  [s, r]
end

puts "── Shisa Tunnel Benchmark ──────────────────────────────────"
puts "  Chunk size:  #{fmt(CHUNK_SIZE)}"
puts "  Iterations:  #{ITERATIONS}"
puts "  Total data:  #{fmt(CHUNK_SIZE.to_f * ITERATIONS)}"
puts "───────────────────────────────────────────────────────────"
puts

# =============================================================================
# 1. Full round-trip comparison: Legacy (JSON+Base64) vs Binary
# =============================================================================

puts "Full round-trip comparison:"
puts

# ── Legacy path: raw → b64 → JSON → 0x00 prefix → encrypt → frame ──
s1, r1 = make_pair

legacy_time = Benchmark.measure do
  ITERATIONS.times do
    b64 = Base64.strict_encode64(PAYLOAD)
    env = { event: "tunnel_data", id: CONN_ID, payload: { data: b64 } }.to_json
    msg = (MSG_JSON.chr.b + env.b)
    record = s1.encrypt(msg)
    wire = [record.bytesize].pack("N") + record

    plain = r1.decrypt(record)
    json_part = plain.byteslice(1, plain.bytesize - 1)
    parsed = JSON.parse(json_part, symbolize_names: true)
    Base64.decode64(parsed[:payload][:data])
  end
end

# ── Binary path: raw → 0x01 + conn_id + data → encrypt → frame ──
s2, r2 = make_pair

binary_time = Benchmark.measure do
  ITERATIONS.times do
    msg = (MSG_TUNNEL.chr.b + CONN_ID.b + PAYLOAD.b)
    record = s2.encrypt(msg)
    wire = [record.bytesize].pack("N") + record

    plain = r2.decrypt(record)
    cid = plain.byteslice(1, 12)
    data = plain.byteslice(13, plain.bytesize - 13)
  end
end

total_bytes = CHUNK_SIZE.to_f * ITERATIONS
legacy_tput  = total_bytes / legacy_time.real
binary_tput  = total_bytes / binary_time.real
speedup = binary_tput / legacy_tput

puts "  %-20s %10s %12s %12s %10s" % ["Path", "Time", "Throughput", "Latency", "Chunks/s"]
puts "  %-20s %9.3fs %11s/s %10.3f ms %10d" % [
  "Legacy (JSON+B64)", legacy_time.real, fmt(legacy_tput),
  legacy_time.real / ITERATIONS * 1000, (ITERATIONS / legacy_time.real).to_i
]
puts "  %-20s %9.3fs %11s/s %10.3f ms %10d" % [
  "Binary", binary_time.real, fmt(binary_tput),
  binary_time.real / ITERATIONS * 1000, (ITERATIONS / binary_time.real).to_i
]
puts
puts "  Speedup: %.1fx" % speedup
puts

# =============================================================================
# 2. Wire overhead comparison
# =============================================================================

puts "Wire overhead for #{fmt(CHUNK_SIZE)} chunk:"
puts

os1, _ = make_pair
os2, _ = make_pair

# Legacy wire
b64 = Base64.strict_encode64(PAYLOAD)
env_json = { event: "tunnel_data", id: CONN_ID, payload: { data: b64 } }.to_json
legacy_msg = (MSG_JSON.chr.b + env_json.b)
legacy_enc = os1.encrypt(legacy_msg)
legacy_wire = 4 + legacy_enc.bytesize

# Binary wire
binary_msg = (MSG_TUNNEL.chr.b + CONN_ID.b + PAYLOAD.b)
binary_enc = os2.encrypt(binary_msg)
binary_wire = 4 + binary_enc.bytesize

puts "  %-20s %8s %10s %10s" % ["", "Payload", "On wire", "Overhead"]
puts "  %-20s %7d B %9d B %9.1f%%" % [
  "Legacy (JSON+B64)", CHUNK_SIZE, legacy_wire,
  (legacy_wire.to_f / CHUNK_SIZE - 1) * 100
]
puts "  %-20s %7d B %9d B %9.1f%%" % [
  "Binary", CHUNK_SIZE, binary_wire,
  (binary_wire.to_f / CHUNK_SIZE - 1) * 100
]
puts "  Saved: #{legacy_wire - binary_wire} B/chunk (#{((1 - binary_wire.to_f / legacy_wire) * 100).round(1)}% reduction)"
puts

# =============================================================================
# 3. Throughput vs chunk size (binary path only)
# =============================================================================

puts "Binary throughput vs chunk size (#{[ITERATIONS, 10_000].min} iterations each):"
puts "  %-12s %-14s %-12s %-10s" % ["Chunk", "Throughput", "Wire ratio", "Latency"]

iters = [ITERATIONS, 10_000].min
[512, 1024, 4096, 8192, 16384, 32768, 65536].each do |size|
  data = Random.urandom(size)
  s, r = make_pair

  t = Benchmark.measure do
    iters.times do
      msg = (MSG_TUNNEL.chr.b + CONN_ID.b + data.b)
      rec = s.encrypt(msg)
      pt = r.decrypt(rec)
    end
  end

  tput = size.to_f * iters / t.real
  one_msg = (MSG_TUNNEL.chr.b + CONN_ID.b + data.b)
  os, _ = make_pair
  enc = os.encrypt(one_msg)
  wire = 4 + enc.bytesize
  ratio = wire.to_f / size

  puts "  %-12s %-14s %-12s %-10s" % [
    fmt(size),
    "#{fmt(tput)}/s",
    "%.2fx" % ratio,
    "%.3f ms" % (t.real / iters * 1000),
  ]
end

puts
puts "── Notes ───────────────────────────────────────────────────"
puts "  Binary format: [0x01][12B conn_id][raw data]"
puts "  Crypto overhead: 12B nonce + 16B Poly1305 tag + 4B frame header = 32B"
puts "  Total binary overhead: 13B (type+conn_id) + 32B (crypto+frame) = 45B"
puts "  MAX_FRAME tightened from 500MB to 1MB"
puts "───────────────────────────────────────────────────────────"
