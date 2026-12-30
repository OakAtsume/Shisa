@[Link("lz4")]
lib LibLZ4
  fun compressBound = LZ4_compressBound(inputSize : LibC::Int) : LibC::Int
  fun compress_default = LZ4_compress_default(
    src : LibC::Char*, dst : LibC::Char*,
    srcSize : LibC::Int, dstCapacity : LibC::Int
  ) : LibC::Int
  fun decompress_safe = LZ4_decompress_safe(
    src : LibC::Char*, dst : LibC::Char*,
    compressedSize : LibC::Int, dstCapacity : LibC::Int
  ) : LibC::Int
end

module LZ4
  MAX_DECOMPRESSED_SIZE = 128 * 1024

  class Error < Exception; end

  def self.compress(data : Bytes) : Bytes
    return Bytes.empty if data.empty?
    bound = LibLZ4.compressBound(data.size)
    dst = Bytes.new(bound)
    written = LibLZ4.compress_default(
      data.to_unsafe.as(LibC::Char*), dst.to_unsafe.as(LibC::Char*),
      data.size, bound
    )
    raise Error.new("LZ4 compression failed") if written <= 0
    dst[0, written]
  end

  def self.decompress(data : Bytes, max_output : Int32 = MAX_DECOMPRESSED_SIZE) : Bytes
    return Bytes.empty if data.empty?
    raise Error.new("max_output too large (#{max_output})") if max_output > MAX_DECOMPRESSED_SIZE
    dst = Bytes.new(max_output)
    written = LibLZ4.decompress_safe(
      data.to_unsafe.as(LibC::Char*), dst.to_unsafe.as(LibC::Char*),
      data.size, max_output
    )
    raise Error.new("LZ4 decompression failed (corrupt or oversized data)") if written < 0
    dst[0, written]
  end
end
