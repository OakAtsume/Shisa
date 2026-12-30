# frozen_string_literal: true

module Shell::Commands::Keys
  def cmd_keys(rest)
    return puts COMMAND_HELP["keys"] if ["-h", "--help", "?"].include?(rest&.strip)
    sub, args = rest&.split(" ", 2) || [nil, nil]
    case sub&.downcase
    when "list", "ls", nil
      keys_dir = authorized_keys_dir
      files = Dir.glob(File.join(keys_dir, "*.pub")).sort
      if files.empty?
        say "no authorized client keys"
        return
      end
      puts "  %-18s %-64s %s" % ["PREFIX", "PUBLIC KEY", "FILE"]
      puts "  " + "-" * 96
      files.each do |f|
        hex = File.read(f).strip
        prefix = File.basename(f, ".pub")
        puts "  %-18s %-64s %s" % [prefix, hex, File.basename(f)]
      end
      puts
      say "#{files.size} authorized client key#{files.size == 1 ? '' : 's'}"

    when "generate", "gen"
      keys_dir = authorized_keys_dir
      key = OpenSSL::PKey.generate_key("ED25519")
      priv_hex = key.raw_private_key.unpack1("H*")
      pub_hex = key.raw_public_key.unpack1("H*")
      prefix = pub_hex[0, 16]
      pub_path = File.join(keys_dir, "#{prefix}.pub")

      if File.exist?(pub_path)
        say "key with prefix #{prefix} already exists"
        return
      end

      File.write(pub_path, pub_hex)
      reload_authorized_keys

      puts
      puts "  \e[1mGenerated Ed25519 keypair:\e[0m"
      puts "    Prefix:      #{prefix}"
      puts "    Public key:  #{pub_hex}"
      puts "    Private key: #{priv_hex}"
      puts "    Saved to:    #{pub_path}"
      puts
      puts "  \e[1mFor client.cr:\e[0m"
      puts "    CLIENT_PRIVATE_KEY = \"#{priv_hex}\""
      puts
      puts "  \e[33mSave the private key now — it is not stored on the server.\e[0m"
      puts

    when "revoke", "rm", "remove", "delete"
      prefix = args&.strip
      return say("usage: keys revoke <prefix>") unless prefix && !prefix.empty?

      keys_dir = authorized_keys_dir
      matches = Dir.glob(File.join(keys_dir, "*.pub")).select do |f|
        File.basename(f, ".pub").start_with?(prefix)
      end

      if matches.empty?
        say "no key matching prefix '#{prefix}'"
        return
      end

      if matches.size > 1
        say "ambiguous prefix '#{prefix}', matches:"
        matches.each { |f| puts "    #{File.basename(f, '.pub')}" }
        return
      end

      file = matches.first
      pub_hex = File.read(file).strip
      full_prefix = File.basename(file, ".pub")
      print "  \e[31mRevoke key #{full_prefix}? [y/N]\e[0m "
      confirm = $stdin.gets&.chomp
      return unless confirm&.downcase == "y"

      File.delete(file)
      reload_authorized_keys
      say "revoked key #{full_prefix}"

    when "import"
      hex = args&.strip
      return say("usage: keys import <64-char-hex-pubkey>") unless hex && !hex.empty?

      unless hex.match?(/\A[0-9a-fA-F]{64}\z/)
        say "invalid key: expected 64 hex characters (32-byte Ed25519 public key)"
        return
      end

      hex = hex.downcase
      prefix = hex[0, 16]
      keys_dir = authorized_keys_dir
      pub_path = File.join(keys_dir, "#{prefix}.pub")

      if File.exist?(pub_path)
        existing = File.read(pub_path).strip
        if existing == hex
          say "key #{prefix} is already authorized"
        else
          say "prefix collision: #{prefix} already exists with a different key"
        end
        return
      end

      File.write(pub_path, hex)
      reload_authorized_keys
      say "imported and authorized key #{prefix}"

    when "fingerprint", "fp"
      prefix = args&.strip
      keys_dir = authorized_keys_dir

      if prefix && !prefix.empty?
        matches = Dir.glob(File.join(keys_dir, "*.pub")).select do |f|
          File.basename(f, ".pub").start_with?(prefix)
        end
        return say("no key matching '#{prefix}'") if matches.empty?
        files = matches
      else
        files = Dir.glob(File.join(keys_dir, "*.pub")).sort
        return say("no authorized keys") if files.empty?
      end

      files.each do |f|
        hex = File.read(f).strip
        raw = [hex].pack("H*")
        fp = OpenSSL::Digest::SHA256.hexdigest(raw).scan(/../).join(":")
        puts "  %-18s SHA256:%s" % [File.basename(f, ".pub"), fp]
      end

    when "reload"
      reload_authorized_keys
      count = @server.transport.authorized_client_keys.size
      say "reloaded #{count} authorized client key#{count == 1 ? '' : 's'}"

    else
      puts <<~TXT
        keys [list]                    list authorized client keys
        keys generate                  generate new Ed25519 keypair + authorize
        keys revoke <prefix>           revoke a key (prefix match, confirmation)
        keys import <hex>              import and authorize a 64-char hex public key
        keys fingerprint [prefix]      show SHA256 fingerprints
        keys reload                    reload keys from disk (same as 'refresh')
      TXT
    end
  end

  def authorized_keys_dir
    dir = File.join(File.dirname(__FILE__), "..", "..", "keys", "authorized_clients")
    FileUtils.mkdir_p(dir) unless Dir.exist?(dir)
    dir
  end

  def reload_authorized_keys
    keys_dir = authorized_keys_dir
    files = Dir.glob(File.join(keys_dir, "*.pub"))
    keys = files.map { |f| [File.read(f).strip].pack("H*").b }
    @server.transport.authorized_client_keys = keys
  end
end
