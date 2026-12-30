# frozen_string_literal: true

module Shell::Commands::Scripts
  def cmd_script(rest)
    return puts COMMAND_HELP["script"] if ["-h", "--help", "?"].include?(rest&.strip)
    sub, args = rest&.split(" ", 2) || [nil, nil]
    case sub&.downcase
    when "record", "rec"
      name = args&.strip
      return say("usage: script record <name>") unless name && !name.empty?
      @recording = true
      @recording_name = name
      @recording_commands = []
      say "recording script '#{name}' — type commands, then 'script stop' to save"

    when "stop"
      unless @recording
        say "not recording"
        return
      end
      if @recording_commands.empty?
        say "no commands recorded, discarded"
      else
        @storage.set_script(@recording_name, @recording_commands)
        say "saved script '#{@recording_name}' (#{@recording_commands.size} commands)"
      end
      @recording = false
      @recording_name = nil
      @recording_commands = []

    when "run", "play", "exec"
      name = args&.strip
      return say("usage: script run <name>") unless name && !name.empty?
      commands = @storage.get_script(name)
      return say("no script '#{name}'") unless commands && !commands.empty?

      say "running script '#{name}' (#{commands.size} commands)..."
      commands.each_with_index do |line, i|
        say "\e[90m[#{i + 1}/#{commands.size}]\e[0m #{line}"
        begin
          cmd, cmd_rest = line.split(" ", 2)
          case cmd.downcase
          when "use", "u"         then cmd_use(cmd_rest)
          when "back", "deselect" then @target = nil; @group = nil
          else
            if @target || @group
              dispatch_client(cmd, cmd_rest)
            else
              dispatch_global(cmd, cmd_rest)
            end
          end
        rescue => e
          say "\e[31merror at command #{i + 1}: #{e.message}\e[0m"
        end
      end
      say "script '#{name}' complete"

    when "list", "ls", nil
      scripts = @storage.all_scripts
      if scripts.empty?
        say "no scripts"
      else
        scripts.each do |name, commands|
          puts "  \e[1m#{name}\e[0m  (#{commands.size} commands)"
        end
      end

    when "show", "cat"
      name = args&.strip
      return say("usage: script show <name>") unless name && !name.empty?
      commands = @storage.get_script(name)
      return say("no script '#{name}'") unless commands && !commands.empty?
      commands.each_with_index do |c, i|
        puts format("  %3d  %s", i + 1, c)
      end

    when "delete", "rm"
      name = args&.strip
      return say("usage: script delete <name>") unless name && !name.empty?
      return say("no script '#{name}'") unless @storage.get_script(name)
      @storage.delete_script(name)
      say "deleted script '#{name}'"

    else
      puts <<~TXT
        script record <name>     start recording commands as a named macro
        script stop              stop recording and save
        script run <name>        replay a script in current context
        script show <name>       show script contents
        script list              list all scripts
        script delete <name>     delete a script
      TXT
    end
  end
end
