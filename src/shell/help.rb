# frozen_string_literal: true

module Shell::Commands::Help
    COMMAND_HELP = {
      "use" => <<~HELP,
  
        \e[1mUse — Select a Client or Group\e[0m
  
        Target a specific client or group for subsequent commands.
  
        \e[1mUsage:\e[0m
          use <hwid|alias|hostname>    select a single client
          use @<group>                 select a group (commands run on all members)
  
        \e[1mExamples:\e[0m
          use webserver1               select by hostname
          use @production              target the production group
          use ab3f19c8                 select by HWID prefix
          back                         deselect (return to global context)
  
        \e[1mNotes:\e[0m
          HWID prefixes work as long as they're unique.
          Some commands (shell, edit, forward) require a single client, not a group.
      HELP
  
      "who" => <<~HELP,
  
        \e[1mWho — Connected Clients\e[0m
  
        List all currently connected clients with identity and system info.
  
        \e[1mUsage:\e[0m
          who
          list
  
        \e[1mOutput columns:\e[0m
          #    index
          HWID           hardware-derived identifier (stable across reconnects)
          HOSTNAME       client's hostname
          OS             operating system name + version
          ARCH           CPU architecture
          IP             remote address
          ALIAS          assigned alias (if any)
          GROUP          group membership
      HELP
  
      "group" => <<~HELP,
  
        \e[1mGroup — Manage Client Groups\e[0m
  
        Organize clients into named groups for batch operations.
  
        \e[1mUsage:\e[0m
          group list                   show all groups and members
          group create <name>          create a new group
          group delete <name>          delete a group
          group add <name> <hwid>      add a client to a group
          group remove <name> <hwid>   remove a client from a group
  
        \e[1mExamples:\e[0m
          group create production
          group add production ab3f19c8da4e...
          group add production webserver1       (alias also works)
          use @production                       (target the group)
          sweep @production uptime              (run command on group)
  
        \e[1mNotes:\e[0m
          Groups are persistent — they survive server restarts.
          A client can belong to multiple groups.
      HELP
  
      "alias" => <<~HELP,
  
        \e[1mAlias — Client Nicknames\e[0m
  
        Assign short, memorable names to clients (by HWID).
  
        \e[1mUsage:\e[0m
          alias list                   show all aliases
          alias set <name> <hwid>      assign an alias
          alias remove <name>          remove an alias
  
        \e[1mExamples:\e[0m
          alias set webserver1 ab3f19c8da4e7b02...
          alias set dbmaster 7c91fa03ee12ab89...
          use webserver1                        (use alias to select)
          alias remove webserver1
  
        \e[1mNotes:\e[0m
          Aliases are keyed by HWID so they persist across reconnects.
          Use aliases in 'use', 'sweep', 'group add', etc.
      HELP
  
      "note" => <<~HELP,
  
        \e[1mNote — Per-Client Notes\e[0m
  
        Attach freeform notes to clients (keyed by HWID).
  
        \e[1mUsage:\e[0m
          note set <hwid|alias> <text>   set a note
          note show <hwid|alias>         show a note
          note remove <hwid|alias>       remove a note
          note list                      show all notes
  
        \e[1mExamples:\e[0m
          note set webserver1 "runs NGINX, 16GB RAM, SSD"
          note set dbmaster "PostgreSQL 15 — do NOT reboot without DBA"
          note show webserver1
          note list
      HELP
  
      "keys" => <<~HELP,
  
        \e[1mKeys — Client Key Management\e[0m
  
        Manage Ed25519 keypairs that authorize client connections.
  
        \e[1mUsage:\e[0m
          keys list                    list authorized public keys
          keys generate                generate a new keypair
          keys revoke <fingerprint>    revoke a key (delete .pub file)
          keys import <hex-pubkey>     import a raw public key
          keys fingerprint <key>       show fingerprint for a key
          keys reload                  reload keys from disk
  
        \e[1mExamples:\e[0m
          keys generate                create keypair, prints private key once
          keys list                    show all authorized keys
          keys revoke 8a37d8db159df0ae revoke by fingerprint prefix
          keys reload                  pick up manually added key files
  
        \e[1mNotes:\e[0m
          Keys are stored as hex in keys/authorized_clients/<fingerprint>.pub
          The private key is shown ONCE at generation — save it immediately.
          After generate/revoke/import, the transport reloads automatically.
      HELP
  
      "sweep" => <<~HELP,
  
        \e[1mSweep — Fleet-Wide Command Execution\e[0m
  
        Run a shell command across multiple clients in parallel.
  
        \e[1mUsage:\e[0m
          sweep <@group|*> <command>
  
        \e[1mExamples:\e[0m
          sweep * uptime                        all clients
          sweep @production "systemctl status nginx"
          sweep @webservers "cat /etc/os-release | grep PRETTY"
          sweep * "df -h / | tail -1"
  
        \e[1mNotes:\e[0m
          Results are printed as they arrive, tagged by client HWID/hostname.
          Use '*' for all connected clients, or '@group' for a specific group.
          Commands run in parallel — order of output is not guaranteed.
      HELP
  
      "grep" => <<~HELP,
  
        \e[1mGrep — Fleet-Wide File Search\e[0m
  
        Search for a pattern in files across multiple clients.
  
        \e[1mUsage:\e[0m
          grep <@group|*> <path> <pattern>
  
        \e[1mExamples:\e[0m
          grep * /etc/passwd root
          grep @production /var/log/syslog "error"
          grep @webservers /etc/nginx/nginx.conf "worker_processes"
          grep * /etc/ssh/sshd_config "PermitRootLogin"
  
        \e[1mNotes:\e[0m
          Uses 'grep -rnH' on the remote side (recursive, line numbers, filenames).
          Results are tagged by client. Runs in parallel across the fleet.
      HELP
  
      "alert" => <<~HELP,
  
        \e[1mAlert — Health Check Monitoring\e[0m
  
        Set up automated health checks that run across your fleet.
  
        \e[1mUsage:\e[0m
          alert add <name> "<condition>" <@group|*>
          alert remove <name>
          alert list
          alert show <name>
          alert enable|disable <name>
          alert check                    run checks immediately
          alert history [n]              show alert history
          alert interval <seconds>       set check interval (min 10s)
  
        \e[1mConditions:\e[0m
          disk <mount> > <N>%            disk usage exceeds N%
          mem < <N>MB                    free memory below N MB
          load > <N>                     1-min load average exceeds N
          cpu > <N>%                     CPU usage exceeds N%
          swap > <N>%                    swap usage exceeds N%
  
        \e[1mExamples:\e[0m
          alert add diskwarn "disk / > 90%" *
          alert add memlow "mem < 200MB" @production
          alert add highload "load > 8" @webservers
          alert add swapcheck "swap > 50%" *
          alert disable diskwarn
          alert interval 120
          alert check
          alert history 20
  
        \e[1mNotes:\e[0m
          Alerts run in a background thread every 60s (default, configurable).
          Triggered alerts print to the shell in red and log to history.
          Use 'alert show <name>' to see which clients are currently triggered.
      HELP
  
      "script" => <<~HELP,
  
        \e[1mScript — Command Macros\e[0m
  
        Record and replay sequences of commands.
  
        \e[1mUsage:\e[0m
          script record <name>         start recording commands
          script stop                  stop recording
          script run <name>            replay a saved script
          script show <name>           show script contents
          script list                  list all scripts
          script delete <name>         delete a script
  
        \e[1mExamples:\e[0m
          script record deploy         start recording
          exec systemctl stop myapp
          upload ./build/myapp /usr/bin/myapp
          exec systemctl start myapp
          script stop                  save the macro
          script run deploy            replay later
          script show deploy           inspect before running
  
        \e[1mNotes:\e[0m
          Scripts are persistent — they survive server restarts.
          Scripts replay in the current client context.
      HELP
  
      "scp" => <<~HELP,
  
        \e[1mSCP — Inter-Client File Copy\e[0m
  
        Copy a file directly between two connected clients.
  
        \e[1mUsage:\e[0m
          scp <src-id>:<path> <dst-id>:<path>
  
        \e[1mExamples:\e[0m
          scp webserver1:/etc/nginx/nginx.conf webserver2:/etc/nginx/nginx.conf
          scp dbmaster:/tmp/dump.sql appserver:/tmp/dump.sql
          scp ab3f19c8:/var/log/app.log 7c91fa03:/tmp/app.log
  
        \e[1mNotes:\e[0m
          Uses aliases or HWID prefixes for client identification.
          The file is transferred via the server (client -> server -> client).
          Supports glob patterns and directories.
      HELP
  
      "history" => <<~HELP,
  
        \e[1mHistory — Command History\e[0m
  
        Show recently executed commands.
  
        \e[1mUsage:\e[0m
          history [n]                  show last n commands (default: 20)
  
        \e[1mExamples:\e[0m
          history                      last 20 commands
          history 50                   last 50 commands
          history 5                    last 5 commands
  
        \e[1mNotes:\e[0m
          History is stored in daily log files under logs/.
          Each entry records the command, timestamp, and target client.
      HELP
  
      "exec" => <<~HELP,
  
        \e[1mExec — Run Shell Command\e[0m
  
        Execute a shell command on the target client.
  
        \e[1mUsage:\e[0m
          exec <command>
          ! <command>                  shorthand
  
        \e[1mExamples:\e[0m
          exec uptime
          exec systemctl status nginx
          exec "cat /etc/os-release | grep PRETTY"
          ! df -h
  
        \e[1mNotes:\e[0m
          Output (stdout + stderr) is returned and displayed.
          For interactive commands, use 'shell' instead.
          For long-running commands, consider 'watch'.
      HELP
  
      "download" => <<~HELP,
  
        \e[1mDownload — Fetch Files from Client\e[0m
  
        Download files or directories from the target client to local disk.
  
        \e[1mUsage:\e[0m
          download <remote-path> <local-path>
  
        \e[1mExamples:\e[0m
          download /etc/nginx/nginx.conf ./nginx.conf
          download /var/log/syslog ./logs/syslog
          download /home/user/data/ ./data/
  
        \e[1mNotes:\e[0m
          Supports glob patterns (e.g., /var/log/*.log).
          Directories are transferred recursively.
          Progress is shown during transfer.
      HELP
  
      "upload" => <<~HELP,
  
        \e[1mUpload — Send Files to Client\e[0m
  
        Upload files or directories from local disk to the target client.
  
        \e[1mUsage:\e[0m
          upload <local-path> <remote-path>
  
        \e[1mExamples:\e[0m
          upload ./myapp /usr/bin/myapp
          upload ./configs/ /etc/myapp/
          upload ./script.sh /tmp/script.sh
  
        \e[1mNotes:\e[0m
          Supports glob patterns (e.g., ./configs/*.conf).
          Directories are transferred recursively.
          Use 'update' instead to push a new client binary.
      HELP
  
      "update" => <<~HELP,
  
        \e[1mUpdate — Push Binary to Client\e[0m
  
        Push a new binary to the client's install path (in-place update).
        Backs up the old binary to /tmp before replacing it. If the upload
        fails, the backup is automatically restored.
  
        \e[1mUsage:\e[0m
          update <local-file>
  
        \e[1mExamples:\e[0m
          update ./builds/shisa-client
          update /home/oak/builds/server1
  
        \e[1mFlow:\e[0m
          1. Backup current binary to /tmp/shisa.bak.<timestamp>
          2. Remove old binary (avoids ETXTBSY on running executables)
          3. Upload new binary
          4. chmod +x
          5. On failure: auto-restore from backup
  
        \e[1mNotes:\e[0m
          Auto-detects the client's install path from sysinfo.
          Prompts for confirmation before overwriting.
          Client must be restarted to run the new version.
          Remove the backup once confirmed working.
      HELP
  
      "forward" => <<~HELP,
  
        \e[1mForward — TCP Port Forwarding\e[0m
  
        Create TCP tunnels through the client's network.
  
        \e[1mUsage:\e[0m
          forward -L <local_port>:<remote_host>:<remote_port>   local forward
          forward -R <remote_port>:<local_host>:<local_port>    reverse forward
  
        \e[1mExamples:\e[0m
          forward -L 8080:127.0.0.1:80       access client's port 80 locally
          forward -L 3306:db.internal:3306   reach internal DB via client
          forward -R 9090:127.0.0.1:9090     expose local port on client
  
        \e[1mNotes:\e[0m
          -L: server listens on local_port, traffic goes via client to remote_host.
          -R: client listens on remote_port, traffic comes back to local_host.
          Use 'tunnels' to list active tunnels, 'tunnel close <#>' to stop.
      HELP
  
      "socks" => <<~HELP,
  
        \e[1mSOCKS — SOCKS5 Proxy via Client\e[0m
  
        Start a SOCKS5 proxy that routes traffic through the client's network.
  
        \e[1mUsage:\e[0m
          socks <port>                 start proxy on port (binds 127.0.0.1)
          socks start <port>           same as above
          socks stop <#>               stop a proxy by number
          socks list                   list active proxies
  
        \e[1mExamples:\e[0m
          socks 1080                   start SOCKS5 on port 1080
          curl --socks5 127.0.0.1:1080 http://internal.corp
          socks list                   show running proxies
          socks stop 1                 stop proxy #1
  
        \e[1mNotes:\e[0m
          Supports CONNECT method with IPv4, IPv6, and domain targets.
          Each SOCKS connection creates a dynamic tunnel through the client.
          Configure your browser or tools to use 127.0.0.1:<port> as SOCKS5 proxy.
      HELP
  
      "sessions" => <<~HELP,
  
        \e[1mSessions — OS User Sessions\e[0m
  
        View and interact with logged-in user sessions on the client.
  
        \e[1mUsage:\e[0m
          sessions                     list logged-in users
          sessions kill <tty>          kill all processes on a TTY
          sessions write <tty> <msg>   write a message to a user's terminal
          sessions listen <tty>        spy on terminal I/O (needs root + strace)
          sessions listen stop         stop all listen sessions
  
        \e[1mExamples:\e[0m
          sessions                     see who's logged in
          sessions kill pts/1          terminate a session
          sessions write pts/0 "System maintenance in 5 minutes"
          sessions listen pts/2        watch terminal activity
  
        \e[1mNotes:\e[0m
          'listen' requires root and strace on the client.
          Type '~.' to disconnect from a listen session.
      HELP
  
      "shell" => <<~HELP,
  
        \e[1mShell — Interactive Shell\e[0m
  
        Drop into an interactive bash session on the client.
  
        \e[1mUsage:\e[0m
          shell
  
        \e[1mControls:\e[0m
          ~.                           disconnect and return to Shisa
          exit                         close the shell session
  
        \e[1mNotes:\e[0m
          Provides a full PTY — supports interactive programs (vim, top, etc.).
          Requires a single client target (not a group).
      HELP
  
      "memfile" => <<~HELP,
  
        \e[1mMemfile — In-Memory File Execution\e[0m
  
        Store and execute scripts in the client's RAM without touching disk.
  
        \e[1mUsage:\e[0m
          memfile edit <name>              create/edit in local $EDITOR
          memfile upload <path> <name>     upload local file to client memory
          memfile exec <name> [interp]     execute (default: bash)
          memfile cat <name>               view contents
          memfile list                     list in-memory files
          memfile delete <name>            remove from memory
  
        \e[1mExamples:\e[0m
          memfile edit recon               write a recon script locally
          memfile exec recon               run it on the client (bash)
          memfile exec exploit python3     run with Python interpreter
          memfile upload ./enum.sh enum    upload existing script
          memfile list                     see what's loaded
  
        \e[1mNotes:\e[0m
          Scripts live only in RAM — nothing written to client's filesystem.
          Uses memfd_create or /dev/shm depending on client OS support.
          Ideal for sensitive operations that shouldn't leave disk artifacts.
      HELP
  
      "cron" => <<~HELP,
  
        \e[1mCron — Cron Job Management\e[0m
  
        View and manage cron entries on the client.
  
        \e[1mUsage:\e[0m
          cron [list] [user]           list cron entries (default: current user)
          cron add <cron-line>         add a cron entry
          cron remove <index>          remove entry by index (from 'cron list')
  
        \e[1mExamples:\e[0m
          cron                         list current user's cron
          cron list root               list root's cron
          cron add "0 2 * * * /usr/bin/backup.sh"
          cron add "*/5 * * * * /usr/bin/healthcheck"
          cron remove 3                remove entry #3
  
        \e[1mNotes:\e[0m
          Entry indices are shown in 'cron list' output.
          Uses the client's crontab command.
      HELP
  
      "journal" => <<~HELP,
  
        \e[1mJournal — Systemd Journal Viewer\e[0m
  
        Query the systemd journal on the client.
  
        \e[1mUsage:\e[0m
          journal [-u unit] [-g pattern] [-n lines] [-p priority]
          journal [--since time] [-b boot]
          journal -h                   show all journal options
  
        \e[1mExamples:\e[0m
          journal -u nginx -n 50       last 50 lines from nginx
          journal -p err -n 20         last 20 error-level entries
          journal -g "failed" -n 30    grep for "failed"
          journal --since "1 hour ago"
          journal -u sshd -p warning
  
        \e[1mPriority levels:\e[0m
          emerg, alert, crit, err, warning, notice, info, debug
      HELP
  
      "service" => <<~HELP,
  
        \e[1mService — Systemd Service Management\e[0m
  
        Manage systemd services on the client.
  
        \e[1mUsage:\e[0m
          service [list] [filter]          list services (optional name filter)
          service status <unit>            show unit status
          service start|stop|restart <u>   manage a service
          service enable|disable <unit>    boot persistence
          service install [opts]           install shisa as a systemd service
  
        \e[1mExamples:\e[0m
          service                          list all services
          service list nginx               filter by name
          service status sshd              check sshd status
          service restart nginx            restart nginx
          service enable postgresql        enable at boot
          service install                  install shisa as systemd unit
  
        \e[1mNotes:\e[0m
          'service install' creates a systemd unit for the client daemon.
      HELP
  
      "pkg" => <<~HELP,
  
        \e[1mPkg — Package Management\e[0m
  
        Manage packages on the client (auto-detects apt/dnf/pacman).
  
        \e[1mUsage:\e[0m
          pkg [list]                   list installed packages
          pkg search <name>            search for packages
          pkg install <name>           install (confirmation required)
          pkg remove <name>            remove (confirmation required)
          pkg update                   update package index
          pkg upgrade                  upgrade all packages
          pkg info <name>              show package details
  
        \e[1mExamples:\e[0m
          pkg list                     all installed packages
          pkg search nginx             find nginx packages
          pkg install htop             install htop
          pkg info openssh-server      package details
          pkg update                   refresh package lists
          pkg upgrade                  upgrade everything
  
        \e[1mNotes:\e[0m
          Auto-detects the package manager (apt, dnf, yum, pacman, apk).
          Install and remove prompt for confirmation.
      HELP
  
      "watch" => <<~HELP,
  
        \e[1mWatch — Periodic Command Execution\e[0m
  
        Repeatedly run a command at a fixed interval on the client.
  
        \e[1mUsage:\e[0m
          watch [-n <seconds>] <command>
  
        \e[1mExamples:\e[0m
          watch "df -h /"              default 2s interval
          watch -n 5 "netstat -tlnp"   every 5 seconds
          watch -n 10 "free -m"        every 10 seconds
  
        \e[1mNotes:\e[0m
          Press Ctrl+C to stop watching.
          Default interval is 2 seconds.
      HELP
  
      "find" => <<~HELP,
  
        \e[1mFind — Remote File Search\e[0m
  
        Search for files on the client filesystem.
  
        \e[1mUsage:\e[0m
          find [path] [-name pattern] [-type f|d] [-size +N] [-mtime -N] [-maxdepth N]
  
        \e[1mExamples:\e[0m
          find /var/log -name "*.log" -mtime -7
          find /etc -name "*.conf" -type f
          find /home -size +100M
          find /tmp -name "*.sh" -maxdepth 2
  
        \e[1mNotes:\e[0m
          Uses the client's 'find' command with the given options.
          Results include file type, size, and modification time.
      HELP
  
      "selinux" => <<~HELP,
  
        \e[1mSELinux — Security-Enhanced Linux Management\e[0m
  
        Query and manage SELinux on the client.
  
        \e[1mUsage:\e[0m
          selinux [status]                 mode and status
          selinux mode <enforcing|perm>    set SELinux mode
          selinux booleans [filter]        list / search booleans
          selinux setsebool <name> <val>   set boolean (on/off, persistent)
          selinux context <path>           show file security context
          selinux restorecon <path>        restore default contexts
          selinux audit [n]                recent AVC denials
  
        \e[1mExamples:\e[0m
          selinux                          check current mode
          selinux mode permissive          switch to permissive
          selinux booleans httpd           search httpd-related booleans
          selinux setsebool httpd_can_network_connect on
          selinux context /var/www/html
          selinux restorecon /var/www/html
          selinux audit 20                 last 20 AVC denials
  
        \e[1mNotes:\e[0m
          Only available on systems with SELinux (RHEL, Fedora, CentOS, etc.).
          Mode changes with 'selinux mode' are runtime-only (not persistent across reboot).
          Boolean changes with 'setsebool' are persistent (-P flag).
      HELP
  
      "firewall" => <<~HELP,
  
        \e[1mFirewall — Firewall Management\e[0m
  
        Manage firewall rules on the client (auto-detects backend).
  
        \e[1mUsage:\e[0m
          firewall [status]              status + detected backend
          firewall list                  list all rules
          firewall allow <port>[/proto]  open a port (default: tcp)
          firewall deny <port>[/proto]   block a port
          firewall drop <rule#>          delete a rule by number
          firewall zones                 firewalld zones (firewalld only)
          firewall reload                reload rules
  
        \e[1mExamples:\e[0m
          firewall                       check status and backend
          firewall list                  show all rules
          firewall allow 443             open HTTPS
          firewall allow 53/udp          open DNS (UDP)
          firewall deny 23               block telnet
          firewall drop 3                delete rule #3
          firewall reload                apply changes
  
        \e[1mBackend detection order:\e[0m
          firewalld → ufw → nftables → iptables
  
        \e[1mNotes:\e[0m
          Rules are applied using whichever backend is detected.
          Use 'firewall reload' after changes if needed.
      HELP
  
      "users" => <<~HELP,
  
        \e[1mUsers — User Account Management\e[0m
  
        Manage user accounts on the client.
  
        \e[1mUsage:\e[0m
          users [list]                   list users (UID >= 1000 + root)
          users all                      list ALL users
          users add <name> [opts]        create user (--shell, --home, --groups)
          users delete <name>            delete user (with home dir)
          users passwd <name>            set password (interactive)
          users lock <name>              lock account
          users unlock <name>            unlock account
          users groups <name>            show group membership
          users addgroup <user> <group>  add user to group
          users rmgroup <user> <group>   remove user from group
          users sudo                     show sudoers
          users lastlog [n]              recent logins (default: 10)
  
        \e[1mExamples:\e[0m
          users                          list regular users
          users add deploy --shell /bin/bash --groups docker,sudo
          users passwd deploy            set password
          users lock oldadmin            disable account
          users groups deploy            check group membership
          users addgroup deploy docker   add to docker group
          users sudo                     view sudoers
          users lastlog 20               last 20 logins
  
        \e[1mNotes:\e[0m
          'users list' shows UID >= 1000 and root by default.
          'users delete' removes the home directory (userdel -r).
          Password changes are interactive — entered on the client side.
      HELP
  
      "escalate" => <<~HELP,
  
        \e[1mEscalate — Privilege Escalation\e[0m
  
        Restart the client daemon with elevated privileges.
  
        \e[1mUsage:\e[0m
          escalate sudo                restart as root via sudo
          escalate su                  restart as root via su
          escalate setuid              set SUID bit on binary and restart
          escalate script <path>       run a custom escalation script
  
        \e[1mExamples:\e[0m
          escalate sudo                prompts for password on client
          escalate su                  prompts for root password
          escalate setuid              sets SUID and re-execs
  
        \e[1mNotes:\e[0m
          sudo/su prompt for the password on the client side.
          The client disconnects briefly and reconnects with new privileges.
          'escalate setuid' requires current write access to the binary.
      HELP
  
      "daemonize" => <<~HELP,
  
        \e[1mDaemonize — Background Daemon\e[0m
  
        Detach the client process to run as a background daemon.
  
        \e[1mUsage:\e[0m
          daemonize [--log <path>] [--pidfile <path>]
  
        \e[1mExamples:\e[0m
          daemonize
          daemonize --log /var/log/shisa.log
          daemonize --pidfile /var/run/shisa.pid --log /var/log/shisa.log
  
        \e[1mNotes:\e[0m
          Uses setsid to create a new session.
          Client disconnects briefly and reconnects from the new daemon process.
      HELP
  
      "migrate" => <<~HELP,
  
        \e[1mMigrate — Move Client Binary\e[0m
  
        Copy the client binary to a new path and re-exec from there.
  
        \e[1mUsage:\e[0m
          migrate <new-path>
  
        \e[1mExamples:\e[0m
          migrate /usr/lib/shisa.elf
          migrate /opt/shisa/client
          migrate /tmp/.cache
  
        \e[1mNotes:\e[0m
          The binary is copied to the new path, then the client re-execs.
          Client disconnects briefly and reconnects from the new location.
          Original binary is left in place.
      HELP
  
      "route" => <<~HELP,
  
        \e[1mRoute — Routing Table Management\e[0m
  
        View and manage IP routing on the client.
  
        \e[1mUsage:\e[0m
          route [show]                        display routing table
          route add <destination> via <gw>    add a route
          route del <destination>             delete a route
          route replace <destination> via <gw> add or replace
          route -h                            full route help
  
        \e[1mExamples:\e[0m
          route                               show current routes
          route add 10.0.0.0/8 via 192.168.1.1
          route del 10.0.0.0/8
          route replace default via 192.168.1.1
  
        \e[1mNotes:\e[0m
          Has guardrails to prevent accidentally breaking connectivity.
          Uses 'ip route' on the client.
      HELP
    }.freeze

    def cmd_help_topic(topic)
      aliases = {
        "list" => "who", "h" => "who", "bc" => "sweep", "broadcast" => "sweep",
        "g" => "group", "alerts" => "alert", "dl" => "download", "ul" => "upload",
        "fwd" => "forward", "mf" => "memfile", "svc" => "service", "se" => "selinux",
        "fw" => "firewall", "user" => "users", "ss" => "socks", "log" => "journal",
        "syslog" => "journal", "!" => "exec", "run" => "exec", "notes" => "note",
        "tunnels" => "forward", "tunnel" => "forward",
      }
      key = aliases[topic.downcase] || topic.downcase
      text = COMMAND_HELP[key]
      if text
        puts text
      else
        say "no help for '#{topic}'. Type 'help' for the command list."
      end
    end
  
    def help_text
      <<~TXT
  
        \e[1mShisa Control Shell\e[0m
  
          use <id|alias|hostname|@group>   select a client or group
          who / list             show connected clients
          broadcast <message>    send a message to all clients
          kick <id>              disconnect a client
          group <sub> [args]     manage client groups
          alias <sub> [args]     manage client aliases
          note <sub> [args]      per-client notes (by HWID)
          script <sub> [args]     record/replay command macros
          scp <s>:<path> <d>:<path>  copy file between two clients
          history [n]            show command history
          keys <sub> [args]      manage authorized client keys
          sweep <@grp|*> <cmd>   run command across fleet
          grep <@grp|*> <path> <pat>  search files across fleet
          alert <sub> [args]     health check alerts
          help                   show this help
          quit                   exit
  
        Clients are identified by \e[1mHWID\e[0m (stable across reconnects).
        You can also \e[1muse\e[0m a hostname, alias, or \e[1m@group\e[0m.
  
        Type \e[1mhelp <command>\e[0m for detailed usage, examples, and tips.
        Most commands also accept \e[1m-h\e[0m or \e[1m--help\e[0m.
      TXT
    end
  
    def client_help_text
      target_label = if @group
        "@#{@group}"
      else
        sid = socket_for_hwid(@target)
        hostname = sid && @server.clients.dig(sid, :sysinfo, :hostname)&.to_s
        hostname && !hostname.empty? ? hostname : @target[0, 12]
      end
      <<~TXT
  
        \e[1mClient commands\e[0m (target: #{target_label})
  
        \e[1mFilesystem:\e[0m
          cd <path>              change remote directory
          pwd                    show remote working directory
          ls [path]              list files (with sizes/perms)
          cat <path>             view remote file
          edit <path>            edit remote file in local editor
          mkdir <path>           create directory (recursive)
          rm <path> [-r] [-f]    remove file/directory
          mv <src> <dst>         move/rename
          cp [-r] <src> <dst>    copy file/directory
          chmod <mode> <path>    change permissions
          exec <cmd>             run a shell command
          download <src> <dst>   download (supports glob/dir)
          upload <src> <dst>     upload (supports glob/dir)
          update <local-file>    push file to client's install path
  
        \e[1mSystem:\e[0m
          ps [filter]            list processes
          top                    CPU / memory / disk snapshot
          df                     disk space usage
          free                   memory usage
          du [path]              directory/file size
          reboot                 reboot the client (confirmation required)
          shutdown               shutdown the client (confirmation required)
  
        \e[1mNetwork:\e[0m
          ifconfig               show interfaces, addresses, traffic
          netstat [mode]          listening | established | all | udp
  
        \e[1mSessions:\e[0m
          sessions               list logged-in OS users
          sessions kill <tty>    kill all processes on a tty
          sessions write <tty> <msg>   write to user's terminal
          sessions listen <tty>  spy on terminal (needs root + strace)
          sessions listen stop   stop all listen sessions
  
        \e[1mShell:\e[0m
          shell                  drop into interactive bash on client
                                 type '~.' to return, 'exit' to close
  
        \e[1mMemfile:\e[0m
          memfile edit <name>    create/edit script in local editor (stored in RAM)
          memfile upload <path> <name>  upload local file to client's memory
          memfile exec <name> [interp]  run script (never touches disk)
          memfile cat <name>     view contents
          memfile list           list in-memory files
          memfile delete <name>  delete from memory
  
        \e[1mCron:\e[0m
          cron [list] [user]     list cron entries
          cron add <entry>       add a cron entry (full cron line)
          cron remove <index>    remove entry by index
  
        \e[1mJournal:\e[0m
          journal [-u unit] [-g pattern] [-n lines] [-p priority]
          journal [--since time] [-b boot]
          journal -h             show all journal options
  
        \e[1mDaemon:\e[0m
          restart                re-exec the client daemon (reconnects)
          daemonize [opts]       detach to background (setsid), writes PID file
                                 --log <path>  --pidfile <path>
          migrate <path>         copy daemon to new path and re-exec from there
          kill-daemon            kill the daemon process (no restart)
          escalate sudo          restart as root via sudo (prompts for password)
          escalate su            restart as root via su (prompts for password)
          escalate setuid        set SUID bit on binary and restart
          escalate script <path> run custom escalation script
  
        \e[1mServices:\e[0m
          service [list] [filter]        list systemd services
          service status <unit>          show unit status
          service start|stop|restart <u> manage a service
          service enable|disable <unit>  boot persistence
          service install [opts]         install shisa-client as systemd service
  
        \e[1mWatch / Find:\e[0m
          watch [-n sec] <cmd>   periodically run command (Ctrl+C to stop)
          find [path] [options]  search files (-name, -type, -size, -mtime, -maxdepth)
  
        \e[1mPackages:\e[0m
          pkg [list]             list installed packages
          pkg search <name>      search for packages
          pkg install <name>     install a package (confirmation)
          pkg remove <name>      remove a package (confirmation)
          pkg update / upgrade   update index / upgrade all packages
          pkg info <name>        show package details
  
        \e[1mScript:\e[0m
          script record <name>   record commands as macro
          script stop            stop recording
          script run <name>      replay a script
          script show <name>     show script contents
          script list            list all scripts
          script delete <name>   delete a script
  
        \e[1mTransfer:\e[0m
          scp <src>:<path> <dst>:<path>  copy between clients (glob/dir)
  
        \e[1mTunnels:\e[0m
          forward -L <lport>:<host>:<rport>   local forward (server listens)
          forward -R <rport>:<host>:<lport>   remote forward (client listens)
          socks <port>                        SOCKS5 proxy via client's network
          socks stop <#>                      stop a SOCKS5 proxy
          socks list                          list active proxies
          tunnels                             list all tunnels + proxies
          tunnel close <#>                    close a tunnel
  
        \e[1mRoute:\e[0m
          route [show]                        display routing table
          route add <dst> via <gw>            add a route (guardrails)
          route del <dst>                     delete a route (guardrails)
          route replace <dst> via <gw>        add or replace a route
          route -h                            show full route help
  
        \e[1mSELinux:\e[0m
          selinux [status]               mode and status
          selinux mode <enforcing|perm>  set SELinux mode
          selinux booleans [filter]      list / search booleans
          selinux setsebool <name> <val> set boolean (on/off, persistent)
          selinux context <path>         show file security context
          selinux restorecon <path>      restore default contexts
          selinux audit [n]              recent AVC denials
  
        \e[1mFirewall:\e[0m
          firewall [status]              status + auto-detect backend
          firewall list                  list all rules
          firewall allow <port>[/proto]  open a port
          firewall deny <port>[/proto]   block a port
          firewall drop <rule#>          delete a rule
          firewall zones                 firewalld zones
          firewall reload                reload rules
  
        \e[1mUsers:\e[0m
          users [list]                   list users (UID >= 1000 + root)
          users add <name> [opts]        create user
          users delete <name>            delete user
          users passwd <name>            set password
          users lock / unlock <name>     lock/unlock account
          users groups <name>            show groups
          users addgroup <u> <g>         add to group
          users rmgroup <u> <g>          remove from group
          users sudo                     show sudoers
          users lastlog [n]              recent logins
  
        \e[1mMeta:\e[0m
          info                   show client system info
          who                    show all clients
          back                   deselect client
          help                   show this help
          quit                   exit
  
        Type \e[1mhelp <command>\e[0m for detailed usage, examples, and tips.
        Most commands also accept \e[1m-h\e[0m or \e[1m--help\e[0m.
      TXT
    end
end
