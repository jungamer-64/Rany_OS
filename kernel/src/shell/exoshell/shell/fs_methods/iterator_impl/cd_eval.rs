use super::*;

impl ExoShell {
    /// Evaluate `cd` path argument and update working directory.
    pub(super) fn eval_cd(&mut self, parts: &[&str]) -> ExoValue<'static> {
        if let Some(path) = parts.get(1) {
            self.cwd = if path.starts_with('/') {
                path.to_string()
            } else if *path == ".." {
                let mut segs: Vec<&str> = self.cwd.split('/').filter(|s| !s.is_empty()).collect();
                segs.pop();
                if segs.is_empty() {
                    String::from("/")
                } else {
                    format!("/{}", segs.join("/"))
                }
            } else {
                if self.cwd == "/" {
                    format!("/{}", path)
                } else {
                    format!("{}/{}", self.cwd, path)
                }
            };
        }
        ExoValue::String(Cow::Owned(self.cwd.clone()))
    }

    /// Evaluate `ping <ip>` command.
    pub(super) async fn eval_ping(&self, parts: &[&str]) -> ExoValue<'static> {
        if let Some(host) = parts.get(1) {
            let ip_parts: Vec<&str> = host.split('.').collect();
            if ip_parts.len() == 4 {
                let ip: Result<Vec<u8>, _> = ip_parts.iter().map(|p| p.parse::<u8>()).collect();
                if let Ok(octets) = ip
                    && octets.len() == 4
                {
                    return NetNamespace::ping([octets[0], octets[1], octets[2], octets[3]], 4)
                        .await;
                }
            }
            ExoValue::Error(format!("Invalid IP: {}", host))
        } else {
            ExoValue::Error(String::from("Usage: ping <ip>"))
        }
    }

    /// Dispatch a legacy `net` namespace sub-command (async version).
    ///
    /// イベントキュー経由の非同期APIを使用し、
    /// NETWORK_STACKロックの同期取得を完全に回避する。
    pub(super) async fn dispatch_namespace_command(
        &self,
        parts: &[&str],
        namespace: &str,
    ) -> ExoValue<'static> {
        if let Some(method) = parts.get(1) {
            let args: Vec<ExoValue> = parts
                .iter()
                .skip(2)
                .map(|s| ExoValue::String(Cow::Owned((*s).to_string())))
                .collect();
            match namespace {
                "net" => {
                    let ns = crate::shell::exoshell::namespaces::net::NetNamespace;
                    ns.call(method, &args, &self.capabilities).await
                }
                _ => ExoValue::String(Cow::Owned(format!(
                    "Usage: {} <method> [args...]",
                    namespace
                ))),
            }
        } else {
            ExoValue::String(Cow::Owned(format!(
                "Usage: {} <method> [args...]",
                namespace
            )))
        }
    }

    /// Display help
    pub fn help(&self) -> ExoValue<'static> {
        let help_text = r#"
================================================================================
                      ExoShell - Rust-style REPL Environment
================================================================================
  Based on ExoRust design: operate on typed objects, not Unix text streams

[Built-in Commands]

  help            - Show this help message
  exit            - Exit ExoShell
  clear           - Clear screen
  echo <args...>  - Print arguments separated by spaces
  history         - Show all history; history(n) shows the last n entries
  env             - Show all environment variables
  type <expr>     - Show the type of a value
  whoami          - Show current user/domain/privilege info
  date            - Show system uptime (ticks)
  set <k> <v>     - Set environment variable
  unset <key>     - Unset environment variable

[Namespaces and Methods]

  domain.* - Domain Lifecycle
    domain.list()         - List current domains
    domain.info(id)       - Inspect one domain
    domain.kill(id)       - Terminate a domain

  net.* - Network
    net.interfaces()      - List network interfaces
    net.config(if_id)     - Show network configuration
    net.stats(if_id)      - Show TX/RX statistics
    net.arp()             - Show ARP cache
    net.arp_insert(if_id, ip, mac) - Request an ARP cache insert; true confirms queue admission, not a cache update
    net.arp_resolve(if_id, ip)  - Resolve IPv4 neighbor via ARP
    net.ndp_resolve(if_id, ip6) - Resolve IPv6 neighbor via NDP
    net.ping("ip", count) - Send ICMP echo
    net.dhcp_state(if_id) - Show DHCPv4/DHCPv6 state
    net.dhcp_discover()   - Request discovery if waiting; return current offer or nil (not send status)
    net.dhcp_renew()      - Renew DHCP lease
    net.dhcp_release()    - Request release; true means a primary DHCP client was found, not that release succeeded
    net.dhcp_inform()     - Request a DHCPv4 option refresh; true confirms local acceptance, not refresh completion

  net.* - Connection Tracking
    net.connections()     - Show all TCP/UDP connections (netstat)
    net.netstat()         - Alias for connections()
    net.tcp()             - Show TCP connections only
    net.udp()             - Show UDP endpoints only

  net.* - Interface Management
    net.interfaces()      - List all network interfaces
    net.ifaces()          - Alias for interfaces()
    net.if_up(id)         - Bring interface up (CAP_NET_ADMIN)
    net.if_down(id)       - Bring interface down (CAP_NET_ADMIN)

  net.* - Routing
    net.routes()          - Show IPv4/IPv6 routing table
    net.route_add(dest, prefix_len, gateway, if_id [, metric])
                          - Add IPv4/IPv6 static route (CAP_NET_ADMIN)
    net.route_del(dest, prefix_len, if_id)
                          - Delete IPv4/IPv6 static route (CAP_NET_ADMIN)
    net.route_default(gateway, if_id [, metric])
                          - Set IPv4/IPv6 default route (CAP_NET_ADMIN)
    net.route_lookup(ip)  - Show the route selected for a destination

  net.* - Firewall
    net.firewall()        - Show firewall status
    net.firewall_enable() - Enable firewall (CAP_NET_ADMIN)
    net.firewall_disable()- Disable firewall (CAP_NET_ADMIN)
    net.firewall_rules()  - List firewall rules
    net.firewall_stats()  - Show firewall statistics
    net.firewall_add(action, dir, src, dst, proto, sport, dport, prio [, name])
                          - Add firewall rule (CAP_NET_ADMIN)
    net.firewall_remove(id) - Remove rule by ID (CAP_NET_ADMIN)
    net.firewall_clear()  - Clear all rules (CAP_NET_ADMIN)
    net.firewall_policy(dir, action) - Set default policy (CAP_NET_ADMIN)

  net.* - DNS & Diagnostics
        net.dns("hostname")   - Resolve hostname to IPv4
        net.dns4("hostname")  - Alias for dns()
        net.resolve("host")   - Alias for dns()
        net.dns6("hostname")  - Resolve hostname to IPv6 (AAAA)
        net.dns_txt("host")   - Resolve TXT records
        net.dns_mx("host")    - Resolve MX records
        net.dns_srv("name")   - Resolve SRV records
        net.dns_ptr("ipv4")   - Reverse lookup (PTR)
        net.dns_ptr6("ipv6")  - Reverse lookup (PTR6)
        net.dns_servers()     - List configured DNS servers
        net.dns_add_server("ip") - Add IPv4/IPv6 DNS server (CAP_NET_ADMIN)
        net.dns_stats()       - DNS query and cache statistics
        net.mdns_hosts()      - .local hosts learned via mDNS
    net.ntp_sync("ip")    - Sync wall clock via SNTP (CAP_NET_ADMIN)
    HTTP requires CAP_NET_ADMIN in the shell, running task and active domain.
    net.http_get("url" [, timeout_ms]) - HTTP/HTTPS GET (HTTPS verified by built-in roots)
    net.http_post("url", "body" [, content_type [, timeout_ms]]) - HTTP/HTTPS POST (CAP_NET_ADMIN)
    net.http_start()      - Enable kernel-local diagnostics (CAP_NET_ADMIN, CAP_NET_BIND)
                            http://127.0.0.1:80 only; no TCP listener or QEMU host forwarding
                            Local request bodies are limited to 64 KiB.
                            /logs also needs CAP_SYS_ADMIN; /stats, /executors, /info,
                            and /memory also need CAP_SYS_PTRACE
    net.http_status()     - Local diagnostic endpoint and counters (CAP_NET_ADMIN)
    net.snapshot()        - Bridge counters, per-interface packet counts, and recent event count (up to 64); see net.events() for rows
    net.events(limit?)    - Recent network events (default: 20)

  sys.* - System
    sys.info()            - System information
    sys.memory()          - Managed physical memory (KiB); available_kb is an estimate, not an allocation guarantee
    sys.cpu()             - CPU snapshot; each CPU's numa_node is the raw firmware
                            proximity domain (nil if absent), not a normalized memory node ID
    sys.time()            - Time information
    sys.monitor()         - Memory, domain and task summary; network not measured (CAP_SYS_ADMIN)
    sys.trace()           - Snapshot timer and interrupt events (CAP_SYS_ADMIN)
    sys.trace(name, bool) - Enable or disable timer or interrupt tracing (CAP_SYS_ADMIN)
    sys.thermal()         - Temperature/throttling status
    sys.watchdog()        - Watchdog status
    sys.power()           - Power state/CPU idle stats
    sys.panic_record()    - Last fatal kernel record
    sys.shutdown()        - Request shutdown
    sys.reboot()          - Request reboot

  driver.* - Driver Management
    driver.list()         - List driver handles, including Removed entries
    driver.stats()        - total includes Removed; running counts only Running
    driver.status(id)     - Get driver status by ID

  cell.* - DriverDomain / Live Update
    cell.list()                  - List DriverDomains (structured)
    cell.info(id_or_name)        - DriverDomain + loader/live-update details
    cell.graph()                 - Loaded cell dependency graph
    cell.inspect_artifact(path)  - Inspect Type ID dependencies in raw ELF (not EXDRV packs)
    cell.epoch_status()          - Epoch/validation status
    cell.wait_quiescent(epoch)   - Wait for quiescent state (admin)
    cell.load(path, opts?)       - Create and start DriverDomain from artifact
    cell.swap(id_or_name, path)  - Hot-swap DriverDomain with new artifact
    cell.commit(id_or_name)      - Commit validation window
    cell.rollback(id_or_name)    - Roll back validation window
    cell.unload(id_or_name)      - Unload DriverDomain

  task.* - Task / Async Executor
    task.stats()          - Executor statistics (wake queue, timers, fuel, preemption counters)
    task.fuel()           - Current fuel budget
    task.tick()           - Current timer tick
    task.yield()          - Cooperatively yield current task

  log.* - Log Level Control
    log.level()           - Current log level and output settings
    log.set_level("lvl")  - Set log level (CAP_SYS_ADMIN)
    log.console(bool)     - Toggle console mirror (CAP_SYS_ADMIN)
    log.serial(bool)      - Toggle serial output (CAP_SYS_ADMIN)
    log.trace("msg")      - Emit TRACE log with [ExoShell] prefix
    log.debug("msg")      - Emit DEBUG log
    log.info("msg")       - Emit INFO log
    log.warn("msg")       - Emit WARN log
    log.error("msg")      - Emit ERROR log

[Method Chaining]
  domain.list().filter(tasks > 0).map("name")
  domain.list().filter(tasks > 0).sort("tasks", "desc")

[Array Methods]
  .filter(cond)    - Filter elements
  .map(field)      - Extract field from elements
  .sort(field?)    - Sort elements (default: by name)
  .first()         - Get first element
  .last()          - Get last element
  .len()           - Get array length
  .take(n)         - Take first n elements
  .skip(n)         - Skip first n elements
  .reverse()       - Reverse order
  .sum()           - Sum of numeric elements
  .avg()           - Average of numeric elements
  .min() / .max()  - Min/Max element
  .join(sep)       - Join into string
  .contains(v)     - Check if contains value
  .find(cond)      - Find first matching element
  .any(cond)       - Any element matches?
  .all(cond)       - All elements match?
  .flatten()       - Flatten nested arrays
  .unique()        - Remove duplicates
  .enumerate()     - [{index, value}, ...]
  .zip(other)      - Combine two arrays pairwise
  .group_by(key)   - Group into Map by field
  .chunks(n)       - Split into chunks of size n
  .reduce(op)      - Reduce (op: "sum", "product", "concat")
  .is_empty()      - Check if array is empty

[String Methods]
  .len()           - Byte length
  .char_count()    - Character count (Unicode)
  .trim()          - Trim whitespace
  .trim_start()    - Trim leading whitespace
  .trim_end()      - Trim trailing whitespace
  .upper()         - Uppercase
  .lower()         - Lowercase
  .reverse()       - Reverse string
  .is_empty()      - Check if empty
  .lines()         - Split into lines
  .split(sep)      - Split by separator
  .chars()         - Split into characters
  .bytes()         - Array of byte values
  .contains(s)     - Check substring
  .starts_with(s)  - Check prefix
  .ends_with(s)    - Check suffix
  .replace(a, b)   - Replace all occurrences of a with b
  .repeat(n)       - Repeat string n times
  .substring(s, e) - Substring by char indices
  .pad_left(n)     - Pad left to width n
  .pad_right(n)    - Pad right to width n
  .find(s)         - Character index of substring, not byte offset (-1 if not found)
  .count(s)        - Count occurrences
  .to_int()        - Parse as integer
  .to_float()      - Parse as float

[Map Methods]
  .get(key)        - Get value by key
  .keys()          - Array of keys
  .values()        - Array of values
  .entries()       - [{key, value}, ...]
  .len()           - Number of entries
  .contains_key(k) - Check if key exists
  .merge(other)    - Merge another map
  .to_json()       - Format as JSON-like string
  .is_empty()      - Check if map is empty

[Int Methods]
  .abs()           - Absolute value
  .hex()           - Hex string (0x...)
  .bin()           - Binary string (0b...)
  .oct()           - Octal string (0o...)
  .pow(n)          - Power (saturating)
  .to_float()      - Convert to Float
  .to_string()     - Convert to String
  .clamp(min, max) - Clamp to range
  .is_positive()   - > 0?
  .is_negative()   - < 0?
  .is_zero()       - == 0?
  .is_even()       - Even number?
  .is_odd()        - Odd number?

[Float Methods]
  .abs()           - Absolute value
  .ceil()          - Ceiling
  .floor()         - Floor
  .round()         - Round to a whole number (decimal precision is not supported)
  .sqrt()          - Square root
  .to_int()        - Truncate to Int
  .to_string()     - Convert to String
  .is_nan()        - Check NaN
  .is_infinite()   - Check Infinity

[FileEntry Methods]
  .name()          - File name
  .path()          - Full path
  .size()          - Size in bytes
  .type()          - "file", "dir", or "symlink"
  .is_dir()        - Is directory?
  .is_file()       - Is regular file?
  .is_symlink()    - Is symlink?
  .to_map()        - Convert to Map

[Variables]
  let x = domain.list()     - Store result in variable
  $x                        - Reference variable

[Control Flow]
  if <cond> { ... } else { ... }  - Conditional expression
  for x in <iter> { ... }        - For loop over arrays
  let x = <expr>                 - Variable binding

[Pipe Operator]
  expr | .method()  - Pipe result to method chain

[Aliases (Unix compatibility)]
  ls, cd, pwd, cat, mkdir, rm, ifconfig, ping, netstat, route are also available
"#;
        ExoValue::String(Cow::Owned(help_text.to_string()))
    }

    /// カレントディレクトリを取得
    pub fn cwd(&self) -> &str {
        &self.cwd
    }

    /// プロンプト文字列を生成
    pub fn prompt(&self) -> String {
        format!("exo:{}> ", self.cwd)
    }

    /// Tab補完候補を取得
    pub fn complete(&self, input: &str) -> Vec<String> {
        let input = input.trim();

        if input.is_empty() {
            return Vec::new();
        }

        if let Some(completions) = self.complete_filepath(input) {
            return completions;
        }

        // ビルトインコマンド
        let builtins = [
            "help", "exit", "clear", "echo", "history", "env", "type", "whoami", "date", "set",
            "unset",
        ];

        // 名前空間
        let namespaces = ["sys", "log", "domain", "driver", "task", "cell", "net"];

        // Unixエイリアス
        let aliases = ["cd", "pwd", "ifconfig", "ping", "netstat", "route"];

        if !input.contains('.') {
            let mut completions: Vec<String> = Vec::new();

            // 名前空間の補完
            for ns in &namespaces {
                if ns.starts_with(input) {
                    completions.push(format!("{}.", ns));
                }
            }

            // ビルトインコマンドの補完
            for cmd in &builtins {
                if cmd.starts_with(input) {
                    completions.push(cmd.to_string());
                }
            }

            // エイリアスの補完
            for alias in &aliases {
                if alias.starts_with(input) {
                    completions.push(alias.to_string());
                }
            }

            return completions;
        }

        // メソッドチェイン (.filter, .map, etc.) の補完
        if input.starts_with('.') {
            let method_prefix = &input[1..];
            let chain_methods = [
                "filter",
                "map",
                "sort",
                "first",
                "last",
                "len",
                "take",
                "skip",
                "reverse",
                "sum",
                "avg",
                "min",
                "max",
                "join",
                "contains",
                "find",
                "any",
                "all",
                "flatten",
                "unique",
                "enumerate",
                "zip",
                "group_by",
                "chunks",
                "reduce",
                "is_empty",
            ];
            return chain_methods
                .iter()
                .filter(|m| m.starts_with(method_prefix))
                .map(|m| format!(".{}(", m))
                .collect();
        }

        let parts: Vec<&str> = input.splitn(2, '.').collect();
        if parts.len() < 2 {
            return Vec::new();
        }

        let namespace = parts[0];
        let method_prefix = parts[1];

        let methods: &[&str] = match namespace {
            "net" => &[
                "config",
                "stats",
                "arp",
                "arp_insert",
                "ping",
                "dhcp_state",
                "dhcp_renew",
                "dhcp_discover",
                "dhcp_release",
                "dhcp_inform",
                "dhcp_last_declined",
                "dhcp_last_released",
                "open",
                "connections",
                "netstat",
                "tcp",
                "udp",
                "interfaces",
                "ifaces",
                "if_up",
                "if_down",
                "routes",
                "route_add",
                "route_del",
                "firewall",
                "firewall_enable",
                "firewall_disable",
                "firewall_rules",
                "firewall_stats",
                "firewall_add",
                "firewall_remove",
                "firewall_clear",
                "firewall_policy",
                "dns",
                "dns4",
                "resolve",
                "dns6",
                "dns_txt",
                "dns_srv",
                "dns_ptr",
                "snapshot",
                "events",
            ],
            "domain" => &["list", "info", "kill"],
            "sys" => &[
                "info",
                "memory",
                "time",
                "monitor",
                "trace",
                "thermal",
                "watchdog",
                "power",
                "panic_record",
                "shutdown",
                "reboot",
            ],
            "driver" => &["list", "stats", "status", "load", "unload"],
            "cell" => &[
                "list",
                "info",
                "graph",
                "inspect_artifact",
                "epoch_status",
                "wait_quiescent",
                "load",
                "swap",
                "update",
                "commit",
                "rollback",
                "unload",
            ],
            "task" => &["stats", "fuel", "tick", "yield"],
            "log" => &[
                "level",
                "status",
                "set_level",
                "console",
                "serial",
                "trace",
                "debug",
                "info",
                "warn",
                "error",
            ],
            _ => return Vec::new(),
        };

        methods
            .iter()
            .filter(|m| m.starts_with(method_prefix))
            .map(|m| format!("{}.{}(", namespace, m))
            .collect()
    }

    /// パスプレフィックスからディレクトリと名前プレフィックスを分離
    pub(super) fn split_path_prefix<'a>(path_prefix: &'a str, cwd: &'a str) -> (&'a str, &'a str) {
        if path_prefix.contains('/') {
            let last_slash = path_prefix.rfind('/').unwrap();
            if last_slash == 0 {
                ("/", &path_prefix[1..])
            } else {
                (&path_prefix[..last_slash], &path_prefix[last_slash + 1..])
            }
        } else {
            (cwd, path_prefix)
        }
    }

    fn split_quoted_filepath(input: &str) -> Option<(&str, &str)> {
        let (quote_pos, quote_char) = input
            .char_indices()
            .rfind(|&(_, c)| c == '"' || c == '\'')?;
        let (prefix_before_quote, after_quote) = input.split_at(quote_pos + 1);
        if after_quote.contains(quote_char) {
            return None;
        }
        Some((prefix_before_quote, after_quote))
    }

    /// ファイルパス補完
    pub(super) fn complete_filepath(&self, input: &str) -> Option<Vec<String>> {
        let (prefix_before_quote, path_prefix) = Self::split_quoted_filepath(input)?;

        let (dir_path, name_prefix) = Self::split_path_prefix(path_prefix, self.cwd.as_str());

        let entries = match crate::fs::list_directory(dir_path, "/") {
            Ok(e) => e,
            Err(_) => return Some(Vec::new()),
        };

        let completions: Vec<String> = entries
            .iter()
            .filter(|e| e.name.starts_with(name_prefix))
            .map(|e| {
                let full_path = if dir_path == "/" {
                    format!("/{}", e.name)
                } else {
                    format!("{}/{}", dir_path, e.name)
                };

                let suffix = if e.file_type == crate::fs::FileType::Directory {
                    "/"
                } else {
                    ""
                };

                format!("{}{}{}", prefix_before_quote, full_path, suffix)
            })
            .collect();

        Some(completions)
    }

    /// 履歴にエントリを追加
    pub fn add_history(&mut self, entry: String) {
        if entry.trim().is_empty() {
            return;
        }
        self.history.push(entry);
        if self.history.len() > self.max_history {
            self.history.remove(0);
        }
    }

    /// 履歴を取得（読み取り専用）
    pub fn history(&self) -> &[String] {
        &self.history
    }

    /// 履歴の長さを取得
    pub fn history_len(&self) -> usize {
        self.history.len()
    }

    /// 履歴のエントリを取得
    pub fn history_get(&self, index: usize) -> Option<&String> {
        self.history.get(index)
    }

    /// 履歴を設定（同期用）
    pub fn set_history(&mut self, history: Vec<String>) {
        self.history = history;
    }
}

#[cfg(test)]
mod tests {
    use super::ExoShell;

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn quoted_filepath_uses_last_quote_byte_index() {
        assert_eq!(
            ExoShell::split_quoted_filepath("echo \"資料\" './fi"),
            Some(("echo \"資料\" '", "./fi"))
        );
        assert_eq!(
            ExoShell::split_quoted_filepath("echo 'é🙂' \"/文"),
            Some(("echo 'é🙂' \"", "/文"))
        );
        assert_eq!(
            ExoShell::split_quoted_filepath("echo \\\"./fi"),
            Some(("echo \\\"", "./fi"))
        );
        assert_eq!(ExoShell::split_quoted_filepath("echo 資料"), None);
    }
}
