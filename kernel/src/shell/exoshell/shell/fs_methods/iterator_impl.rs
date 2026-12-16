use super::*;

mod cd_eval;
impl ExoShell {
    pub(crate) async fn materialize_iterator(&mut self, iter: ExoIterator) -> ExoValue<'static> {
        let source_expr = match parser::expr_parser::parse_expression(iter.source.as_str()) {
            Ok(expr) => expr,
            Err(err) => {
                return ExoValue::Error(format!("Iterator source parse error: {err}"));
            }
        };

        let source_val = Box::pin(self.evaluate_expr_inner(&source_expr, 0)).await;
        let mut items = match source_val {
            ExoValue::Array(arr) => arr,
            ExoValue::Nil => Vec::new(),
            other => {
                return ExoValue::Error(format!(
                    "Iterator source did not evaluate to an array (got {:?})",
                    other
                ));
            }
        };

        for filter in iter.filters {
            let expr = match parser::expr_parser::parse_expression(filter.as_str()) {
                Ok(expr) => expr,
                Err(err) => {
                    return ExoValue::Error(format!("Iterator filter parse error: {err}"));
                }
            };
            items = items
                .into_iter()
                .filter(|item| eval_closure_as_bool(&expr, item))
                .collect();
        }

        for transform in iter.transforms {
            let expr = match parser::expr_parser::parse_expression(transform.as_str()) {
                Ok(expr) => expr,
                Err(err) => {
                    return ExoValue::Error(format!("Iterator transform parse error: {err}"));
                }
            };
            items = items
                .iter()
                .map(|item| parser::eval::eval_closure(&expr, item).into_owned())
                .collect();
        }

        if let Some(limit) = iter.limit {
            items.truncate(limit);
        }

        ExoValue::Array(items)
    }

    /// Map に対するメソッド
    pub(super) fn apply_map_method(
        &self,
        map: BTreeMap<String, ExoValue<'static>>,
        method: &str,
        args: &[ExoValue<'static>],
    ) -> ExoValue<'static> {
        match method {
            "get" => {
                let empty = String::new();
                let key = args
                    .first()
                    .and_then(|v| match v {
                        ExoValue::String(s) => Some(s.as_ref()),
                        _ => None,
                    })
                    .unwrap_or(&empty);
                map.get(key).cloned().unwrap_or(ExoValue::Nil)
            }
            "keys" => {
                let keys: Vec<ExoValue<'static>> = map
                    .keys()
                    .map(|k| ExoValue::String(Cow::Owned(k.clone())))
                    .collect();
                ExoValue::Array(keys)
            }
            "values" => {
                let values: Vec<ExoValue<'static>> = map.values().cloned().collect();
                ExoValue::Array(values)
            }
            "entries" | "items" => {
                let entries: Vec<ExoValue<'static>> = map
                    .into_iter()
                    .map(|(k, v)| {
                        let mut entry = BTreeMap::new();
                        entry.insert(String::from("key"), ExoValue::String(Cow::Owned(k)));
                        entry.insert(String::from("value"), v);
                        ExoValue::Map(entry)
                    })
                    .collect();
                ExoValue::Array(entries)
            }
            "contains_key" | "has_key" => {
                let key = args
                    .first()
                    .and_then(|v| match v {
                        ExoValue::String(s) => Some(s.as_ref().to_string()),
                        _ => None,
                    })
                    .unwrap_or_default();
                ExoValue::Bool(map.contains_key(&key))
            }
            "merge" => {
                let mut merged = map;
                if let Some(ExoValue::Map(other)) = args.first() {
                    for (k, v) in other {
                        merged.insert(k.clone(), v.clone());
                    }
                }
                ExoValue::Map(merged)
            }
            "to_json" | "format" => {
                // シンプルなJSON風フォーマット
                let mut parts = Vec::new();
                for (k, v) in &map {
                    parts.push(alloc::format!("  \"{}\": {}", k, v));
                }
                ExoValue::String(Cow::Owned(alloc::format!("{{\n{}\n}}", parts.join(",\n"))))
            }
            "len" | "size" => ExoValue::Int(map.len() as i64),
            "is_empty" => ExoValue::Bool(map.is_empty()),
            _ => ExoValue::Error(alloc::format!(
                "Map does not have method '{}'\nValid: get, keys, values, entries, contains_key, merge, to_json, len, is_empty",
                method
            )),
        }
    }

    /// Bytes に対するメソッド
    pub(super) fn apply_bytes_method(
        &self,
        bytes: Cow<'static, [u8]>,
        method: &str,
        _args: &[ExoValue<'static>],
    ) -> ExoValue<'static> {
        match method {
            "len" => ExoValue::Int(bytes.len() as i64),
            "utf8" | "string" | "to_string" | "text" => {
                match String::from_utf8(bytes.into_owned()) {
                    Ok(s) => ExoValue::String(Cow::Owned(s)),
                    Err(_) => ExoValue::Error("Invalid UTF-8 sequence".to_string()),
                }
            }
            "hex" => {
                let hex: String = bytes.iter().map(|b| format!("{:02x}", b)).collect();
                ExoValue::String(Cow::Owned(hex))
            }
            _ => ExoValue::Error(format!("Bytes does not have method '{}'", method)),
        }
    }

    fn string_find_char_index(s: &str, needle: &str) -> i64 {
        s.find(needle)
            .map_or(-1, |byte_index| s[..byte_index].chars().count() as i64)
    }

    /// String に対するメソッド
    pub(super) fn apply_string_method(
        &self,
        s: String,
        method: &str,
        args: &[ExoValue<'static>],
    ) -> ExoValue<'static> {
        match method {
            "len" | "length" => ExoValue::Int(s.len() as i64),
            "char_count" => ExoValue::Int(s.chars().count() as i64),
            "trim" => ExoValue::String(Cow::Owned(s.trim().to_string())),
            "trim_start" | "ltrim" => ExoValue::String(Cow::Owned(s.trim_start().to_string())),
            "trim_end" | "rtrim" => ExoValue::String(Cow::Owned(s.trim_end().to_string())),
            "upper" | "to_uppercase" => ExoValue::String(Cow::Owned(s.to_uppercase())),
            "lower" | "to_lowercase" => ExoValue::String(Cow::Owned(s.to_lowercase())),
            "reverse" => ExoValue::String(Cow::Owned(s.chars().rev().collect())),
            "is_empty" => ExoValue::Bool(s.is_empty()),
            "lines" => {
                let lines: Vec<ExoValue<'static>> = s
                    .lines()
                    .map(|l| ExoValue::String(Cow::Owned(l.to_string())))
                    .collect();
                ExoValue::Array(lines)
            }
            "chars" => {
                let chars: Vec<ExoValue<'static>> = s
                    .chars()
                    .map(|c| ExoValue::String(Cow::Owned(c.to_string())))
                    .collect();
                ExoValue::Array(chars)
            }
            "bytes" => {
                let bytes: Vec<ExoValue<'static>> =
                    s.bytes().map(|b| ExoValue::Int(b as i64)).collect();
                ExoValue::Array(bytes)
            }
            "split" => {
                let empty = String::from(" ");
                let sep = args
                    .first()
                    .and_then(|v| match v {
                        ExoValue::String(s) => Some(s.as_ref()),
                        _ => None,
                    })
                    .unwrap_or(&empty);
                ExoValue::Array(
                    s.split(sep)
                        .map(|p| ExoValue::String(Cow::Owned(p.to_string())))
                        .collect(),
                )
            }
            "contains" => {
                let sub = args
                    .first()
                    .and_then(|v| match v {
                        ExoValue::String(s) => Some(s.as_ref()),
                        _ => None,
                    })
                    .unwrap_or("");
                ExoValue::Bool(s.contains(sub))
            }
            "starts_with" => {
                let sub = args
                    .first()
                    .and_then(|v| match v {
                        ExoValue::String(s) => Some(s.as_ref()),
                        _ => None,
                    })
                    .unwrap_or("");
                ExoValue::Bool(s.starts_with(sub))
            }
            "ends_with" => {
                let sub = args
                    .first()
                    .and_then(|v| match v {
                        ExoValue::String(s) => Some(s.as_ref()),
                        _ => None,
                    })
                    .unwrap_or("");
                ExoValue::Bool(s.ends_with(sub))
            }
            "replace" => {
                let from = args
                    .first()
                    .and_then(|v| match v {
                        ExoValue::String(s) => Some(s.as_ref().to_string()),
                        _ => None,
                    })
                    .unwrap_or_default();
                let to = args
                    .get(1)
                    .and_then(|v| match v {
                        ExoValue::String(s) => Some(s.as_ref().to_string()),
                        _ => None,
                    })
                    .unwrap_or_default();
                ExoValue::String(Cow::Owned(s.replace(&from, &to)))
            }
            "repeat" => {
                let n = args
                    .first()
                    .and_then(|v| match v {
                        ExoValue::Int(n) => Some(*n as usize),
                        _ => None,
                    })
                    .unwrap_or(1);
                let n = n.min(10000); // 安全制限
                ExoValue::String(Cow::Owned(s.repeat(n)))
            }
            "substring" | "slice" => {
                let start = args
                    .first()
                    .and_then(|v| match v {
                        ExoValue::Int(n) => Some(*n as usize),
                        _ => None,
                    })
                    .unwrap_or(0);
                let end = args
                    .get(1)
                    .and_then(|v| match v {
                        ExoValue::Int(n) => Some(*n as usize),
                        _ => None,
                    })
                    .unwrap_or(s.len());
                let chars: Vec<char> = s.chars().collect();
                let start = start.min(chars.len());
                let end = end.min(chars.len());
                let sub: String = chars[start..end].iter().collect();
                ExoValue::String(Cow::Owned(sub))
            }
            "pad_left" | "lpad" => {
                let width = args
                    .first()
                    .and_then(|v| match v {
                        ExoValue::Int(n) => Some(*n as usize),
                        _ => None,
                    })
                    .unwrap_or(0);
                let pad_char = args
                    .get(1)
                    .and_then(|v| match v {
                        ExoValue::String(s) => s.chars().next(),
                        _ => None,
                    })
                    .unwrap_or(' ');
                let current_len = s.chars().count();
                if current_len >= width {
                    ExoValue::String(Cow::Owned(s))
                } else {
                    let padding: String = core::iter::repeat(pad_char)
                        .take(width - current_len)
                        .collect();
                    ExoValue::String(Cow::Owned(alloc::format!("{}{}", padding, s)))
                }
            }
            "pad_right" | "rpad" => {
                let width = args
                    .first()
                    .and_then(|v| match v {
                        ExoValue::Int(n) => Some(*n as usize),
                        _ => None,
                    })
                    .unwrap_or(0);
                let pad_char = args
                    .get(1)
                    .and_then(|v| match v {
                        ExoValue::String(s) => s.chars().next(),
                        _ => None,
                    })
                    .unwrap_or(' ');
                let current_len = s.chars().count();
                if current_len >= width {
                    ExoValue::String(Cow::Owned(s))
                } else {
                    let padding: String = core::iter::repeat(pad_char)
                        .take(width - current_len)
                        .collect();
                    ExoValue::String(Cow::Owned(alloc::format!("{}{}", s, padding)))
                }
            }
            "find" | "index_of" => {
                let sub = args
                    .first()
                    .and_then(|v| match v {
                        ExoValue::String(s) => Some(s.as_ref().to_string()),
                        _ => None,
                    })
                    .unwrap_or_default();
                ExoValue::Int(Self::string_find_char_index(&s, &sub))
            }
            "count" => {
                let sub = args
                    .first()
                    .and_then(|v| match v {
                        ExoValue::String(s) => Some(s.as_ref().to_string()),
                        _ => None,
                    })
                    .unwrap_or_default();
                ExoValue::Int(s.matches(&sub).count() as i64)
            }
            "to_int" | "parse_int" => match s.trim().parse::<i64>() {
                Ok(n) => ExoValue::Int(n),
                Err(_) => ExoValue::Error(alloc::format!("Cannot parse '{}' as integer", s)),
            },
            "to_float" | "parse_float" => match s.trim().parse::<f64>() {
                Ok(f) => ExoValue::Float(f),
                Err(_) => ExoValue::Error(alloc::format!("Cannot parse '{}' as float", s)),
            },
            _ => ExoValue::Error(alloc::format!(
                "String method '{}' not found\nValid: len, trim, upper, lower, reverse, lines, chars, bytes, split, contains, starts_with, ends_with, replace, repeat, substring, pad_left, pad_right, find, count, to_int, to_float, is_empty, char_count",
                method
            )),
        }
    }

    /// 配列のフィールドを抽出
    pub(super) fn map_array(
        &self,
        list: Vec<ExoValue<'static>>,
        field_or_closure: &str,
    ) -> ExoValue<'static> {
        let field_or_closure = field_or_closure.trim();

        if field_or_closure.starts_with('|')
            && let Some(field) = self.parse_map_closure(field_or_closure)
        {
            return self.map_array_simple(list, &field);
        }

        self.map_array_simple(list, field_or_closure)
    }

    /// mapクロージャをパース
    pub(super) fn parse_map_closure(&self, input: &str) -> Option<String> {
        let input = input.trim();

        if !input.starts_with('|') {
            return None;
        }

        let rest = &input[1..];
        let pipe_end = rest.find('|')?;
        let param = rest[..pipe_end].trim();
        let body = rest[pipe_end + 1..].trim();

        let prefix = format!("{}.", param);
        if body.starts_with(&prefix) {
            Some(body[prefix.len()..].trim().to_string())
        } else {
            Some(body.to_string())
        }
    }

    /// シンプルなフィールド抽出
    pub(super) fn map_array_simple(
        &self,
        list: Vec<ExoValue<'static>>,
        field: &str,
    ) -> ExoValue<'static> {
        let mapped: Vec<ExoValue<'static>> = list
            .into_iter()
            .map(|item| match item {
                ExoValue::FileEntry(entry) => match field {
                    "name" => ExoValue::String(Cow::Owned(entry.name)),
                    "size" => ExoValue::Int(entry.size as i64),
                    "path" => ExoValue::String(Cow::Owned(entry.path)),
                    "type" => ExoValue::String(Cow::Owned(format!("{:?}", entry.file_type))),
                    "owner" => ExoValue::String(Cow::Owned(entry.owner)),
                    _ => ExoValue::Nil,
                },
                ExoValue::Domain(domain) => match field {
                    "name" => ExoValue::String(Cow::Owned(domain.name)),
                    "id" => ExoValue::Int(domain.id as i64),
                    "state" => ExoValue::String(Cow::Owned(format!("{:?}", domain.state))),
                    "tasks" => ExoValue::Int(domain.tasks as i64),
                    "memory" | "memory_kb" => ExoValue::Int(domain.memory_kb as i64),
                    "rrefs" => ExoValue::Int(domain.rrefs as i64),
                    "last_error" => domain
                        .last_error
                        .map(|e| ExoValue::String(Cow::Owned(e)))
                        .unwrap_or(ExoValue::Nil),
                    _ => ExoValue::Nil,
                },
                ExoValue::Map(map) => map.get(field).cloned().unwrap_or(ExoValue::Nil),
                _ => item,
            })
            .collect();

        ExoValue::Array(mapped)
    }

    /// 配列をソート
    pub(super) fn sort_array(
        &self,
        mut list: Vec<ExoValue<'static>>,
        field_or_closure: Option<&str>,
        desc: bool,
    ) -> ExoValue<'static> {
        if Self::sort_ordered_float_scalars(&mut list, desc) {
            return ExoValue::Array(list);
        }

        let field = match field_or_closure {
            Some(arg) => {
                let arg = arg.trim();
                if arg.starts_with('|') {
                    self.parse_map_closure(arg)
                        .unwrap_or_else(|| "name".to_string())
                } else {
                    arg.to_string()
                }
            }
            None => "name".to_string(),
        };

        list.sort_by(|a, b| {
            let order = self.compare_by_field(a, b, &field);
            if desc { order.reverse() } else { order }
        });

        ExoValue::Array(list)
    }

    /// Sort non-NaN Float scalars without changing the legacy field comparator.
    fn sort_ordered_float_scalars(list: &mut [ExoValue<'_>], desc: bool) -> bool {
        if !list
            .iter()
            .all(|value| matches!(value, ExoValue::Float(f) if !f.is_nan()))
        {
            return false;
        }

        list.sort_by(|a, b| {
            let order = match (a, b) {
                (ExoValue::Float(a), ExoValue::Float(b)) => a.partial_cmp(b),
                _ => None,
            }
            .unwrap_or(core::cmp::Ordering::Equal);
            if desc { order.reverse() } else { order }
        });
        true
    }

    /// フィールドで比較
    pub(super) fn compare_by_field(
        &self,
        a: &ExoValue<'static>,
        b: &ExoValue<'static>,
        field: &str,
    ) -> core::cmp::Ordering {
        use core::cmp::Ordering;

        let val_a = self.get_field_value(a, field);
        let val_b = self.get_field_value(b, field);

        match (&val_a, &val_b) {
            (ExoValue::String(s1), ExoValue::String(s2)) => s1.cmp(s2),
            (ExoValue::Int(i1), ExoValue::Int(i2)) => i1.cmp(i2),
            (ExoValue::Float(f1), ExoValue::Float(f2)) => {
                f1.partial_cmp(f2).unwrap_or(Ordering::Equal)
            }
            _ => Ordering::Equal,
        }
    }

    /// フィールド値を取得
    pub(super) fn get_field_value(
        &self,
        value: &ExoValue<'static>,
        field: &str,
    ) -> ExoValue<'static> {
        match value {
            ExoValue::FileEntry(entry) => match field {
                "name" => ExoValue::String(Cow::Owned(entry.name.clone())),
                "size" => ExoValue::Int(entry.size as i64),
                "path" => ExoValue::String(Cow::Owned(entry.path.clone())),
                "type" => ExoValue::String(Cow::Owned(format!("{:?}", entry.file_type))),
                "owner" => ExoValue::String(Cow::Owned(entry.owner.clone())),
                _ => ExoValue::Nil,
            },
            ExoValue::Domain(domain) => match field {
                "name" => ExoValue::String(Cow::Owned(domain.name.clone())),
                "id" => ExoValue::Int(domain.id as i64),
                "state" => ExoValue::String(Cow::Owned(format!("{:?}", domain.state))),
                "tasks" => ExoValue::Int(domain.tasks as i64),
                "memory" | "memory_kb" => ExoValue::Int(domain.memory_kb as i64),
                "rrefs" => ExoValue::Int(domain.rrefs as i64),
                "last_error" => domain
                    .last_error
                    .as_ref()
                    .map(|e| ExoValue::String(Cow::Owned(e.clone())))
                    .unwrap_or(ExoValue::Nil),
                _ => ExoValue::Nil,
            },
            ExoValue::Map(map) => map.get(field).cloned().unwrap_or(ExoValue::Nil),
            ExoValue::String(s) => ExoValue::String(Cow::Owned(s.clone().into_owned())),
            ExoValue::Int(i) => ExoValue::Int(*i),
            _ => ExoValue::Nil,
        }
    }

    /// 互換性エイリアス（利便性のため）- async版
    pub(crate) async fn eval_alias(&mut self, cmd: &str) -> ExoValue<'static> {
        self.resolve_alias(cmd)
            .await
            .unwrap_or_else(ExoValue::Error)
    }

    // Only unknown or retired aliases fail resolution. A handler's error is
    // a resolved value for expressions and a runtime error for statements.
    pub(in super::super) async fn resolve_alias(
        &mut self,
        cmd: &str,
    ) -> Result<ExoValue<'static>, String> {
        let parts: Vec<&str> = cmd.split_whitespace().collect();
        if parts.is_empty() {
            return Ok(ExoValue::Nil);
        }

        Ok(match parts[0] {
            "ls" | "cat" | "mkdir" | "rm" => {
                return Err(String::from(
                    "Filesystem shell commands were removed. Use the diagnostic namespaces only.",
                ));
            }
            "cd" => self.eval_cd(&parts),
            "pwd" => ExoValue::String(Cow::Owned(self.cwd.clone())),
            "ifconfig" => NetNamespace::interfaces().await,
            "arp" => NetNamespace::arp_cache().await,
            "ping" => self.eval_ping(&parts).await,
            "netstat" => NetNamespace::netstat().await,
            "route" => {
                if parts.len() > 1 {
                    self.dispatch_namespace_command(&["net", &format!("route_{}", parts[1])], "net")
                        .await
                } else {
                    NetNamespace::routes().await
                }
            }
            "uname" => SysNamespace::info(),
            "free" => SysNamespace::memory(),
            "net" => self.dispatch_namespace_command(&parts, parts[0]).await,
            "uptime" => SysNamespace::time(),
            _ => {
                return Err(format!(
                    "Unknown: '{}'\nTry 'help' or use ExoShell syntax: sys.info(), domain.list(), net.interfaces(), etc.",
                    cmd
                ));
            }
        })
    }
}

#[cfg(test)]
mod string_index_tests {
    use super::ExoShell;

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn string_find_returns_character_indices_and_preserves_empty_or_missing_results() {
        assert_eq!(ExoShell::string_find_char_index("éb", "b"), 1);
        assert_eq!(ExoShell::string_find_char_index("é猫β", "猫β"), 1);
        assert_eq!(ExoShell::string_find_char_index("abc", "c"), 2);
        assert_eq!(ExoShell::string_find_char_index("éb", ""), 0);
        assert_eq!(ExoShell::string_find_char_index("éb", "z"), -1);
    }
}

#[cfg(test)]
mod float_sort_tests {
    use super::{ExoShell, ExoValue};

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn array_sort_orders_only_homogeneous_ordered_float_scalars() {
        use ExoValue::{Float, Int};

        let mut values = [Float(5.0), Float(-0.0), Float(1.5), Float(0.0)];
        assert!(ExoShell::sort_ordered_float_scalars(&mut values, false));
        assert_eq!(values, [Float(-0.0), Float(0.0), Float(1.5), Float(5.0)]);
        assert!(matches!(&values[0], Float(f) if f.is_sign_negative()));

        assert!(ExoShell::sort_ordered_float_scalars(&mut values, true));
        assert_eq!(values, [Float(5.0), Float(1.5), Float(-0.0), Float(0.0)]);
        assert!(matches!(&values[2], Float(f) if f.is_sign_negative()));

        let mut mixed = [Float(3.0), Int(2), Float(1.0)];
        assert!(!ExoShell::sort_ordered_float_scalars(&mut mixed, false));
        assert_eq!(mixed, [Float(3.0), Int(2), Float(1.0)]);

        let mut unordered = [Float(3.0), Float(f64::NAN), Float(1.0)];
        assert!(!ExoShell::sort_ordered_float_scalars(&mut unordered, true));
        assert_eq!(unordered[0], Float(3.0));
        assert!(matches!(&unordered[1], Float(f) if f.is_nan()));
        assert_eq!(unordered[2], Float(1.0));
    }
}
