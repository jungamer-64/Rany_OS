use super::*;
use core::cmp::Ordering;

mod iterator_impl;
impl ExoShell {
    /// 値に対してメソッドを適用（メソッドチェーン）
    /// args は AST (未評価) のまま受け取り、メソッドに応じて評価戦略を変える
    /// 値に対してメソッドを適用（メソッドチェーン）
    /// args は AST (未評価) のまま受け取り、メソッドに応じて評価戦略を変える
    pub(super) async fn apply_method(
        &mut self,
        target: ExoValue<'static>,
        method: &str,
        args: &[Expr<'_>],
    ) -> ExoValue<'static> {
        match target {
            ExoValue::Array(list) => self.apply_array_method(list, method, args).await,
            ExoValue::Map(map) => {
                let evaluated_args = self.evaluate_args(args).await;
                self.apply_map_method(map, method, &evaluated_args)
            }
            ExoValue::Bytes(bytes) => {
                let evaluated_args = self.evaluate_args(args).await;
                self.apply_bytes_method(bytes, method, &evaluated_args)
            }
            ExoValue::String(s) => {
                let evaluated_args = self.evaluate_args(args).await;
                self.apply_string_method(s.into_owned(), method, &evaluated_args)
            }
            ExoValue::Int(n) => {
                let evaluated_args = self.evaluate_args(args).await;
                Self::apply_int_method(n, method, &evaluated_args)
            }
            ExoValue::Float(f) => {
                let evaluated_args = self.evaluate_args(args).await;
                Self::apply_float_method(f, method, &evaluated_args)
            }
            ExoValue::FileEntry(entry) => {
                let evaluated_args = self.evaluate_args(args).await;
                Self::apply_file_entry_method(entry, method, &evaluated_args)
            }
            ExoValue::Error(e) => ExoValue::Error(e), // エラーは伝播
            _ => ExoValue::Error(format!(
                "Method '{}' not supported on type {:?}",
                method, target
            )),
        }
    }

    /// 整数(Int)に対するメソッド
    pub(super) fn apply_int_method(
        n: i64,
        method: &str,
        args: &[ExoValue<'static>],
    ) -> ExoValue<'static> {
        match method {
            "abs" => ExoValue::Int(n.abs()),
            "hex" => ExoValue::String(Cow::Owned(alloc::format!("0x{:x}", n))),
            "bin" => ExoValue::String(Cow::Owned(alloc::format!("0b{:b}", n))),
            "oct" => ExoValue::String(Cow::Owned(alloc::format!("0o{:o}", n))),
            "pow" => {
                let exp = args
                    .first()
                    .and_then(|v| match v {
                        ExoValue::Int(e) if *e > i64::from(u32::MAX) => {
                            // For |base| >= 2 the result already saturates; preserve parity.
                            Some(u32::MAX - u32::from(*e % 2 == 0))
                        }
                        ExoValue::Int(e) => Some(*e as u32),
                        _ => None,
                    })
                    .unwrap_or(2);
                ExoValue::Int(n.saturating_pow(exp))
            }
            "to_float" => ExoValue::Float(n as f64),
            "to_string" => ExoValue::String(Cow::Owned(alloc::format!("{}", n))),
            "clamp" => {
                let min = args
                    .first()
                    .and_then(|v| match v {
                        ExoValue::Int(n) => Some(*n),
                        _ => None,
                    })
                    .unwrap_or(i64::MIN);
                let max = args
                    .get(1)
                    .and_then(|v| match v {
                        ExoValue::Int(n) => Some(*n),
                        _ => None,
                    })
                    .unwrap_or(i64::MAX);
                ExoValue::Int(n.clamp(min, max))
            }
            "is_positive" => ExoValue::Bool(n > 0),
            "is_negative" => ExoValue::Bool(n < 0),
            "is_zero" => ExoValue::Bool(n == 0),
            "is_even" => ExoValue::Bool(n % 2 == 0),
            "is_odd" => ExoValue::Bool(n % 2 != 0),
            _ => ExoValue::Error(alloc::format!(
                "Int does not have method '{}'\nValid: abs, hex, bin, oct, pow, to_float, to_string, clamp, is_positive, is_negative, is_zero, is_even, is_odd",
                method
            )),
        }
    }

    /// 浮動小数点(Float)に対するメソッド
    pub(super) fn apply_float_method(
        f: f64,
        method: &str,
        args: &[ExoValue<'static>],
    ) -> ExoValue<'static> {
        match method {
            "abs" => ExoValue::Float(if f < 0.0 { -f } else { f }),
            "ceil" => ExoValue::Float(if f >= 0.0 {
                (f as i64 + if f > f as i64 as f64 { 1 } else { 0 }) as f64
            } else {
                (f as i64) as f64
            }),
            "floor" => ExoValue::Float(if f >= 0.0 {
                (f as i64) as f64
            } else {
                (f as i64 - if f < f as i64 as f64 { 1 } else { 0 }) as f64
            }),
            "round" => {
                let precision = args
                    .first()
                    .and_then(|v| match v {
                        ExoValue::Int(n) => Some(*n as i32),
                        _ => None,
                    })
                    .unwrap_or(0);

                // Simple rounding without pow/libm
                if precision == 0 {
                    ExoValue::Float(if f >= 0.0 {
                        (f + 0.5) as i64 as f64
                    } else {
                        (f - 0.5) as i64 as f64
                    })
                } else {
                    // For non-zero precision, we'd need pow, but we avoid libm.
                    // Return as-is or implement simple int pow if critical.
                    ExoValue::Float(f)
                }
            }
            "sqrt" => {
                if f < 0.0 {
                    ExoValue::Error(String::from("Cannot take sqrt of negative number"))
                } else if f == 0.0 {
                    ExoValue::Float(0.0)
                } else {
                    let (mut x, mut y) = if f.is_finite() {
                        let bits = f.to_bits();
                        let biased_exponent = (bits >> 52) as i32;
                        let exponent = if biased_exponent == 0 {
                            // For a subnormal, bit 0 has weight 2^-1074.
                            63 - bits.leading_zeros() as i32 - 1074
                        } else {
                            biased_exponent - 1023
                        };
                        // The seed is at most sqrt(f) and more than half of it.
                        let seed_exponent = exponent.div_euclid(2) + 1023;
                        let seed = f64::from_bits((seed_exponent as u64) << 52);
                        (seed, f / seed)
                    } else {
                        (f, 1.0)
                    };
                    for _ in 0..10 {
                        x = (x + y) / 2.0;
                        y = f / x;
                    }
                    ExoValue::Float(x)
                }
            }
            "to_int" | "truncate" => ExoValue::Int(f as i64),
            "to_string" => ExoValue::String(Cow::Owned(alloc::format!("{}", f))),
            "is_nan" => ExoValue::Bool(f.is_nan()),
            "is_infinite" => ExoValue::Bool(f.is_infinite()),
            "is_positive" => ExoValue::Bool(f > 0.0),
            "is_negative" => ExoValue::Bool(f < 0.0),
            _ => ExoValue::Error(alloc::format!(
                "Float does not have method '{}'\nValid: abs, ceil, floor, round, sqrt, to_int, to_string, is_nan, is_infinite, is_positive, is_negative",
                method
            )),
        }
    }

    /// FileEntryに対するメソッド
    pub(super) fn apply_file_entry_method(
        entry: FileEntry,
        method: &str,
        _args: &[ExoValue<'static>],
    ) -> ExoValue<'static> {
        match method {
            "name" => ExoValue::String(Cow::Owned(entry.name)),
            "path" => ExoValue::String(Cow::Owned(entry.path)),
            "size" => ExoValue::Int(entry.size as i64),
            "type" | "file_type" => {
                ExoValue::String(Cow::Owned(alloc::format!("{:?}", entry.file_type)))
            }
            "owner" => ExoValue::String(Cow::Owned(entry.owner)),
            "inode" => ExoValue::Int(entry.inode as i64),
            "is_dir" => ExoValue::Bool(entry.file_type == FileType::Directory),
            "is_file" => ExoValue::Bool(entry.file_type == FileType::Regular),
            "is_symlink" => ExoValue::Bool(entry.file_type == FileType::Symlink),
            "to_map" => {
                let mut map = BTreeMap::new();
                map.insert(
                    String::from("name"),
                    ExoValue::String(Cow::Owned(entry.name)),
                );
                map.insert(
                    String::from("path"),
                    ExoValue::String(Cow::Owned(entry.path)),
                );
                map.insert(String::from("size"), ExoValue::Int(entry.size as i64));
                map.insert(
                    String::from("type"),
                    ExoValue::String(Cow::Owned(alloc::format!("{:?}", entry.file_type))),
                );
                map.insert(
                    String::from("owner"),
                    ExoValue::String(Cow::Owned(entry.owner)),
                );
                map.insert(String::from("inode"), ExoValue::Int(entry.inode as i64));
                ExoValue::Map(map)
            }
            _ => ExoValue::Error(alloc::format!(
                "FileEntry does not have method '{}'\nValid: name, path, size, type, owner, inode, is_dir, is_file, is_symlink, to_map",
                method
            )),
        }
    }

    /// 配列に対するメソッド
    pub(super) async fn apply_array_method(
        &mut self,
        list: Vec<ExoValue<'static>>,
        method: &str,
        args: &[Expr<'_>],
    ) -> ExoValue<'static> {
        match method {
            "len" | "count" => ExoValue::Int(list.len() as i64),
            "first" | "head" => list.into_iter().next().unwrap_or(ExoValue::Nil),
            "last" | "tail" => list.into_iter().next_back().unwrap_or(ExoValue::Nil),
            "reverse" => ExoValue::Array(list.into_iter().rev().collect()),
            "sum" | "avg" | "average" | "min" | "max" => Self::apply_array_aggregate(list, method),
            "take" | "limit" | "skip" | "offset" => {
                self.apply_array_slice(list, method, args).await
            }
            "filter" | "where" | "find" | "any" | "all" => {
                Self::apply_array_predicate(list, method, args)
            }
            "map" | "select" | "sort" | "order" | "join" | "contains" => {
                self.apply_array_transform(list, method, args).await
            }
            "flatten" => {
                let mut result = Vec::new();
                for item in list {
                    match item {
                        ExoValue::Array(inner) => result.extend(inner),
                        other => result.push(other),
                    }
                }
                ExoValue::Array(result)
            }
            "unique" | "dedup" | "distinct" => {
                let mut result = Vec::new();
                for item in list {
                    if !result.contains(&item) {
                        result.push(item);
                    }
                }
                ExoValue::Array(result)
            }
            "enumerate" => {
                let enumerated: Vec<ExoValue<'static>> = list
                    .into_iter()
                    .enumerate()
                    .map(|(i, v)| {
                        let mut map = BTreeMap::new();
                        map.insert(String::from("index"), ExoValue::Int(i as i64));
                        map.insert(String::from("value"), v);
                        ExoValue::Map(map)
                    })
                    .collect();
                ExoValue::Array(enumerated)
            }
            "zip" => {
                let args = self.evaluate_args(args).await;
                let other = match args.into_iter().next() {
                    Some(ExoValue::Array(arr)) => arr,
                    _ => return ExoValue::Error(String::from("zip requires an array argument")),
                };
                let zipped: Vec<ExoValue<'static>> = list
                    .into_iter()
                    .zip(other.into_iter())
                    .map(|(a, b)| ExoValue::Array(alloc::vec![a, b]))
                    .collect();
                ExoValue::Array(zipped)
            }
            "group_by" => {
                let args = self.evaluate_args(args).await;
                let field = Self::extract_string_arg(&args).unwrap_or_else(|| String::from("name"));
                let mut groups: BTreeMap<String, Vec<ExoValue<'static>>> = BTreeMap::new();
                for item in list {
                    let key = match self.get_field_value(&item, &field) {
                        ExoValue::String(s) => s.into_owned(),
                        ExoValue::Int(n) => alloc::format!("{}", n),
                        ExoValue::Float(f) => Self::array_group_float_key(f),
                        other => alloc::format!("{}", other),
                    };
                    groups.entry(key).or_insert_with(Vec::new).push(item);
                }
                let mut map = BTreeMap::new();
                for (k, v) in groups {
                    map.insert(k, ExoValue::Array(v));
                }
                ExoValue::Map(map)
            }
            "chunks" => {
                let args = self.evaluate_args(args).await;
                let chunk_size = args
                    .first()
                    .and_then(|v| match v {
                        ExoValue::Int(n) if *n > 0 => Some(*n as usize),
                        _ => None,
                    })
                    .unwrap_or(2);
                let mut items = list.into_iter();
                let mut chunks = Vec::with_capacity(items.len().div_ceil(chunk_size));
                while !items.as_slice().is_empty() {
                    chunks.push(ExoValue::Array(items.by_ref().take(chunk_size).collect()));
                }
                ExoValue::Array(chunks)
            }
            "reduce" | "fold" => {
                // reduce(initial, |acc, x| acc + x) — 遅延クロージャ不対応のため簡易版
                // reduce("sum") / reduce("product") / reduce("concat") の既定演算
                let args = self.evaluate_args(args).await;
                let op = Self::extract_string_arg(&args).unwrap_or_else(|| String::from("sum"));
                match op.as_str() {
                    "sum" => {
                        let sum: i64 = list
                            .iter()
                            .filter_map(|v| match v {
                                ExoValue::Int(n) => Some(*n),
                                _ => None,
                            })
                            .sum();
                        ExoValue::Int(sum)
                    }
                    "product" => {
                        let product: i64 = list
                            .iter()
                            .filter_map(|v| match v {
                                ExoValue::Int(n) => Some(*n),
                                _ => None,
                            })
                            .product();
                        ExoValue::Int(product)
                    }
                    "concat" => {
                        let parts: Vec<String> =
                            list.iter().map(|v| alloc::format!("{}", v)).collect();
                        ExoValue::String(Cow::Owned(parts.join("")))
                    }
                    _ => ExoValue::Error(alloc::format!("reduce supports: sum, product, concat")),
                }
            }
            "is_empty" => ExoValue::Bool(list.is_empty()),
            _ => ExoValue::Error(format!(
                "Array does not have method '{}'\nValid methods: len, first, last, reverse, take, skip, filter, map, sort, sum, avg, min, max, join, find, any, all, contains, flatten, unique, enumerate, zip, group_by, chunks, reduce, is_empty",
                method
            )),
        }
    }

    fn array_group_float_key(value: f64) -> String {
        // Keep the displayed key where possible without merging distinct values.
        let rounded = alloc::format!("{value:.2}");
        if !value.is_finite() || rounded.parse::<f64>().is_ok_and(|parsed| parsed == value) {
            rounded
        } else {
            alloc::format!("{value}")
        }
    }

    /// 配列の集約メソッド（sum, avg, min, max）
    pub(super) fn apply_array_aggregate(
        list: Vec<ExoValue<'static>>,
        method: &str,
    ) -> ExoValue<'static> {
        match method {
            "sum" => {
                if list.iter().any(|value| matches!(value, ExoValue::Float(_))) {
                    let sum = list
                        .iter()
                        .filter_map(|value| match value {
                            ExoValue::Int(n) => Some(*n as f64),
                            ExoValue::Float(f) => Some(*f),
                            _ => None,
                        })
                        .sum();
                    return ExoValue::Float(sum);
                }

                let sum = list
                    .iter()
                    .filter_map(|value| match value {
                        ExoValue::Int(n) => Some(*n),
                        _ => None,
                    })
                    .sum();
                ExoValue::Int(sum)
            }
            "avg" | "average" => {
                let nums: Vec<f64> = list
                    .iter()
                    .filter_map(|v| match v {
                        ExoValue::Int(n) => Some(*n as f64),
                        ExoValue::Float(f) => Some(*f),
                        _ => None,
                    })
                    .collect();
                if nums.is_empty() {
                    ExoValue::Nil
                } else {
                    ExoValue::Float(nums.iter().sum::<f64>() / nums.len() as f64)
                }
            }
            "min" => Self::array_numeric_extremum(list, Ordering::Less),
            "max" => Self::array_numeric_extremum(list, Ordering::Greater),
            _ => ExoValue::Nil,
        }
    }

    fn array_numeric_extremum(list: Vec<ExoValue<'static>>, prefer: Ordering) -> ExoValue<'static> {
        list.into_iter()
            .filter(|value| match value {
                ExoValue::Int(_) => true,
                ExoValue::Float(number) => !number.is_nan(),
                _ => false,
            })
            .reduce(|best, value| {
                let order = match (&value, &best) {
                    (ExoValue::Int(a), ExoValue::Int(b)) => Some(a.cmp(b)),
                    (ExoValue::Float(a), ExoValue::Float(b)) => a.partial_cmp(b),
                    (ExoValue::Int(a), ExoValue::Float(b)) => (*a as f64).partial_cmp(b),
                    (ExoValue::Float(a), ExoValue::Int(b)) => a.partial_cmp(&(*b as f64)),
                    _ => None,
                };
                if order == Some(prefer) { value } else { best }
            })
            .unwrap_or(ExoValue::Nil)
    }

    /// 配列のスライスメソッド（take, skip）
    pub(super) async fn apply_array_slice(
        &mut self,
        list: Vec<ExoValue<'static>>,
        method: &str,
        args: &[Expr<'_>],
    ) -> ExoValue<'static> {
        let args = self.evaluate_args(args).await;
        let n = args.first().and_then(|v| match v {
            ExoValue::Int(n) => Some(*n as usize),
            _ => None,
        });
        match method {
            "take" | "limit" => ExoValue::Array(list.into_iter().take(n.unwrap_or(10)).collect()),
            "skip" | "offset" => ExoValue::Array(list.into_iter().skip(n.unwrap_or(0)).collect()),
            _ => ExoValue::Nil,
        }
    }

    /// 配列の述語メソッド（filter, find, any, all）
    pub(super) fn apply_array_predicate(
        list: Vec<ExoValue<'static>>,
        method: &str,
        args: &[Expr<'_>],
    ) -> ExoValue<'static> {
        let condition_expr = match args.first() {
            Some(e) => e,
            None => {
                return ExoValue::Error(format!("{} requires a condition argument", method));
            }
        };
        match method {
            "filter" | "where" => {
                let filtered: Vec<_> = list
                    .into_iter()
                    .filter(|item| eval_closure_as_bool(condition_expr, item))
                    .collect();
                ExoValue::Array(filtered)
            }
            "find" => list
                .into_iter()
                .find(|item| eval_closure_as_bool(condition_expr, item))
                .unwrap_or(ExoValue::Nil),
            "any" => ExoValue::Bool(
                list.iter()
                    .any(|item| eval_closure_as_bool(condition_expr, item)),
            ),
            "all" => ExoValue::Bool(
                list.iter()
                    .all(|item| eval_closure_as_bool(condition_expr, item)),
            ),
            _ => ExoValue::Nil,
        }
    }

    /// 配列の変換メソッド（map, sort, join, contains）
    pub(super) async fn apply_array_transform(
        &mut self,
        list: Vec<ExoValue<'static>>,
        method: &str,
        args: &[Expr<'_>],
    ) -> ExoValue<'static> {
        let evaluated_args = self.evaluate_args(args).await;
        match method {
            "map" | "select" => {
                let field = Self::extract_string_arg(&evaluated_args)
                    .unwrap_or_else(|| String::from("name"));
                self.map_array(list, &field)
            }
            "sort" | "order" => {
                let field = Self::extract_string_arg(&evaluated_args);
                let desc = evaluated_args
                    .get(1)
                    .and_then(|v| match v {
                        ExoValue::String(s) => Some(s.as_ref() == "desc"),
                        _ => None,
                    })
                    .unwrap_or(false);
                self.sort_array(list, field.as_deref(), desc)
            }
            "join" => {
                let sep =
                    Self::extract_string_arg(&evaluated_args).unwrap_or_else(|| String::from(", "));
                let joined: String = list
                    .iter()
                    .map(|v| format!("{}", v))
                    .collect::<Vec<_>>()
                    .join(&sep);
                ExoValue::String(Cow::Owned(joined))
            }
            "contains" => {
                let target = evaluated_args.first();
                let found = match target {
                    Some(v) => list.iter().any(|item| item == v),
                    None => false,
                };
                ExoValue::Bool(found)
            }
            _ => ExoValue::Nil,
        }
    }
}

#[cfg(test)]
mod float_method_tests {
    use super::{ExoShell, ExoValue};

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn float_sqrt_converges_from_tiny_to_large_positive_values() {
        let min_subnormal = f64::from_bits(1);
        let min_subnormal_root = f64::from_bits((1023_u64 - 537) << 52);
        for (value, expected) in [(4.0, 2.0), (0.25, 0.5), (min_subnormal, min_subnormal_root)] {
            assert_eq!(
                ExoShell::apply_float_method(value, "sqrt", &[]),
                ExoValue::Float(expected)
            );
        }
        for (value, expected) in [(100_000_000.0, 10_000.0), (1e300, 1e150)] {
            let ExoValue::Float(actual) = ExoShell::apply_float_method(value, "sqrt", &[]) else {
                panic!("positive square root should return Float");
            };
            assert!((actual / expected - 1.0).abs() <= 1e-12);
        }
    }
}

#[cfg(test)]
mod int_method_tests {
    use super::{ExoShell, ExoValue};

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn int_pow_saturates_wide_positive_exponents_without_losing_parity() {
        let wide = i64::from(u32::MAX) + 1;
        for (base, exponent, expected) in [
            (2, wide, i64::MAX),
            (-2, wide, i64::MAX),
            (-2, wide + 1, i64::MIN),
            (0, wide, 0),
            (1, wide, 1),
            (-1, wide, 1),
            (-1, wide + 1, -1),
            (2, 3, 8),
            (-1, -1, -1),
        ] {
            assert_eq!(
                ExoShell::apply_int_method(base, "pow", &[ExoValue::Int(exponent)]),
                ExoValue::Int(expected)
            );
        }
        assert_eq!(ExoShell::apply_int_method(3, "pow", &[]), ExoValue::Int(9));
        assert_eq!(
            ExoShell::apply_int_method(3, "pow", &[ExoValue::Bool(true)]),
            ExoValue::Int(9)
        );
    }
}

#[cfg(test)]
mod array_aggregate_tests {
    use super::{ExoShell, ExoValue};

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn array_group_by_float_key_preserves_distinct_values_and_exact_legacy_keys() {
        let first = ExoShell::array_group_float_key(1.001);
        let second = ExoShell::array_group_float_key(1.002);
        assert_ne!(first, second);
        assert_eq!(first.parse::<f64>().ok(), Some(1.001));
        assert_eq!(second.parse::<f64>().ok(), Some(1.002));
        assert_eq!(ExoShell::array_group_float_key(1.5), "1.50");

        for value in [0.0, -0.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert_eq!(
                ExoShell::array_group_float_key(value),
                alloc::format!("{}", ExoValue::Float(value))
            );
        }
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn array_sum_preserves_fractional_values_and_integer_default() {
        let mixed = alloc::vec![
            ExoValue::Float(0.75),
            ExoValue::Int(2),
            ExoValue::Float(0.75),
            ExoValue::Bool(true),
        ];
        assert_eq!(
            ExoShell::apply_array_aggregate(mixed, "sum"),
            ExoValue::Float(3.5)
        );

        let integers = alloc::vec![ExoValue::Int(2), ExoValue::Int(3), ExoValue::Nil];
        assert_eq!(
            ExoShell::apply_array_aggregate(integers, "sum"),
            ExoValue::Int(5)
        );

        for values in [alloc::vec![], alloc::vec![ExoValue::Bool(true)]] {
            assert_eq!(
                ExoShell::apply_array_aggregate(values, "sum"),
                ExoValue::Int(0)
            );
        }
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn array_extrema_return_the_original_numeric_elements() {
        use ExoValue::{Bool, Float, Int, Nil};

        let large = 1_i64 << 53;
        let cases = [
            (
                alloc::vec![Float(1.5), Float(0.25)],
                Float(0.25),
                Float(1.5),
            ),
            (
                alloc::vec![Int(2), Float(f64::NAN), Bool(true), Float(0.5)],
                Float(0.5),
                Int(2),
            ),
            (alloc::vec![Float(1.0), Int(1)], Float(1.0), Float(1.0)),
            (
                alloc::vec![Int(large + 1), Int(large)],
                Int(large),
                Int(large + 1),
            ),
            (alloc::vec![Bool(false), Float(f64::NAN)], Nil, Nil),
            (alloc::vec![], Nil, Nil),
        ];
        for (values, minimum, maximum) in cases {
            assert_eq!(
                ExoShell::apply_array_aggregate(values.clone(), "min"),
                minimum
            );
            assert_eq!(ExoShell::apply_array_aggregate(values, "max"), maximum);
        }
    }
}
