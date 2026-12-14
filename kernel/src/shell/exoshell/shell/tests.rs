use super::*;
use crate::security::CapabilitySet;
use crate::security::capability::{CAP_NET_ADMIN, CAP_SYS_ADMIN, CAP_SYS_BOOT, CAP_SYS_PTRACE};
use crate::shell::exoshell::parser::expr_parser::parse_expression;
fn complete_immediately<F: core::future::Future>(future: F) -> F::Output {
    let mut future = core::pin::pin!(future);
    let mut context = core::task::Context::from_waker(core::task::Waker::noop());
    match future.as_mut().poll(&mut context) {
        core::task::Poll::Ready(value) => value,
        core::task::Poll::Pending => {
            panic!("pure evaluation unexpectedly awaited an external event")
        }
    }
}

// These finite scripts only suspend at their explicitly self-woken loop yields.
// A pending external event or a script exceeding the fixture budget is a failure.
fn complete_self_woken<F: core::future::Future>(future: F) -> F::Output {
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicBool, Ordering};
    struct Notification(AtomicBool);
    impl alloc::task::Wake for Notification {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Release);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.store(true, Ordering::Release);
        }
    }
    let notification = Arc::new(Notification(AtomicBool::new(false)));
    let waker = core::task::Waker::from(notification.clone());
    let mut context = core::task::Context::from_waker(&waker);
    let mut future = core::pin::pin!(future);
    for _ in 0..8 {
        match future.as_mut().poll(&mut context) {
            core::task::Poll::Ready(value) => return value,
            core::task::Poll::Pending => assert!(
                notification.0.swap(false, Ordering::AcqRel),
                "script awaited an external event instead of yielding"
            ),
        }
    }
    panic!("finite script exceeded its poll budget")
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn test_block_scoping() {
    let mut shell = ExoShell::with_capabilities(CapabilitySet::full());
    let expr = parse_expression("{ let x = 5; x }").unwrap();
    let val = complete_immediately(shell.evaluate_expr(&expr));
    assert_eq!(val, ExoValue::Int(5));
    // x should not be visible after block
    assert!(shell.env.get("x").is_none());
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn test_if_expression_evaluation() {
    let mut shell = ExoShell::new();
    let expr = parse_expression("if true { 1 } else { 2 }").unwrap();
    let val = complete_immediately(shell.evaluate_expr(&expr));
    assert_eq!(val, ExoValue::Int(1));
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn test_for_expression_evaluation() {
    let mut shell = ExoShell::new();
    let expr = parse_expression("for i in [1,2,3] { i }").unwrap();
    let val = complete_self_woken(shell.evaluate_expr(&expr));
    assert_eq!(val, ExoValue::Int(3));
    assert!(shell.env.get("i").is_none());
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn test_else_if_chain() {
    let mut shell = ExoShell::new();
    let expr = parse_expression("if false { 1 } else if true { 2 } else { 3 }").unwrap();
    let val = complete_immediately(shell.evaluate_expr(&expr));
    assert_eq!(val, ExoValue::Int(2));
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn test_break_in_loop() {
    let mut shell = ExoShell::new();
    let val = complete_self_woken(shell.eval("for i in [1,2,3] { if i == 2 { break } i }"));
    assert_eq!(val, ExoValue::Int(1));
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn test_continue_in_loop() {
    let mut shell = ExoShell::new();
    let val = complete_self_woken(shell.eval("for i in [1,2,3] { if i == 2 { continue } i }"));
    assert_eq!(val, ExoValue::Int(3));
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn test_break_outside_loop_error() {
    let mut shell = ExoShell::new();
    let val = complete_immediately(shell.eval("break"));
    assert!(matches!(val, ExoValue::Error(_)));
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn test_cell_list_namespace_call_returns_array() {
    let mut shell = ExoShell::with_capabilities(CapabilitySet::full());
    let val = complete_immediately(shell.eval("cell.list()"));
    assert!(matches!(val, ExoValue::Array(_)));
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn test_legacy_cell_command_syntax_is_rejected() {
    let mut shell = ExoShell::new();
    let val = complete_immediately(shell.eval("cell list"));
    match val {
        ExoValue::Error(s) => assert!(s.contains("Unknown") || s.contains("Command not found")),
        _ => panic!("expected error"),
    }
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn test_cell_inspect_artifact_missing_file_returns_error() {
    let mut shell = ExoShell::with_capabilities(CapabilitySet::full());
    let val = complete_immediately(shell.eval("cell.inspect_artifact(\"/no/such/file.cell\")"));
    assert!(matches!(val, ExoValue::Error(_)));
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn test_driver_list_requires_cap_fowner() {
    let mut shell = ExoShell::with_capabilities(CapabilitySet::empty());
    let val = complete_immediately(shell.eval("driver.list()"));
    match val {
        ExoValue::Error(s) => assert!(s.contains("CAP_FOWNER")),
        _ => panic!("expected CAP_FOWNER permission error"),
    }
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn test_sys_cells_requires_cap_sys_ptrace() {
    let mut shell = ExoShell::with_capabilities(CapabilitySet::empty());
    let val = complete_immediately(shell.eval("sys.cells()"));
    match val {
        ExoValue::Error(s) => assert!(s.contains("CAP_SYS_PTRACE")),
        _ => panic!("expected CAP_SYS_PTRACE permission error"),
    }
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn test_sys_monitor_requires_cap_sys_admin() {
    let mut shell = ExoShell::with_capabilities(CapabilitySet::empty());
    let val = complete_immediately(shell.eval("sys.monitor()"));
    match val {
        ExoValue::Error(s) => assert!(s.contains("CAP_SYS_ADMIN")),
        _ => panic!("expected CAP_SYS_ADMIN permission error"),
    }
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn test_cpu_lifecycle_operations_require_cap_sys_boot() {
    let mut shell = ExoShell::with_capabilities(CapabilitySet::empty());
    for command in ["sys.cpu_online(1)", "sys.cpu_offline(1)"] {
        match complete_immediately(shell.eval(command)) {
            ExoValue::Error(error) => assert!(error.contains("CAP_SYS_BOOT")),
            _ => panic!("expected CAP_SYS_BOOT permission error"),
        }
    }
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn test_cpu_lifecycle_capability_reaches_argument_validation() {
    let caps = CapabilitySet::with_permitted(CAP_SYS_BOOT);
    let mut shell = ExoShell::with_capabilities(caps);
    match complete_immediately(shell.eval("sys.cpu_online(256)")) {
        ExoValue::Error(error) => {
            assert!(error.contains("between 0 and 255"));
            assert!(!error.contains("CAP_SYS_BOOT"));
        }
        _ => panic!("expected CPU id validation error"),
    }
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn test_sys_thermal_requires_cap_sys_admin() {
    let mut shell = ExoShell::with_capabilities(CapabilitySet::empty());
    let val = complete_immediately(shell.eval("sys.thermal()"));
    match val {
        ExoValue::Error(s) => assert!(s.contains("CAP_SYS_ADMIN")),
        _ => panic!("expected CAP_SYS_ADMIN permission error"),
    }
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn test_sys_power_requires_cap_sys_admin() {
    let mut shell = ExoShell::with_capabilities(CapabilitySet::empty());
    let val = complete_immediately(shell.eval("sys.power()"));
    match val {
        ExoValue::Error(s) => assert!(s.contains("CAP_SYS_ADMIN")),
        _ => panic!("expected CAP_SYS_ADMIN permission error"),
    }
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn test_sys_monitor_with_cap_sys_admin_is_not_permission_denied() {
    let caps = CapabilitySet::with_permitted(CAP_SYS_ADMIN);
    let mut shell = ExoShell::with_capabilities(caps);
    let val = complete_immediately(shell.eval("sys.monitor()"));
    if let ExoValue::Error(s) = val {
        assert!(
            !s.contains("CAP_SYS_ADMIN"),
            "CAP_SYS_ADMIN should allow sys.monitor"
        );
    }
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn test_domain_list_requires_cap_sys_ptrace() {
    let mut shell = ExoShell::with_capabilities(CapabilitySet::empty());
    let val = complete_immediately(shell.eval("domain.list()"));
    match val {
        ExoValue::Error(s) => assert!(s.contains("CAP_SYS_PTRACE")),
        _ => panic!("expected CAP_SYS_PTRACE permission error"),
    }
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn test_domain_info_allows_self_without_cap_sys_ptrace() {
    crate::domain::init().expect("kernel domain admission");
    let mut shell = ExoShell::with_capabilities(CapabilitySet::empty());
    let self_id = crate::shell::runtime::current_domain_id();
    let cmd = alloc::format!("domain.info({})", self_id);
    let val = complete_immediately(shell.eval(&cmd));

    match val {
        ExoValue::Domain(info) => assert_eq!(info.id, self_id),
        ExoValue::Error(s) => panic!("expected self domain info, got error: {}", s),
        _ => panic!("expected domain info for self"),
    }
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn test_domain_info_other_requires_cap_sys_ptrace() {
    let mut shell = ExoShell::with_capabilities(CapabilitySet::empty());
    let self_id = crate::shell::runtime::current_domain_id();
    let other_id = if self_id == 0 { 1 } else { 0 };
    let cmd = alloc::format!("domain.info({})", other_id);
    let val = complete_immediately(shell.eval(&cmd));

    match val {
        ExoValue::Error(s) => assert!(s.contains("CAP_SYS_PTRACE")),
        _ => panic!("expected CAP_SYS_PTRACE permission error for other domain"),
    }
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn test_domain_observe_with_cap_sys_ptrace() {
    let caps = CapabilitySet::with_permitted(CAP_SYS_PTRACE);
    let mut shell = ExoShell::with_capabilities(caps);

    let list_val = complete_immediately(shell.eval("domain.list()"));
    assert!(matches!(list_val, ExoValue::Array(_)));

    let self_id = crate::shell::runtime::current_domain_id();
    let other_id = if self_id == 0 { 1 } else { 0 };
    let cmd = alloc::format!("domain.info({})", other_id);
    let info_val = complete_immediately(shell.eval(&cmd));

    if let ExoValue::Error(s) = info_val {
        assert!(
            !s.contains("CAP_SYS_PTRACE"),
            "CAP_SYS_PTRACE should allow observing other domains"
        );
    }
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn test_net_interfaces_requires_cap_net_admin() {
    let mut shell = ExoShell::with_capabilities(CapabilitySet::empty());
    let val = complete_immediately(shell.eval("net.interfaces()"));
    match val {
        ExoValue::Error(s) => assert!(s.contains("CAP_NET_ADMIN")),
        _ => panic!("expected CAP_NET_ADMIN permission error"),
    }
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn test_net_stats_requires_cap_net_admin() {
    let mut shell = ExoShell::with_capabilities(CapabilitySet::empty());
    let val = complete_immediately(shell.eval("net.stats(0)"));
    match val {
        ExoValue::Error(s) => assert!(s.contains("CAP_NET_ADMIN")),
        _ => panic!("expected CAP_NET_ADMIN permission error"),
    }
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
#[test]
fn test_net_connection_lists_and_aliases_require_cap_net_admin() {
    let mut shell = ExoShell::with_capabilities(CapabilitySet::empty());
    for name in [
        "net.tcp()",
        "net.udp()",
        "net.netstat()",
        "net.connections()",
    ] {
        let result = complete_immediately(shell.eval(name));
        assert!(
            matches!(result, ExoValue::Error(s) if s.contains("CAP_NET_ADMIN")),
            "{name}"
        );
    }
    let alias = complete_immediately(shell.eval_alias("netstat"));
    assert!(matches!(alias, ExoValue::Error(s) if s.contains("CAP_NET_ADMIN")));
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
#[test]
fn test_net_alias_errors_are_not_unknown_commands() {
    let mut shell = ExoShell::with_capabilities(CapabilitySet::empty());
    for input in ["netstat", "{ netstat; 17 }"] {
        let result = complete_immediately(shell.eval(input));
        assert!(
            matches!(result, ExoValue::Error(s) if s.contains("CAP_NET_ADMIN")),
            "{input}"
        );
    }
    for name in ["unknown_alias", "ls"] {
        let result = complete_immediately(shell.eval(name));
        assert!(
            matches!(result, ExoValue::Error(s) if s == format!("Command not found: '{name}'"))
        );
    }
    let retired = complete_immediately(shell.eval_alias("ls"));
    assert!(
        matches!(retired, ExoValue::Error(s) if s.contains("Filesystem shell commands were removed"))
    );
    let pwd = complete_immediately(shell.eval("pwd"));
    assert!(matches!(pwd, ExoValue::String(s) if s == "/"));

    shell.env.define("netstat", ExoValue::Int(17));
    assert_eq!(
        complete_immediately(shell.eval("netstat")),
        ExoValue::Int(17)
    );
    shell.env.define("echo", ExoValue::Int(18));
    assert!(
        matches!(complete_immediately(shell.eval("echo")), ExoValue::String(s) if s.is_empty())
    );
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn test_task_stats_requires_cap_sys_admin() {
    let mut shell = ExoShell::with_capabilities(CapabilitySet::empty());
    let val = complete_immediately(shell.eval("task.stats()"));
    match val {
        ExoValue::Error(s) => assert!(s.contains("CAP_SYS_ADMIN")),
        _ => panic!("expected CAP_SYS_ADMIN permission error"),
    }
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn test_task_stats_with_cap_sys_admin_is_not_permission_denied() {
    let caps = CapabilitySet::with_permitted(CAP_SYS_ADMIN);
    let mut shell = ExoShell::with_capabilities(caps);
    let val = complete_immediately(shell.eval("task.stats()"));
    if let ExoValue::Error(s) = val {
        assert!(
            !s.contains("CAP_SYS_ADMIN"),
            "CAP_SYS_ADMIN should allow task.stats"
        );
    }
}
