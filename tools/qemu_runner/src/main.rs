use std::io::{self, BufRead, Write};

use qemu_runner::{RunConfig, run_fullboot};

fn main() {
    let mut args = std::env::args(); // nosemgrep: codacy.tools-configs.rust.lang.security.args.args
    let _bin = args.next();
    let profile = match args.next() {
        Some(v) => v,
        None => {
            eprintln!("usage: qemu-runner <profile> [case-id] | --benchmark-session");
            std::process::exit(2);
        }
    };

    if profile == "--benchmark-session" {
        if let Err(error) = benchmark_session() {
            eprintln!("{error}");
            std::process::exit(1);
        }
        return;
    }

    let mut config = RunConfig::for_profile(profile);
    config.case_filter = args.next();

    if let Ok(v) = std::env::var("QEMU_TEST_TIMEOUT_SECS")
        && let Ok(parsed) = v.parse::<u64>()
    {
        config.timeout_secs = parsed;
    }
    if let Ok(v) = std::env::var("QEMU_TEST_SMP")
        && let Ok(parsed) = v.parse::<u16>()
    {
        config.smp = parsed;
    }
    if let Ok(v) = std::env::var("QEMU_TEST_MAX_CPUS")
        && let Ok(parsed) = v.parse::<u16>()
    {
        config.max_cpus = parsed;
    }

    if !run_case(&config) {
        std::process::exit(1);
    }
}

fn run_case(config: &RunConfig) -> bool {
    match run_fullboot(config) {
        Ok(report) => {
            eprintln!(
                "full-boot profile '{}' passed in {:?} (log: {})",
                report.profile,
                report.duration,
                report.log_path.display()
            );
            true
        }
        Err(err) => {
            eprintln!("{err}");
            false
        }
    }
}

// Keep host build artifacts ready between requests. run_fullboot still
// prepares the guest image, firmware variables, and disks for each trial.
fn benchmark_session() -> io::Result<()> {
    let mut output = io::stdout();
    writeln!(output, "[benchmark-session] ready")?;
    output.flush()?;
    for request in io::stdin().lock().lines() {
        let request = request?;
        let config = benchmark_config(&request)?;
        let status = if run_case(&config) {
            "passed"
        } else {
            "failed"
        };
        writeln!(output, "[benchmark-session] {status}")?;
        output.flush()?;
    }
    Ok(())
}

fn benchmark_config(request: &str) -> io::Result<RunConfig> {
    let fields: Vec<_> = request.split('\t').collect();
    if let [profile, case, smp, timeout] = fields.as_slice()
        && !profile.is_empty()
        && !case.is_empty()
        && let Ok(smp) = smp.parse::<u16>()
        && let Ok(timeout_secs) = timeout.parse::<u64>()
        && smp != 0
        && timeout_secs != 0
    {
        let mut config = RunConfig::for_profile(*profile);
        config.case_filter = Some((*case).into());
        config.smp = smp;
        config.max_cpus = smp;
        config.timeout_secs = timeout_secs;
        return Ok(config);
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        "expected benchmark profile, case, vCPU count, and timeout",
    ))
}

#[cfg(test)]
mod tests {
    use super::benchmark_config;

    #[test]
    fn benchmark_request_configures_the_same_vcpu_limit_and_filter() {
        let config = benchmark_config("scheduler\tscheduler.performance\t4\t240").unwrap();
        assert_eq!(config.profile, "scheduler");
        assert_eq!(config.case_filter.as_deref(), Some("scheduler.performance"));
        assert_eq!(
            (config.smp, config.max_cpus, config.timeout_secs),
            (4, 4, 240)
        );
        assert!(benchmark_config("scheduler\tscheduler.performance\t0\t240").is_err());
    }
}
