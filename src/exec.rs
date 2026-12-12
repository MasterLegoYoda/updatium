//! Safe subprocess execution: argv templating with an injection firewall.
//!
//! Load-bearing: [`substitute`] validates every interpolated variable value
//! against a fixed safe charset BEFORE splicing it into argv. Combined with
//! direct argv execution (never a shell), this is the boundary between
//! provider-controlled data and process invocation.

use anyhow::{Context, Result, bail};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

/// Values substituted into `{name}` slots must consist solely of these
/// characters: letters, digits and `._+/=@:-`. Anything else (spaces, `;`,
/// backticks, `$`, quotes, newlines...) is rejected.
fn is_safe_value(v: &str) -> bool {
    !v.is_empty()
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+/=@:-".contains(&b))
}

/// Replace `{name}` tokens in every argv element using `vars`.
///
/// A token whose name is present in `vars` is replaced after its value passes
/// the safety charset. A token whose name is a bare lowercase identifier NOT
/// present in `vars` is an error (missing context / typo). Anything else in
/// braces (e.g. `{}` or `{not a var}`) passes through untouched.
pub fn substitute(argv: &[String], vars: &BTreeMap<&str, &str>) -> Result<Vec<String>> {
    let mut out = Vec::with_capacity(argv.len());
    for arg in argv {
        let mut res = String::with_capacity(arg.len());
        let bytes = arg.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'{' {
                if let Some(end) = arg[i + 1..].find('}') {
                    let name = &arg[i + 1..i + 1 + end];
                    if let Some(val) = vars.get(name) {
                        if !is_safe_value(val) {
                            bail!(
                                "variable '{{{name}}}' has unsafe value {val:?}: allowed \
                                 characters are [A-Za-z0-9._+/=@:-]"
                            );
                        }
                        res.push_str(val);
                        i += end + 2;
                        continue;
                    }
                    // Unknown identifier-shaped token: refuse rather than leak
                    // a literal placeholder into a command line.
                    if !name.is_empty()
                        && name
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                    {
                        bail!("unresolved placeholder '{{{name}}}' in argument {arg:?}");
                    }
                }
            }
            let ch_len = utf8_len(bytes[i]);
            res.push_str(&arg[i..i + ch_len]);
            i += ch_len;
        }
        out.push(res);
    }
    Ok(out)
}

fn utf8_len(b: u8) -> usize {
    match b {
        0x00..=0x7F => 1,
        0xC0..=0xDF => 2,
        0xE0..=0xEF => 3,
        _ => 4,
    }
}

#[derive(Debug, Clone)]
pub struct RunOut {
    /// true when the process exited with code 0
    pub status: bool,
    /// Exit code when the child exited normally; None when it was signalled.
    pub code: Option<i32>,
    /// last 200 lines of stdout (empty when capture=false)
    pub stdout_tail: String,
    /// last 200 lines of stderr (empty when capture=false)
    pub stderr_tail: String,
}

const TAIL_LINES: usize = 200;

fn tail_n(s: &str, n: usize) -> String {
    let lines: Vec<&str> = s.lines().collect();
    let start = lines.len().saturating_sub(n);
    lines[start..].join("\n")
}

/// Expand a leading `~` in each argv element (commands are exec'd without a
/// shell, so nothing else would expand it).
fn expand_argv(argv: &[String]) -> Vec<String> {
    argv.iter()
        .map(|a| {
            crate::config::expand_tilde(a)
                .to_string_lossy()
                .into_owned()
        })
        .collect()
}

async fn terminate_and_reap(child: &mut tokio::process::Child) {
    let _ = child.start_kill();
    // On failure or a stalled wait, kill-on-drop and Tokio's background
    // reaping remain best effort. Do not extend the deadline indefinitely.
    let _ = tokio::time::timeout(Duration::from_secs(1), child.wait()).await;
}

/// Execute an installed-version probe with bounded output and runtime.
///
/// Only the direct child is killed on failure or cancellation; descendants may
/// survive. The deadline also covers pipes kept open by those descendants.
pub async fn run_probe(cmd: &[String]) -> Result<String> {
    const LIMIT: usize = 64 * 1024;
    const DEADLINE: Duration = Duration::from_secs(3);

    if cmd.is_empty() {
        bail!("refusing to execute empty probe command");
    }
    let expanded = expand_argv(cmd);
    let mut command = tokio::process::Command::new(&expanded[0]);
    command
        .args(&expanded[1..])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let mut child = command
        .spawn()
        .with_context(|| format!("spawning probe {}", expanded[0]))?;

    async fn read_probe_stream<R: tokio::io::AsyncRead + Unpin>(
        mut pipe: R,
        name: &str,
    ) -> Result<Vec<u8>> {
        use tokio::io::AsyncReadExt;
        let mut output = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let n = pipe
                .read(&mut chunk)
                .await
                .with_context(|| format!("reading probe {name}"))?;
            if n == 0 {
                return Ok(output);
            }
            if n > LIMIT - output.len() {
                bail!("probe {name} exceeded the {LIMIT}-byte output limit");
            }
            output.extend_from_slice(&chunk[..n]);
        }
    }

    // Piped handles are guaranteed by the command configuration above.
    let stdout = child.stdout.take().expect("piped probe stdout");
    let stderr = child.stderr.take().expect("piped probe stderr");
    let result = tokio::time::timeout(DEADLINE, async {
        tokio::try_join!(
            async { child.wait().await.context("waiting for probe") },
            read_probe_stream(stdout, "stdout"),
            read_probe_stream(stderr, "stderr"),
        )
    })
    .await;

    let (status, stdout, stderr) = match result {
        Ok(Ok(result)) => result,
        other => {
            terminate_and_reap(&mut child).await;
            match other {
                Err(_) => bail!("probe timed out after {} seconds", DEADLINE.as_secs()),
                Ok(Err(err)) => return Err(err),
                Ok(Ok(_)) => unreachable!(),
            }
        }
    };
    if !status.success() {
        bail!(
            "probe exited with {status}; stderr: {}",
            String::from_utf8_lossy(&stderr)
        );
    }
    Ok(String::from_utf8_lossy(&stdout).into_owned())
}

/// Execute with bounded stdout/stderr capture. Each stream retains at most
/// `max_bytes` (the latest bytes), so a noisy command cannot grow memory
/// without bound. Deadline and direct-child termination semantics match
/// [`run`]. Used for optional removal hooks and plugin uninstall output.
pub async fn run_bounded(
    cmd: &[String],
    timeout: Duration,
    max_bytes: usize,
    stdin_bytes: Option<&[u8]>,
    env: &[(&str, &str)],
    proxy: Option<&str>,
) -> Result<RunOut> {
    if cmd.is_empty() {
        bail!("refusing to execute empty command");
    }
    if max_bytes == 0 {
        bail!("output limit must be greater than zero");
    }
    let expanded = expand_argv(cmd);
    let mut command = tokio::process::Command::new(&expanded[0]);
    command.args(&expanded[1..]);
    command.kill_on_drop(true);
    command.stdin(if stdin_bytes.is_some() {
        std::process::Stdio::piped()
    } else {
        std::process::Stdio::null()
    });
    command.stdout(std::process::Stdio::piped());
    command.stderr(std::process::Stdio::piped());
    for (k, v) in env {
        command.env(k, v);
    }
    configure_proxy(&mut command, proxy);

    let mut child = command
        .spawn()
        .with_context(|| format!("spawning {}", expanded[0]))?;

    async fn read_bounded<R: tokio::io::AsyncRead + Unpin>(
        mut pipe: R,
        limit: usize,
        name: &str,
    ) -> Result<Vec<u8>> {
        use tokio::io::AsyncReadExt;
        let mut tail = Vec::with_capacity(limit.min(8192));
        let mut chunk = [0u8; 8192];
        loop {
            let n = pipe
                .read(&mut chunk)
                .await
                .with_context(|| format!("reading {name}"))?;
            if n == 0 {
                return Ok(tail);
            }
            tail.extend_from_slice(&chunk[..n]);
            if tail.len() > limit {
                let excess = tail.len() - limit;
                tail.drain(..excess);
            }
        }
    }

    let stdin_data: Option<Vec<u8>> = stdin_bytes.map(|b| b.to_vec());
    let wait_fut = async {
        if let Some(data) = &stdin_data {
            if let Some(mut pipe) = child.stdin.take() {
                use tokio::io::AsyncWriteExt;
                let write_all = async move {
                    pipe.write_all(data).await?;
                    pipe.shutdown().await
                };
                let _ = write_all.await;
            }
        }
        let mut stdout_pipe = child.stdout.take().context("stdout pipe missing")?;
        let mut stderr_pipe = child.stderr.take().context("stderr pipe missing")?;
        let (r1, r2, r3) = tokio::join!(
            read_bounded(&mut stdout_pipe, max_bytes, "stdout"),
            read_bounded(&mut stderr_pipe, max_bytes, "stderr"),
            child.wait()
        );
        let stdout = r1?;
        let stderr = r2?;
        let status = r3.context("waiting for process")?;
        Ok(RunOut {
            status: status.success(),
            code: status.code(),
            stdout_tail: tail_n(&String::from_utf8_lossy(&stdout), TAIL_LINES),
            stderr_tail: tail_n(&String::from_utf8_lossy(&stderr), TAIL_LINES),
        })
    };

    match tokio::time::timeout(timeout, wait_fut).await {
        Ok(res) => res,
        Err(_) => {
            terminate_and_reap(&mut child).await;
            bail!(
                "command timed out after {:?} and termination was requested: {}",
                timeout,
                expanded.join(" ")
            )
        }
    }
}

/// Execute `cmd` directly (argv vector, NEVER through a shell).
///
/// With `capture`, stdout/stderr are collected (tails kept, capped at 200
/// lines); otherwise they inherit this process's streams and tails stay empty.
/// The direct child is killed if it exceeds `timeout` or the future is dropped.
/// This does not terminate descendants or protect against the parent being killed.
pub async fn run(
    cmd: &[String],
    cwd: Option<&Path>,
    timeout: Duration,
    capture: bool,
) -> Result<RunOut> {
    run_impl(cmd, cwd, timeout, capture, None, &[], Some(TAIL_LINES)).await
}

/// Like [`run`] with capture, but retains the FULL stdout/stderr (no tail cap).
/// For commands whose meaningful output exceeds the 200-line tail, e.g.
/// `flatpak remote-ls` listing an entire remote.
pub async fn run_full(cmd: &[String], cwd: Option<&Path>, timeout: Duration) -> Result<RunOut> {
    run_impl(cmd, cwd, timeout, true, None, &[], None).await
}

/// Like [`run`] but pipes `stdin_bytes` to the child when provided and
/// overlays `env` (config-owned key/value pairs) on the inherited environment.
pub async fn run_with_stdin(
    cmd: &[String],
    cwd: Option<&Path>,
    timeout: Duration,
    capture: bool,
    stdin_bytes: Option<&[u8]>,
    env: &[(&str, &str)],
) -> Result<RunOut> {
    let env_pairs: Vec<(String, String)> = env
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    run_impl(
        cmd,
        cwd,
        timeout,
        capture,
        stdin_bytes,
        &env_pairs,
        Some(TAIL_LINES),
    )
    .await
}

/// Like [`run`] but overlays `env` on top of inherited environment variables.
/// Keys/values must already be safe (config-owned); nothing here shells out.
pub async fn run_env(
    cmd: &[String],
    cwd: Option<&Path>,
    timeout: Duration,
    env: &std::collections::BTreeMap<String, String>,
    capture: bool,
) -> Result<RunOut> {
    let env_pairs: Vec<(String, String)> =
        env.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    run_impl(
        cmd,
        cwd,
        timeout,
        capture,
        None,
        &env_pairs,
        Some(TAIL_LINES),
    )
    .await
}

/// Execute with an explicit proxy, overriding inherited proxy and bypass settings.
pub async fn run_proxy(
    cmd: &[String],
    cwd: Option<&Path>,
    timeout: Duration,
    capture: bool,
    proxy: Option<&str>,
) -> Result<RunOut> {
    run_impl_proxy(
        cmd,
        cwd,
        timeout,
        capture,
        None,
        &[],
        Some(TAIL_LINES),
        proxy,
    )
    .await
}

/// Like [`run_proxy`], retaining complete stdout and stderr.
pub async fn run_full_proxy(
    cmd: &[String],
    cwd: Option<&Path>,
    timeout: Duration,
    proxy: Option<&str>,
) -> Result<RunOut> {
    run_impl_proxy(cmd, cwd, timeout, true, None, &[], None, proxy).await
}

/// Like [`run_with_stdin`], with an explicit proxy taking precedence over `env`.
pub async fn run_with_stdin_proxy(
    cmd: &[String],
    cwd: Option<&Path>,
    timeout: Duration,
    capture: bool,
    stdin_bytes: Option<&[u8]>,
    env: &[(&str, &str)],
    proxy: Option<&str>,
) -> Result<RunOut> {
    let env_pairs: Vec<(String, String)> = env
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    run_impl_proxy(
        cmd,
        cwd,
        timeout,
        capture,
        stdin_bytes,
        &env_pairs,
        Some(TAIL_LINES),
        proxy,
    )
    .await
}

/// Like [`run_env`], with an explicit proxy taking precedence over `env`.
pub async fn run_env_proxy(
    cmd: &[String],
    cwd: Option<&Path>,
    timeout: Duration,
    env: &std::collections::BTreeMap<String, String>,
    capture: bool,
    proxy: Option<&str>,
) -> Result<RunOut> {
    let env_pairs: Vec<(String, String)> =
        env.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    run_impl_proxy(
        cmd,
        cwd,
        timeout,
        capture,
        None,
        &env_pairs,
        Some(TAIL_LINES),
        proxy,
    )
    .await
}

/// Apply a configured proxy to a subprocess without modifying the parent environment.
pub fn configure_proxy(command: &mut tokio::process::Command, proxy: Option<&str>) {
    if let Some(proxy) = proxy {
        for key in [
            "http_proxy",
            "https_proxy",
            "all_proxy",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
        ] {
            command.env(key, proxy);
        }
        command.env_remove("no_proxy");
        command.env_remove("NO_PROXY");
    }
}

async fn run_impl(
    cmd: &[String],
    cwd: Option<&Path>,
    timeout: Duration,
    capture: bool,
    stdin_bytes: Option<&[u8]>,
    env: &[(String, String)],
    tail_lines: Option<usize>,
) -> Result<RunOut> {
    run_impl_proxy(
        cmd,
        cwd,
        timeout,
        capture,
        stdin_bytes,
        env,
        tail_lines,
        None,
    )
    .await
}

async fn run_impl_proxy(
    cmd: &[String],
    cwd: Option<&Path>,
    timeout: Duration,
    capture: bool,
    stdin_bytes: Option<&[u8]>,
    env: &[(String, String)],
    tail_lines: Option<usize>,
    proxy: Option<&str>,
) -> Result<RunOut> {
    if cmd.is_empty() {
        bail!("refusing to execute empty command");
    }
    let expanded = expand_argv(cmd);
    let mut command = tokio::process::Command::new(&expanded[0]);
    command.args(&expanded[1..]);
    command.kill_on_drop(true);
    if stdin_bytes.is_some() {
        command.stdin(std::process::Stdio::piped());
    } else {
        command.stdin(std::process::Stdio::null());
    }
    if capture {
        command.stdout(std::process::Stdio::piped());
        command.stderr(std::process::Stdio::piped());
    } else {
        command.stdout(std::process::Stdio::inherit());
        command.stderr(std::process::Stdio::inherit());
    }
    if let Some(dir) = cwd {
        command.current_dir(dir);
    }
    for (k, v) in env {
        command.env(k, v);
    }
    configure_proxy(&mut command, proxy);

    let mut child = command
        .spawn()
        .with_context(|| format!("spawning {}", expanded[0]))?;

    // Borrow-based wait future so `child` stays available for start_kill()
    // on the timeout path. Captured pipes are drained concurrently with wait().
    use tokio::io::AsyncReadExt;
    let stdin_data: Option<Vec<u8>> = stdin_bytes.map(|b| b.to_vec());
    let wait_fut = async {
        if let Some(data) = &stdin_data {
            // Write stdin fully, then close so the child sees EOF.
            if let Some(mut pipe) = child.stdin.take() {
                use tokio::io::AsyncWriteExt;
                let write_all = async move {
                    pipe.write_all(data).await?;
                    pipe.shutdown().await
                };
                tokio::pin!(write_all);
                let _ = write_all.await;
            }
        }
        if capture {
            let mut stdout_pipe = child.stdout.take().context("stdout pipe missing")?;
            let mut stderr_pipe = child.stderr.take().context("stderr pipe missing")?;
            let mut so = String::new();
            let mut se = String::new();
            let (r1, r2, r3) = tokio::join!(
                stdout_pipe.read_to_string(&mut so),
                stderr_pipe.read_to_string(&mut se),
                child.wait()
            );
            r1.context("reading stdout")?;
            r2.context("reading stderr")?;
            let status = r3.context("waiting for process")?;
            let stdout_tail = match tail_lines {
                Some(n) => tail_n(&so, n),
                None => so,
            };
            let stderr_tail = match tail_lines {
                Some(n) => tail_n(&se, n),
                None => se,
            };
            Ok(RunOut {
                status: status.success(),
                code: status.code(),
                stdout_tail,
                stderr_tail,
            })
        } else {
            let status = child.wait().await.context("waiting for process")?;
            Ok(RunOut {
                status: status.success(),
                code: status.code(),
                stdout_tail: String::new(),
                stderr_tail: String::new(),
            })
        }
    };

    match tokio::time::timeout(timeout, wait_fut).await {
        Ok(res) => res,
        Err(_) => {
            terminate_and_reap(&mut child).await;
            bail!(
                "command timed out after {:?} and termination was requested: {}",
                timeout,
                expanded.join(" ")
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vars<'a>(pairs: &[(&'a str, &'a str)]) -> BTreeMap<&'a str, &'a str> {
        pairs.iter().copied().collect()
    }

    #[tokio::test]
    async fn explicit_proxy_overrides_environment_and_bypass() {
        let cmd = vec!["sh".into(), "-c".into(),
            "printf '%s\\n' \"$http_proxy\" \"$https_proxy\" \"$all_proxy\" \"$HTTP_PROXY\" \"$HTTPS_PROXY\" \"$ALL_PROXY\" \"${no_proxy-unset}\" \"${NO_PROXY-unset}\"".into()];
        let env = BTreeMap::from([
            ("http_proxy".into(), "http://old:1".into()),
            ("no_proxy".into(), "*".into()),
            ("NO_PROXY".into(), "*".into()),
        ]);
        let out = run_env_proxy(
            &cmd,
            None,
            Duration::from_secs(5),
            &env,
            true,
            Some("http://proxy:8080"),
        )
        .await
        .unwrap();
        assert!(out.status);
        assert_eq!(
            out.stdout_tail,
            "http://proxy:8080\nhttp://proxy:8080\nhttp://proxy:8080\nhttp://proxy:8080\nhttp://proxy:8080\nhttp://proxy:8080\nunset\nunset"
        );
    }

    #[tokio::test]
    async fn absent_proxy_preserves_environment_overlay() {
        let cmd = vec![
            "sh".into(),
            "-c".into(),
            "printf '%s %s' \"$http_proxy\" \"$NO_PROXY\"".into(),
        ];
        let env = BTreeMap::from([
            ("http_proxy".into(), "http://existing:1".into()),
            ("NO_PROXY".into(), "*".into()),
        ]);
        let out = run_env_proxy(&cmd, None, Duration::from_secs(5), &env, true, None)
            .await
            .unwrap();
        assert!(out.status);
        assert_eq!(out.stdout_tail, "http://existing:1 *");
    }

    #[test]
    fn substitutes_known_tokens() {
        let v = vars(&[("version", "1.2.3"), ("image", "ghcr.io/x/y")]);
        let argv = vec![
            "docker".to_string(),
            "pull".to_string(),
            "{image}:{version}".to_string(),
        ];
        assert_eq!(
            substitute(&argv, &v).unwrap(),
            vec!["docker", "pull", "ghcr.io/x/y:1.2.3"]
        );
    }

    #[test]
    fn rejects_unsafe_values() {
        for bad in [
            "1.0; rm -rf /",
            "`id`",
            "$(id)",
            "a b",
            "line\nbreak",
            "quote\"d",
            "single'q",
            "$PATH",
            "&bg",
            "|pipe",
            ">out",
            "<in",
        ] {
            let v = vars(&[("version", bad)]);
            let argv = vec!["echo".to_string(), "{version}".to_string()];
            assert!(substitute(&argv, &v).is_err(), "must reject {bad:?}");
        }
    }

    #[test]
    fn rejects_unknown_identifier_placeholder() {
        let argv = vec![
            "nvm".to_string(),
            "install".to_string(),
            "{verion}".to_string(),
        ];
        assert!(substitute(&argv, &BTreeMap::new()).is_err());
        // Non-identifier brace content passes through untouched.
        let argv2 = vec!["printf".to_string(), "{} done".to_string()];
        assert_eq!(
            substitute(&argv2, &BTreeMap::new()).unwrap(),
            vec!["printf", "{} done"]
        );
    }

    #[test]
    fn accepts_full_charset_values() {
        let v = vars(&[("v", "A-Z_a-z0-9.+/@:=-")]);
        let argv = vec!["x{v}y".to_string()];
        assert_eq!(substitute(&argv, &v).unwrap(), vec!["xA-Z_a-z0-9.+/@:=-y"]);
    }

    #[tokio::test]
    async fn run_captures_tails() {
        let cmd = vec![
            "bash".to_string(),
            "-c".to_string(),
            "echo out1; echo out2; echo err1 >&2".to_string(),
        ];
        let o = run(&cmd, None, Duration::from_secs(10), true)
            .await
            .unwrap();
        assert!(o.status);
        assert_eq!(o.stdout_tail, "out1\nout2");
        assert_eq!(o.stderr_tail, "err1");
    }

    #[tokio::test]
    async fn run_full_keeps_all_lines_beyond_tail_cap() {
        let cmd = vec![
            "bash".to_string(),
            "-c".to_string(),
            "seq 1 500".to_string(),
        ];
        let o = run_full(&cmd, None, Duration::from_secs(10)).await.unwrap();
        assert!(o.status);
        assert_eq!(o.stdout_tail.lines().count(), 500);
        assert_eq!(o.stdout_tail.lines().next(), Some("1"));
        assert_eq!(o.stdout_tail.lines().last(), Some("500"));
    }

    #[tokio::test]
    async fn run_enforces_timeout() {
        let cmd = vec!["sleep".to_string(), "5".to_string()];
        let started = std::time::Instant::now();
        let res = run(&cmd, None, Duration::from_millis(100), false).await;
        assert!(res.is_err(), "sleep 5 must hit the 100ms timeout");
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[tokio::test]
    async fn cancelling_run_kills_direct_child() {
        let dir = tempfile::tempdir().unwrap();
        let ready = dir.path().join("ready");
        let side_effect = dir.path().join("side_effect");
        let cmd = vec![
            "sh".to_string(),
            "-c".to_string(),
            "printf ready > ready; while [ ! -e release ]; do sleep 0.05; done; printf executed > side_effect".to_string(),
        ];
        let cwd = dir.path().to_owned();
        let task =
            tokio::spawn(
                async move { run(&cmd, Some(&cwd), Duration::from_secs(10), false).await },
            );

        tokio::time::timeout(Duration::from_secs(5), async {
            while !ready.exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("child did not signal readiness");
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        std::fs::write(dir.path().join("release"), b"go").unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(
            !side_effect.exists(),
            "cancelled child executed its delayed side effect"
        );
    }

    #[tokio::test]
    async fn run_bounded_caps_capture_and_reports_exit_code() {
        let cmd = vec![
            "bash".to_string(),
            "-c".to_string(),
            "head -c 200000 /dev/zero | tr '\\0' a; echo; echo err >&2; exit 3".to_string(),
        ];
        let out = run_bounded(&cmd, Duration::from_secs(10), 1024, None, &[], None)
            .await
            .unwrap();
        assert!(!out.status);
        assert_eq!(out.code, Some(3));
        assert!(out.stdout_tail.len() <= 1024, "{}", out.stdout_tail.len());
        assert_eq!(out.stderr_tail, "err");
    }

    #[tokio::test]
    async fn run_reports_failure_status() {
        let cmd = vec!["false".to_string()];
        let o = run(&cmd, None, Duration::from_secs(5), true).await.unwrap();
        assert!(!o.status);
    }

    #[tokio::test]
    async fn run_expands_tilde_in_args() {
        let home = std::env::var("HOME").unwrap_or_default();
        if home.is_empty() {
            return;
        }
        let cmd = vec!["echo".to_string(), "~/x".to_string()];
        let o = run(&cmd, None, Duration::from_secs(5), true).await.unwrap();
        assert_eq!(o.stdout_tail, format!("{home}/x"));
    }
}
