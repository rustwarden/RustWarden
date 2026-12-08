//! Starting helper programs with piped output.
#![allow(dead_code)] // Mirrors the Windows module's API; not every item has a Linux caller.

use std::fs::File;
use std::io;
use std::os::fd::OwnedFd;
use std::process::{Command, ExitStatus, Output, Stdio};

#[derive(Clone, Copy, Debug, Default)]
pub struct Pipes {
    pub stdin: bool,
    pub stdout: bool,
    pub stderr: bool,
}

impl Pipes {
    pub const NONE: Pipes = Pipes { stdin: false, stdout: false, stderr: false };
    pub const OUT: Pipes = Pipes { stdin: false, stdout: true, stderr: true };
    pub const ALL: Pipes = Pipes { stdin: true, stdout: true, stderr: true };
}

/// A running helper. The pipe ends are plain files so callers read and write them like on Windows.
pub struct Child {
    pub stdin: Option<File>,
    pub stdout: Option<File>,
    pub stderr: Option<File>,
    #[cfg_attr(not(test), allow(dead_code))]
    pub limited: bool,
    inner: std::process::Child,
}

impl Child {
    pub fn id(&self) -> u32 {
        self.inner.id()
    }

    pub fn kill(&mut self) -> io::Result<()> {
        self.inner.kill()
    }

    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.inner.try_wait()
    }

    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        self.stdin = None;
        self.inner.wait()
    }

    pub fn wait_with_output(mut self) -> io::Result<Output> {
        use std::io::Read;
        self.stdin = None;
        let (mut out, mut err) = (Vec::new(), Vec::new());
        if let Some(f) = self.stdout.as_mut() {
            let _ = f.read_to_end(&mut out);
        }
        if let Some(f) = self.stderr.as_mut() {
            let _ = f.read_to_end(&mut err);
        }
        let status = self.inner.wait()?;
        Ok(Output { status, stdout: out, stderr: err })
    }
}

fn file(fd: impl Into<OwnedFd>) -> File {
    File::from(fd.into())
}

/// Starts `cmd` with the chosen pipes. `window` is Windows-only.
pub fn spawn(cmd: &Command, pipes: Pipes, _window: bool) -> io::Result<Child> {
    let mut c = Command::new(cmd.get_program());
    c.args(cmd.get_args());
    if let Some(d) = cmd.get_current_dir() {
        c.current_dir(d);
    }
    for (k, v) in cmd.get_envs() {
        match v {
            Some(v) => c.env(k, v),
            None => c.env_remove(k),
        };
    }
    let p = |on: bool| if on { Stdio::piped() } else { Stdio::null() };
    c.stdin(p(pipes.stdin)).stdout(p(pipes.stdout)).stderr(p(pipes.stderr));
    let mut inner = c.spawn()?;
    Ok(Child { stdin: inner.stdin.take().map(file), stdout: inner.stdout.take().map(file), stderr: inner.stderr.take().map(file), limited: false, inner })
}
