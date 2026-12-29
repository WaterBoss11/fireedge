//! Windows Job Object containment: FoxEdge-owned process trees die with the launcher.
//!
//! The launcher puts ITSELF into an unnamed, non-inheritable job with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` before it starts any child. Children
//! then inherit the job with no race window (assigning after `spawn` would leave one). The launcher holds the only handle, so when it exits for
//! ANY reason (including `taskkill /F`) the OS closes the handle and terminates everything still in the job. Breakaway is not enabled, so a
//! child cannot leave; Windows 8 and later nest jobs, so Firefox's own sandbox jobs and a CI runner's job still work (verified in CI, see
//! scripts/windows_job_verify.py). On other platforms this is a no-op that says so.
#[cfg(windows)]
mod imp {
    use std::io;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    pub struct Job(HANDLE);

    // SAFETY: a job handle is a plain kernel handle; it is only closed in Drop, once.
    unsafe impl Send for Job {}

    impl Job {
        /// Create the job and move the CURRENT process into it. Errors are returned, never swallowed: the caller decides whether to refuse.
        pub fn contain_self() -> io::Result<Job> {
            // SAFETY: null security attributes (handle not inheritable) and null name (unnamed) are documented valid arguments.
            let handle = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
            if handle.is_null() {
                return Err(io::Error::last_os_error());
            }
            let job = Job(handle);
            // SAFETY: the struct is plain data for which all-zero is a valid value; we then set only LimitFlags.
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            // SAFETY: `handle` is a live job handle, and the pointer/length describe exactly the struct above, which outlives the call.
            let ok = unsafe {
                SetInformationJobObject(
                    handle,
                    JobObjectExtendedLimitInformation,
                    (&raw const info).cast(),
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: GetCurrentProcess returns a pseudo handle that is always valid; `handle` is the live job created above.
            if unsafe { AssignProcessToJobObject(handle, GetCurrentProcess()) } == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(job)
        }
    }

    impl Drop for Job {
        fn drop(&mut self) {
            // SAFETY: the handle was created by CreateJobObjectW and is closed exactly once here.
            unsafe { CloseHandle(self.0) };
        }
    }
}

#[cfg(windows)]
pub use imp::Job;

/// Non-Windows builds (deferred to v2): there is no containment. The type exists so shared code compiles; it reports failure honestly.
#[cfg(not(windows))]
pub struct Job;

#[cfg(not(windows))]
impl Job {
    pub fn contain_self() -> std::io::Result<Job> {
        Err(std::io::Error::other(
            "job objects exist on Windows only (non-Windows is deferred to v2)",
        ))
    }
}
