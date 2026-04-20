//! Mock-response queues for `az_query` and `tf_output`.
//!
//! In test builds (`#[cfg(test)]`), tests push expected responses with
//! [`push_az`]/[`push_tf`]; the executor pops them in FIFO order via
//! [`pop_az`]/[`pop_tf`] before any real `az`/`terraform` invocation.
//! When the queue is empty, real shell-out behavior resumes — so a missed
//! mock setup degrades to a visible "binary not found" error rather than
//! silent test pollution.
//!
//! In non-test builds, [`pop_az`] and [`pop_tf`] are zero-cost no-ops that
//! always return `None`; the rest of the module is `#[cfg(test)]`-only.

#[cfg(not(test))]
#[inline(always)]
pub(crate) fn pop_az() -> Option<Option<String>> {
    None
}

#[cfg(not(test))]
#[inline(always)]
pub(crate) fn pop_tf() -> Option<Option<String>> {
    None
}

#[cfg(test)]
mod test_impl {
    use std::cell::RefCell;
    use std::collections::VecDeque;

    thread_local! {
        static AZ: RefCell<VecDeque<Option<String>>> = const { RefCell::new(VecDeque::new()) };
        static TF: RefCell<VecDeque<Option<String>>> = const { RefCell::new(VecDeque::new()) };
    }

    pub(crate) fn push_az(response: Option<&str>) {
        AZ.with(|q| q.borrow_mut().push_back(response.map(String::from)));
    }

    pub(crate) fn push_tf(response: Option<&str>) {
        TF.with(|q| q.borrow_mut().push_back(response.map(String::from)));
    }

    pub(crate) fn pop_az() -> Option<Option<String>> {
        AZ.with(|q| q.borrow_mut().pop_front())
    }

    pub(crate) fn pop_tf() -> Option<Option<String>> {
        TF.with(|q| q.borrow_mut().pop_front())
    }

    pub(crate) fn reset() {
        AZ.with(|q| q.borrow_mut().clear());
        TF.with(|q| q.borrow_mut().clear());
    }
}

#[cfg(test)]
pub(crate) use test_impl::{pop_az, pop_tf, push_az, push_tf, reset};

/// Process-wide lock that serializes tests which modify PATH against tests
/// that merely depend on a stable PATH.
///
/// Uses `RwLock` so that tests which only *read* PATH (spawn binaries found
/// via PATH) can run concurrently with each other, while tests that *write*
/// PATH (`exploit_executor::load_tests::*` via `PathGuard`) hold an
/// exclusive write lock.
///
/// - **Write-lock** (`ENV_LOCK.write()`): tests that modify PATH
/// - **Read-lock** (`ENV_LOCK.read()`): tests that spawn `curl`, `terraform`,
///   `az`, etc. and need PATH to remain stable
#[cfg(test)]
pub(crate) static ENV_LOCK: std::sync::RwLock<()> = std::sync::RwLock::new(());

#[cfg(test)]
mod self_tests {
    use super::*;

    #[test]
    fn push_pop_az_roundtrip() {
        reset();
        push_az(Some("hello"));
        push_az(None);
        assert_eq!(pop_az(), Some(Some("hello".into())));
        assert_eq!(pop_az(), Some(None));
        assert_eq!(pop_az(), None);
    }

    #[test]
    fn push_pop_tf_roundtrip() {
        reset();
        push_tf(Some("v"));
        assert_eq!(pop_tf(), Some(Some("v".into())));
        assert_eq!(pop_tf(), None);
    }

    #[test]
    fn reset_clears_both_queues() {
        push_az(Some("a"));
        push_tf(Some("t"));
        reset();
        assert_eq!(pop_az(), None);
        assert_eq!(pop_tf(), None);
    }
}
