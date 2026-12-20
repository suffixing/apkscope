//! The one work-stealing pool the parallel scans share. The scans used to spawn fresh
//! 64 MB-stack threads per call — one pool keeps the same number of threads, with the
//! same stacks, warm for the whole process instead: no per-query spawn cost, and stolen
//! work keeps every core busy when tasks differ in size. [`get`] builds it lazily on
//! first use, so the `--threads` flag (applied before the first query) is honored; a
//! process that never scans in parallel never pays for the pool.

use rayon::ThreadPool;
use std::sync::OnceLock;

/// The shared pool: [`crate::search::threads`] workers, 64 MB stacks like the per-call
/// threads it replaces (decompiler structuring recurses per nesting level).
pub fn get() -> &'static ThreadPool {
    static POOL: OnceLock<ThreadPool> = OnceLock::new();
    POOL.get_or_init(|| {
        rayon::ThreadPoolBuilder::new()
            .num_threads(crate::search::threads())
            .stack_size(64 << 20)
            .build()
            .expect("a pool builder with a positive thread count cannot fail")
    })
}

#[cfg(test)]
#[path = "../tests/apkscope/pool.rs"]
mod tests;
