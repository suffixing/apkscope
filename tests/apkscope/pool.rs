/// The pool answers with the `--threads` worker count, and one `install` hands back as
/// many results as asked for, in index order.
#[test]
fn par_results_in_index_order() {
    let n = 100;
    let out: Vec<usize> = crate::quick::par(n, |k| k * 2);
    assert_eq!(out, (0..n).map(|k| k * 2).collect::<Vec<_>>());
}

/// `par` runs its work off the calling thread: with one worker that is still a different
/// thread than the caller's.
#[test]
fn par_runs_on_pool_threads() {
    let callers = std::thread::current().id();
    let seen: Vec<_> = crate::quick::par(8, |_| std::thread::current().id())
        .into_iter()
        .collect();
    assert!(seen.iter().all(|id| *id != callers));
}
