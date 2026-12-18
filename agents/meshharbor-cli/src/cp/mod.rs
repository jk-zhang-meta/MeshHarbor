// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Modular engine for `mh cp` (unified copy, tree sync, remote-to-remote,
//! stdin/stdout streaming, persistent resume, and remote FS operations).

pub mod args;
pub mod bulk_v3_client;
pub mod bulk_v3_wire;
pub mod endpoint;
pub mod filters;
pub mod journal;
pub mod pipeline;
pub mod progress;
pub mod r2r;
pub mod remote_ops;
pub mod sync;
pub mod walker;

use anyhow::Result;

use args::{CpCliArgs, OperationMode};
use journal::{JobJournalStore, run_cancel_job, run_jobs_list};
use remote_ops::run_remote_op;
use sync::run_copy_or_sync;

/// Execute `mh cp` from unified [`CpCliArgs`].
pub async fn run_args(args: CpCliArgs) -> Result<i32> {
    args.validate()?;
    match args.operation_mode() {
        OperationMode::JobsList => {
            let store = JobJournalStore::open_default()?;
            run_jobs_list(&store, args.json)
        }
        OperationMode::CancelJob(job_id) => {
            let store = JobJournalStore::open_default()?;
            run_cancel_job(&store, &job_id, args.json)
        }
        mode @ (OperationMode::Ls
        | OperationMode::Stat
        | OperationMode::Tree
        | OperationMode::Hash
        | OperationMode::Mkdir
        | OperationMode::Mv
        | OperationMode::Rm) => run_remote_op(&args, mode).await,
        OperationMode::CopyOrSync => run_copy_or_sync(&args).await,
    }
}
