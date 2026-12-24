// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Modular engine for `mh cp` (unified copy, tree sync, remote-to-remote,
//! stdin/stdout streaming, persistent resume, and remote FS operations).

pub mod args;
pub mod bulk_v3_client;
pub mod bulk_v3_wire;
pub mod carrier_breaker;
pub mod endpoint;
pub mod filters;
pub mod journal;
pub mod ledger;
pub mod pipeline;
pub mod progress;
pub mod r2r;
pub mod remote_ops;
pub mod sync;
pub mod walker;

use anyhow::Result;

use args::{CpCliArgs, OperationMode};
use journal::{JobJournalStore, run_cancel_job, run_jobs_list};
pub use ledger::{
    CpSubcommand, run_cp_cancel, run_cp_clean, run_cp_ls, run_cp_resume, run_cp_subcommand,
};
use remote_ops::run_remote_op;
use sync::run_copy_or_sync;

/// Execute `mh cp` from unified [`CpCliArgs`].
pub async fn run_args(args: CpCliArgs) -> Result<i32> {
    if let Some(sub) = args.subcommand {
        return run_cp_subcommand(sub).await;
    }
    args.validate()?;
    match args.operation_mode() {
        OperationMode::JobsList => {
            if let Ok(ledger) = ledger::open_default_cp_ledger() {
                let ledger_recs = ledger.list_transfers(args.all).unwrap_or_default();
                if !ledger_recs.is_empty() {
                    return run_cp_ls(&ledger, args.all, args.json);
                }
            }
            let store = JobJournalStore::open_default()?;
            run_jobs_list(&store, args.json)
        }
        OperationMode::CancelJob(job_id) => {
            if let Ok(ledger) = ledger::open_default_cp_ledger() {
                let store = JobJournalStore::open_default().ok();
                return run_cp_cancel(&ledger, store.as_ref(), &job_id, args.json);
            }
            let store = JobJournalStore::open_default()?;
            run_cancel_job(&store, &job_id, args.json)
        }
        OperationMode::Clean => {
            let ledger = ledger::open_default_cp_ledger()?;
            let cwd = std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."));
            run_cp_clean(
                &ledger,
                &[cwd],
                args.all,
                meshharbor_node_core::transfer_v2::DEFAULT_ORPHAN_STAGE_GC_SECS,
                args.json,
            )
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
