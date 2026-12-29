//! The wallet's one activity log: transactions this wallet submitted and on-chain history rows,
//! as the extension's `ActivityEntry`, in one file the core reads and writes through the host's
//! `Storage`. Public on-chain data only; see `store` for the file format and its guarantees and
//! `feed` for the history side, `retention` for which rows it keeps, `detail` for the fee and
//! value an expanded row adds, `charged_fee` for what a gasless row was actually charged,
//! `paid_recipients` for the payees the poisoning check trusts, `csv` for the export.

pub mod charged_fee;
pub mod csv;
pub mod detail;
pub mod feed;
mod log_file;
pub mod observation;
pub mod paid_recipients;
pub mod record_new;
pub mod relay;
pub mod relay_signatures;
pub mod relay_status;
pub mod retention;
pub mod store;

pub use store::ActivityLog;
