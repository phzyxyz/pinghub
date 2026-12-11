//! Process supervisor: projects group frontend, backend, database, worker, and
//! cron services. Pinghubd resurrects anything left `online` when it boots.

mod cron;
mod kill;
mod log_files;
mod model;
mod policy;
mod runtime;
mod stats;
mod templates;

pub use log_files::{parse_log_line, ServiceLogFiles};
pub use model::{validate_name, Catalog, Desired, ExecMode, Instances, Kind, LogRetention, Project, ServiceSpec};
pub use runtime::{Budget, LogLine, ProjectView, ServiceView, Supervisor};
pub use stats::{descendants, percent as process_percent, sample as sample_process, Sample as ProcessSample};
pub use templates::{prepare, Prepared};
