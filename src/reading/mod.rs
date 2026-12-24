//! Reading logs: files, archives, pipes and logs that grow.

pub(crate) mod archive;
pub(crate) mod cutter;
pub(crate) mod feed;
pub(crate) mod parallel;
pub(crate) mod rotation;
pub(crate) mod source;
pub(crate) mod text;
