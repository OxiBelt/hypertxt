//! Resource limits for peer-controlled input.

/// Limits on what a peer can make a connection buffer.
///
/// Body data is never buffered beyond what one read delivered: it is
/// handed to the caller as it arrives. The limits bound what is held
/// before it can be handed out: message heads, trailers and chunk lines.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Limits {
    /// The largest start line and header section, CRLFs included, and also
    /// the largest trailer section. Default: 64 KiB.
    pub max_head_size: usize,
    /// The most field lines in a header or trailer section. Default: 100.
    pub max_fields: usize,
    /// The longest chunk-size line, extensions included. Default: 4 KiB.
    pub max_chunk_line: usize,
}

impl Limits {
    /// The default limits.
    pub const DEFAULT: Self = Self {
        max_head_size: 64 * 1024,
        max_fields: 100,
        max_chunk_line: 4 * 1024,
    };
}

impl Default for Limits {
    fn default() -> Self {
        Self::DEFAULT
    }
}
