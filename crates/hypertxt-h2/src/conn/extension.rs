//! Extension frames (RFC 9113 §5.5): those of the enabled features go to
//! their handlers, and the others are ignored.

use super::{Connection, ConnectionError};
use crate::frame::{FrameType, Unknown};

impl Connection {
    /// Handles a frame of a type that the frame layer does not know.
    pub(super) fn on_extension_frame(&mut self, u: Unknown<'_>) -> Result<(), ConnectionError> {
        #[cfg(feature = "priority")]
        if u.header.frame_type == FrameType::PRIORITY_UPDATE {
            return self.on_priority_update(u);
        }
        #[cfg(feature = "alt-svc")]
        if u.header.frame_type == FrameType::ALTSVC {
            return self.on_altsvc(u);
        }
        #[cfg(feature = "origin-frame")]
        if u.header.frame_type == FrameType::ORIGIN {
            return self.on_origin(u);
        }
        // Unknown frames are ignored (RFC 9113 §4.1).
        Ok(())
    }
}
