use crate::format::{FormatMeta, FormatParser};

pub struct BlobParser {
    meta: FormatMeta,
}

impl Default for BlobParser {
    fn default() -> Self {
        Self::new()
    }
}

impl BlobParser {
    pub fn new() -> Self {
        let mut meta = FormatMeta::new("BIN", "binary blob");
        meta.start_o = u64::MAX;
        Self { meta }
    }
}

impl FormatParser for BlobParser {
    fn meta(&self) -> &FormatMeta {
        &self.meta
    }
}
