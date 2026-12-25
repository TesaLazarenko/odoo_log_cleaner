//! How far the secrets of one log are already in the dictionary.

use crate::error::Result;
use crate::log::record::{Layout, Records};
use crate::masking::engine::{Block, Engine};
use crate::reading::cutter::MARGIN;
use crate::reading::text::{BLOCK, Text};

pub(crate) struct Learned {
    pub(crate) era: u64,
    pub(crate) layout: Layout,
    end: u64,
    last_record: u64,
}

impl Learned {
    pub(crate) fn starting_at(offset: u64, era: u64) -> Self {
        Self {
            era,
            layout: Layout::PLAIN,
            end: offset,
            last_record: offset,
        }
    }

    /// Learns the rest of the text together with the record that it continues.
    pub(crate) fn learn(&mut self, text: Text<'_>, engine: &Engine) -> Result<()> {
        self.layout = text.layout;
        while self.end < text.size {
            let border = text.border(self.end + BLOCK as u64);
            let end = border.map_or(text.size, |border| border.offset);
            let from = self.end.saturating_sub(MARGIN as u64);
            let from = from.max(self.last_record);
            let data = text.read(from, end)?;
            let block = Block {
                core: 0..data.len(),
                data,
                offset: from,
                beginning_of_cut_record: None,
            };
            engine.learn_new(&block, text.layout);
            let last = Records::new(&block.data, text.layout).last();
            self.last_record = from + last.map_or(0, |(start, _)| start as u64);
            self.end = end;
        }
        Ok(())
    }
}
