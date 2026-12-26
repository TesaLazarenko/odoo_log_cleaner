//! Tables of the terminal: numbers in columns, a name of any length at the end.

use std::fmt::Write as _;
use std::io::Write;

use crate::error::Result;

pub(super) struct Column {
    title: &'static str,
    width: usize,
    gap: usize,
    is_left: bool,
}

/// A column of numbers; it becomes wider when the title or a number needs it.
pub(super) fn number(title: &'static str, width: usize) -> Column {
    Column {
        title,
        width,
        gap: 2,
        is_left: false,
    }
}

pub(super) fn text(title: &'static str, width: usize) -> Column {
    Column {
        is_left: true,
        ..number(title, width)
    }
}

impl Column {
    pub(super) fn close(self) -> Self {
        Self { gap: 1, ..self }
    }
}

struct Row {
    cells: Vec<String>,
    name: String,
}

pub(super) struct Table {
    columns: Vec<Column>,
    rows: Vec<Row>,
}

impl Table {
    pub(super) fn new(columns: Vec<Column>) -> Self {
        Self {
            columns,
            rows: Vec::new(),
        }
    }

    /// Adds a row; the name stands right after its last cell.
    pub(super) fn row(&mut self, cells: Vec<String>, name: &str) {
        let name = printable(name);
        self.rows.push(Row { cells, name });
    }

    pub(super) fn print(mut self, output: &mut dyn Write) -> Result<()> {
        for (index, column) in self.columns.iter_mut().enumerate() {
            let cells = self.rows.iter().filter_map(|row| row.cells.get(index));
            let widths = cells.map(|cell| cell.chars().count());
            let title = column.title.chars().count();
            column.width = widths
                .chain([title, column.width])
                .max()
                .unwrap_or_default();
        }
        if self.columns.iter().any(|column| !column.title.is_empty()) {
            let titles = self.columns.iter().map(|column| column.title);
            writeln!(output, "{}", self.line(titles, ""))?;
        }
        for row in &self.rows {
            let cells = row.cells.iter().map(String::as_str);
            writeln!(output, "{}", self.line(cells, &row.name))?;
        }
        Ok(())
    }

    fn line<'a>(&self, cells: impl Iterator<Item = &'a str>, name: &str) -> String {
        let mut line = String::new();
        for (column, cell) in self.columns.iter().zip(cells) {
            let (gap, width) = (column.gap, column.width);
            let _ = if column.is_left {
                write!(line, "{:gap$}{cell:<width$}", "")
            } else {
                write!(line, "{:gap$}{cell:>width$}", "")
            };
        }
        line.push_str("  ");
        line.push_str(name);
        line.truncate(line.trim_end().len());
        line
    }
}

/// Drops the codes with which a log could control the terminal.
pub(super) fn printable(name: &str) -> String {
    name.chars().filter(|letter| !letter.is_control()).collect()
}
