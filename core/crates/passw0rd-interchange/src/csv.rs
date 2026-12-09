//! RFC 4180 CSV: quoted fields, doubled quotes, CR LF or LF line ends, a UTF-8 byte order mark.
//! Other managers' exports are sometimes sloppy (stray quotes inside unquoted fields); those are
//! kept as text rather than rejected.

use crate::{Error, Result};

/// The largest export accepted (rows times fields is bounded by the input size anyway).
const MAX_INPUT: usize = 256 * 1024 * 1024;

/// Every record, the header row included.
pub fn parse(data: &[u8], delimiter: char) -> Result<Vec<Vec<String>>> {
    if data.len() > MAX_INPUT {
        return Err(Error::Invalid("the file is too large".into()));
    }
    let text = std::str::from_utf8(data.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(data))
        .map_err(|_| Error::Invalid("the file is not UTF-8 text".into()))?;
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut at_start = true;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if quoted {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    quoted = false;
                }
            } else {
                field.push(c);
            }
            continue;
        }
        match c {
            '"' if at_start => {
                quoted = true;
                at_start = false;
            }
            c if c == delimiter => {
                row.push(std::mem::take(&mut field));
                at_start = true;
            }
            '\r' if chars.peek() == Some(&'\n') => {}
            '\n' | '\r' => {
                row.push(std::mem::take(&mut field));
                if !(row.len() == 1 && row[0].is_empty()) {
                    rows.push(std::mem::take(&mut row));
                } else {
                    row.clear();
                }
                at_start = true;
            }
            c => {
                field.push(c);
                at_start = false;
            }
        }
    }
    if quoted {
        return Err(Error::Invalid("the file ends inside a quoted field".into()));
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    Ok(rows)
}

/// Records as maps from the (lower-cased, trimmed) header names.
pub struct Table {
    pub headers: Vec<String>,
    pub rows: Vec<Vec<String>>,
}

impl Table {
    pub fn parse(data: &[u8]) -> Result<Self> {
        Self::parse_with(data, ',')
    }

    pub fn parse_with(data: &[u8], delimiter: char) -> Result<Self> {
        let mut rows = parse(data, delimiter)?;
        if rows.is_empty() {
            return Err(Error::Invalid("the file is empty".into()));
        }
        let headers = rows
            .remove(0)
            .into_iter()
            .map(|h| h.trim().to_lowercase())
            .collect();
        Ok(Self { headers, rows })
    }

    #[must_use]
    pub fn has(&self, name: &str) -> bool {
        self.headers.iter().any(|h| h == name)
    }

    /// Whether every named column is present.
    #[must_use]
    pub fn has_all(&self, names: &[&str]) -> bool {
        names.iter().all(|n| self.has(n))
    }

    pub fn records(&self) -> impl Iterator<Item = Record<'_>> {
        self.rows.iter().map(move |r| Record {
            headers: &self.headers,
            values: r,
        })
    }
}

pub struct Record<'a> {
    headers: &'a [String],
    values: &'a [String],
}

impl Record<'_> {
    /// The value in column `name` (empty if missing), trimmed.
    #[must_use]
    pub fn get(&self, name: &str) -> &str {
        self.headers
            .iter()
            .position(|h| h == name)
            .and_then(|i| self.values.get(i))
            .map_or("", |s| s.trim())
    }

    /// The first non-empty of several columns.
    #[must_use]
    pub fn any(&self, names: &[&str]) -> &str {
        names
            .iter()
            .map(|n| self.get(n))
            .find(|v| !v.is_empty())
            .unwrap_or("")
    }

    /// Columns not in `known`, with their values (custom fields).
    pub fn others<'s>(&'s self, known: &'s [&str]) -> impl Iterator<Item = (&'s str, &'s str)> {
        self.headers
            .iter()
            .zip(self.values.iter())
            .filter(move |(h, v)| !known.contains(&h.as_str()) && !v.trim().is_empty())
            .map(|(h, v)| (h.as_str(), v.trim()))
    }
}

/// Quotes a field when needed.
pub fn field(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) || s.starts_with(' ') || s.ends_with(' ') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_owned()
    }
}

/// One CSV line (CR LF).
#[must_use]
pub fn line(fields: &[&str]) -> String {
    let mut s = fields
        .iter()
        .map(|f| field(f))
        .collect::<Vec<_>>()
        .join(",");
    s.push_str("\r\n");
    s
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn quoted_fields_newlines_and_bom() {
        let data = "\u{feff}a,b,c\r\n1,\"two, \"\"2\"\"\",\"line1\nline2\"\n\n4,5,6";
        let rows = parse(data.as_bytes(), ',').unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[1], vec!["1", "two, \"2\"", "line1\nline2"]);
        assert_eq!(rows[2], vec!["4", "5", "6"]);
        assert!(parse(b"a,\"open", ',').is_err());
    }

    #[test]
    fn writes_what_it_reads() {
        let text = line(&["x", "a,b", "say \"hi\"", "multi\nline"]);
        let rows = parse(text.as_bytes(), ',').unwrap();
        assert_eq!(rows[0], vec!["x", "a,b", "say \"hi\"", "multi\nline"]);
    }
}
