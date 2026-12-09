//! The KDBX XML document as a small element tree.
//!
//! Protected values (`Protected="True"`) are decrypted while parsing (the inner stream runs in
//! document order) and held as bytes; writing encrypts them again in the new document order.
//! The same tree is also kept as text in `extensions` ("store" form: protected values are
//! plain base64, never written to disk outside the encrypted database).
//!
//! No DTDs or external entities are processed; only the five predefined entities and character
//! references are understood.

use passw0rd_crypto::{Zeroizing, b64};
use quick_xml::Reader;
use quick_xml::events::Event;

use crate::cipher::InnerStream;
use crate::{Result, corrupt};

/// Deeper nesting than this is a hostile file (KeePass group trees are shallow).
const MAX_DEPTH: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Element {
    pub name: String,
    pub attrs: Vec<(String, String)>,
    pub children: Vec<Node>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Node {
    Element(Element),
    Text(String),
    /// A decrypted protected value.
    Protected(Zeroizing<Vec<u8>>),
}

/// How protected values are read and written.
pub enum Protect<'a> {
    /// Inside a database: XORed with the inner stream.
    File(&'a mut InnerStream),
    /// In `extensions`: plain base64.
    Store,
}

impl Element {
    #[must_use]
    pub fn new(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            ..Self::default()
        }
    }

    /// `<name>text</name>`.
    #[must_use]
    pub fn text_el(name: &str, text: &str) -> Self {
        let mut e = Self::new(name);
        if !text.is_empty() {
            e.children.push(Node::Text(text.to_owned()));
        }
        e
    }

    /// `<name Protected="True">` holding `value`.
    #[must_use]
    pub fn protected_el(name: &str, value: &[u8]) -> Self {
        let mut e = Self::new(name);
        e.set_attr("Protected", "True");
        e.children
            .push(Node::Protected(Zeroizing::new(value.to_vec())));
        e
    }

    #[must_use]
    pub fn with(mut self, child: Self) -> Self {
        self.children.push(Node::Element(child));
        self
    }

    pub fn push(&mut self, child: Self) {
        self.children.push(Node::Element(child));
    }

    pub fn elements(&self) -> impl Iterator<Item = &Element> {
        self.children.iter().filter_map(|n| match n {
            Node::Element(e) => Some(e),
            _ => None,
        })
    }

    pub fn elements_mut(&mut self) -> impl Iterator<Item = &mut Element> {
        self.children.iter_mut().filter_map(|n| match n {
            Node::Element(e) => Some(e),
            _ => None,
        })
    }

    pub fn children_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Element> + 'a {
        self.elements().filter(move |e| e.name == name)
    }

    #[must_use]
    pub fn child(&self, name: &str) -> Option<&Element> {
        self.elements().find(|e| e.name == name)
    }

    pub fn child_mut(&mut self, name: &str) -> Option<&mut Element> {
        self.elements_mut().find(|e| e.name == name)
    }

    /// The child `name`, appended if missing.
    pub fn child_or_insert(&mut self, name: &str) -> &mut Element {
        let pos = self
            .children
            .iter()
            .position(|n| matches!(n, Node::Element(e) if e.name == name));
        let i = match pos {
            Some(i) => i,
            None => {
                self.children.push(Node::Element(Self::new(name)));
                self.children.len() - 1
            }
        };
        match &mut self.children[i] {
            Node::Element(e) => e,
            // The index points at an element by construction.
            _ => unreachable!(),
        }
    }

    pub fn remove_children(&mut self, name: &str) {
        self.children
            .retain(|n| !matches!(n, Node::Element(e) if e.name == name));
    }

    /// Text content (protected values as lossy UTF-8).
    #[must_use]
    pub fn text(&self) -> String {
        let mut s = String::new();
        for n in &self.children {
            match n {
                Node::Text(t) => s.push_str(t),
                Node::Protected(b) => s.push_str(&String::from_utf8_lossy(b)),
                Node::Element(_) => {}
            }
        }
        s
    }

    /// Text of the child `name` (empty if missing).
    #[must_use]
    pub fn child_text(&self, name: &str) -> String {
        self.child(name).map(Self::text).unwrap_or_default()
    }

    /// Replaces the text of child `name` (adding the child if missing).
    pub fn set_child_text(&mut self, name: &str, text: &str) {
        let c = self.child_or_insert(name);
        c.children.clear();
        if !text.is_empty() {
            c.children.push(Node::Text(text.to_owned()));
        }
    }

    #[must_use]
    pub fn is_protected(&self) -> bool {
        self.attr("Protected")
            .is_some_and(|v| v.eq_ignore_ascii_case("true"))
    }

    #[must_use]
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    pub fn set_attr(&mut self, name: &str, value: &str) {
        match self.attrs.iter_mut().find(|(k, _)| k == name) {
            Some((_, v)) => value.clone_into(v),
            None => self.attrs.push((name.to_owned(), value.to_owned())),
        }
    }

    pub fn remove_attr(&mut self, name: &str) {
        self.attrs.retain(|(k, _)| k != name);
    }
}

struct Frame {
    el: Element,
    pending: String,
}

impl Frame {
    fn flush(&mut self, keep_whitespace: bool) {
        if !self.pending.is_empty() && (keep_whitespace || !self.pending.trim().is_empty()) {
            let t = std::mem::take(&mut self.pending);
            self.el.children.push(Node::Text(t));
        }
        self.pending.clear();
    }
}

fn open(e: &quick_xml::events::BytesStart<'_>) -> Result<Element> {
    let name: String = e.name().as_ref().to_owned();
    let mut el = Element::new(&name);
    for a in e.attributes() {
        let a = a.map_err(|_| corrupt("XML attribute"))?;
        let k: String = a.key.as_ref().to_owned();
        let v = a
            .normalized_value(quick_xml::XmlVersion::Implicit1_0)
            .map_err(|_| corrupt("XML attribute"))?
            .into_owned();
        el.attrs.push((k, v));
    }
    Ok(el)
}

fn close(mut frame: Frame, protect: &mut Protect<'_>) -> Result<Element> {
    let has_elements = frame
        .el
        .children
        .iter()
        .any(|n| matches!(n, Node::Element(_)));
    if frame.el.is_protected() && !has_elements {
        let text = std::mem::take(&mut frame.pending);
        let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        let mut bytes = if compact.is_empty() {
            Zeroizing::new(Vec::new())
        } else {
            b64::decode(&compact).ok_or_else(|| corrupt("protected value"))?
        };
        if let Protect::File(stream) = protect {
            stream.apply(&mut bytes);
        }
        frame.el.children.push(Node::Protected(bytes));
    } else {
        frame.flush(!has_elements);
    }
    Ok(frame.el)
}

fn entity(name: &str) -> Option<char> {
    Some(match name {
        "amp" => '&',
        "lt" => '<',
        "gt" => '>',
        "quot" => '"',
        "apos" => '\'',
        _ => return None,
    })
}

/// Parses a document and returns its root element.
pub fn parse(text: &str, protect: &mut Protect<'_>) -> Result<Element> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut reader = Reader::from_str(text);
    reader.config_mut().trim_text(false);
    let mut stack: Vec<Frame> = Vec::new();
    let mut root: Option<Element> = None;
    loop {
        let ev = reader.read_event().map_err(|_| corrupt("XML"))?;
        match ev {
            Event::Start(e) => {
                if root.is_some() || stack.len() >= MAX_DEPTH {
                    return Err(corrupt("XML structure"));
                }
                if let Some(top) = stack.last_mut() {
                    top.flush(false);
                }
                stack.push(Frame {
                    el: open(&e)?,
                    pending: String::new(),
                });
            }
            Event::Empty(e) => {
                let frame = Frame {
                    el: open(&e)?,
                    pending: String::new(),
                };
                let el = close(frame, protect)?;
                match stack.last_mut() {
                    Some(top) => {
                        top.flush(false);
                        top.el.children.push(Node::Element(el));
                    }
                    None if root.is_none() => root = Some(el),
                    None => return Err(corrupt("XML structure")),
                }
            }
            Event::End(_) => {
                let frame = stack.pop().ok_or_else(|| corrupt("XML structure"))?;
                let el = close(frame, protect)?;
                match stack.last_mut() {
                    Some(top) => top.el.children.push(Node::Element(el)),
                    None => root = Some(el),
                }
            }
            Event::Text(t) => {
                if let Some(top) = stack.last_mut() {
                    top.pending.push_str(&t.xml10_content());
                } else if !t.xml10_content().trim().is_empty() {
                    return Err(corrupt("XML structure"));
                }
            }
            Event::CData(c) => {
                let s = c.xml10_content();
                match stack.last_mut() {
                    Some(top) => top.pending.push_str(&s),
                    None => return Err(corrupt("XML structure")),
                }
            }
            Event::GeneralRef(r) => {
                let c = match r.resolve_char_ref().map_err(|_| corrupt("XML character"))? {
                    Some(c) => c,
                    None => entity(&r).ok_or_else(|| corrupt("XML entity"))?,
                };
                match stack.last_mut() {
                    Some(top) => top.pending.push(c),
                    None => return Err(corrupt("XML structure")),
                }
            }
            Event::Eof => break,
            Event::Decl(_) | Event::Comment(_) | Event::PI(_) | Event::DocType(_) => {}
        }
    }
    if !stack.is_empty() {
        return Err(corrupt("XML structure"));
    }
    root.ok_or_else(|| corrupt("XML"))
}

/// Parses text kept in `extensions` (or a key file).
pub fn parse_plain(text: &str) -> Result<Element> {
    parse(text, &mut Protect::Store)
}

fn valid_char(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | '\u{20}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..)
}

fn escape_text(out: &mut String, s: &str) {
    for c in s.chars().filter(|&c| valid_char(c)) {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#13;"),
            c => out.push(c),
        }
    }
}

fn escape_attr(out: &mut String, s: &str) {
    for c in s.chars().filter(|&c| valid_char(c)) {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\t' => out.push_str("&#9;"),
            '\n' => out.push_str("&#10;"),
            '\r' => out.push_str("&#13;"),
            c => out.push(c),
        }
    }
}

fn write_el(out: &mut String, el: &Element, protect: &mut Protect<'_>, depth: usize, pretty: bool) {
    let indent = |out: &mut String, d: usize| {
        if pretty {
            for _ in 0..d {
                out.push('\t');
            }
        }
    };
    indent(out, depth);
    out.push('<');
    out.push_str(&el.name);
    let has_elements = el.children.iter().any(|n| matches!(n, Node::Element(_)));
    let has_protected = el.children.iter().any(|n| matches!(n, Node::Protected(_)))
        || (el.is_protected() && !has_elements);
    for (k, v) in &el.attrs {
        if has_protected && k == "Protected" {
            continue;
        }
        out.push(' ');
        out.push_str(k);
        out.push_str("=\"");
        escape_attr(out, v);
        out.push('"');
    }
    if has_protected {
        out.push_str(" Protected=\"True\"");
    }
    if el.children.is_empty() {
        out.push_str(" />");
        if pretty {
            out.push_str("\r\n");
        }
        return;
    }
    out.push('>');
    if has_elements && pretty {
        out.push_str("\r\n");
    }
    if has_protected {
        // One protected value: every text piece together, through the stream once.
        let mut bytes = Zeroizing::new(Vec::new());
        for n in &el.children {
            match n {
                Node::Text(t) => bytes.extend_from_slice(t.as_bytes()),
                Node::Protected(b) => bytes.extend_from_slice(b),
                Node::Element(_) => {}
            }
        }
        if let Protect::File(stream) = protect {
            stream.apply(&mut bytes);
        }
        out.push_str(&b64::encode(&bytes));
    }
    for n in &el.children {
        match n {
            Node::Element(c) => write_el(out, c, protect, depth + 1, pretty),
            Node::Text(t) if !has_protected => escape_text(out, t),
            Node::Text(_) | Node::Protected(_) => {}
        }
    }
    if has_elements {
        indent(out, depth);
    }
    out.push_str("</");
    out.push_str(&el.name);
    out.push('>');
    if pretty {
        out.push_str("\r\n");
    }
}

/// A whole database document (declaration, indented with tabs as KeePass does).
#[must_use]
pub fn write_document(root: &Element, protect: &mut Protect<'_>) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::from(
        "<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?>\r\n",
    ));
    write_el(&mut out, root, protect, 0, true);
    out
}

/// Compact text for `extensions` (protected values as plain base64).
#[must_use]
pub fn to_store(el: &Element) -> String {
    let mut out = String::new();
    write_el(&mut out, el, &mut Protect::Store, 0, false);
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn protected_values_xor_in_document_order() {
        let key = [9u8; 64];
        let mut doc = Element::new("Root");
        doc.push(Element::text_el("Plain", "a < b & \"c\"\r\nline"));
        doc.push(Element::protected_el("Value", b"first secret"));
        doc.push(Element::new("Empty"));
        doc.push(Element::protected_el("Value", b"second"));
        doc.push(Element::text_el("Spaces", "  kept  "));
        let mut s = InnerStream::new(3, &key).unwrap();
        let text = write_document(&doc, &mut Protect::File(&mut s));
        assert!(!text.contains("first secret"));
        let mut s = InnerStream::new(3, &key).unwrap();
        let back = parse(&text, &mut Protect::File(&mut s)).unwrap();
        assert_eq!(back, doc);
        // Store form round-trips without a stream.
        assert_eq!(parse_plain(&to_store(&doc)).unwrap(), doc);
    }

    #[test]
    fn rejects_unknown_entities_and_deep_nesting() {
        assert!(parse_plain("<a>&ext;</a>").is_err());
        let deep = "<a>".repeat(MAX_DEPTH + 1) + &"</a>".repeat(MAX_DEPTH + 1);
        assert!(parse_plain(&deep).is_err());
        assert_eq!(parse_plain("<a>&#65;&amp;</a>").unwrap().text(), "A&");
    }
}
