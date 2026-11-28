//! A reader that reproduces CPython's `json.loads` (C scanner, `strict=True`).
//!
//! Strings are kept as code points (`PyStr`) because Python strings may hold lone surrogates.
//! The parser uses an explicit stack, so input depth never grows the call stack.

/// Python `str` as code points. It may hold U+D800 to U+DFFF.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PyStr(pub Vec<u32>);

impl PyStr {
    #[allow(clippy::should_implement_trait)] // the interface is fixed: `PyStr::from_str(&str) -> PyStr`
    pub fn from_str(s: &str) -> PyStr {
        PyStr(s.chars().map(|c| c as u32).collect())
    }

    pub fn eq_str(&self, s: &str) -> bool {
        self.0.len() == s.chars().count() && self.0.iter().copied().eq(s.chars().map(|c| c as u32))
    }

    /// The UTF-8 length, or `None` if the string holds a surrogate.
    pub fn utf8_len(&self) -> Option<usize> {
        let mut total = 0;
        for &cp in &self.0 {
            total += char::from_u32(cp)?.len_utf8();
        }
        Some(total)
    }
}

/// A Python int. `Big` means outside `i64`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PyInt {
    Small(i64),
    Big,
}

#[derive(Clone, PartialEq, Debug)]
pub enum Value {
    Null,
    Bool(bool),
    Int(PyInt),
    Float(f64),
    Str(PyStr),
    Array(Vec<Value>),
    Object(Vec<(PyStr, Value)>),
}

impl Value {
    /// The value for `key` if `self` is an object that has it.
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Object(items) => items.iter().find(|(k, _)| k.eq_str(key)).map(|(_, v)| v),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ParseError {
    Syntax,
    IntTooLong,
    DepthCap,
}

pub const MAX_INT_DIGITS: usize = 4300;
pub const DEPTH_CAP: usize = 1000;

enum Frame {
    Array(Vec<Value>),
    Object {
        items: Vec<(PyStr, Value)>,
        key: PyStr,
    },
}

struct Reader<'a> {
    b: &'a [u8],
    text: &'a str,
    pos: usize,
}

impl<'a> Reader<'a> {
    fn skip_ws(&mut self) {
        while matches!(self.b.get(self.pos), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.b.get(self.pos).copied()
    }

    fn expect(&mut self, byte: u8) -> Result<(), ParseError> {
        if self.peek() == Some(byte) {
            self.pos += 1;
            Ok(())
        } else {
            Err(ParseError::Syntax)
        }
    }

    fn literal(&mut self, word: &str) -> bool {
        if self.b[self.pos..].starts_with(word.as_bytes()) {
            self.pos += word.len();
            true
        } else {
            false
        }
    }

    fn hex4(&self, at: usize) -> Option<u32> {
        let digits = self.b.get(at..at + 4)?;
        let mut v = 0u32;
        for &d in digits {
            v = v * 16 + (d as char).to_digit(16)?;
        }
        Some(v)
    }

    /// Reads a string; `self.pos` is at the opening quote.
    fn string(&mut self) -> Result<PyStr, ParseError> {
        self.expect(b'"')?;
        let mut out: Vec<u32> = Vec::new();
        loop {
            let c = self.peek().ok_or(ParseError::Syntax)?;
            match c {
                b'"' => {
                    self.pos += 1;
                    return Ok(PyStr(out));
                }
                b'\\' => {
                    let e = *self.b.get(self.pos + 1).ok_or(ParseError::Syntax)?;
                    self.pos += 2;
                    let simple = match e {
                        b'"' => Some(0x22),
                        b'\\' => Some(0x5c),
                        b'/' => Some(0x2f),
                        b'b' => Some(8),
                        b'f' => Some(12),
                        b'n' => Some(10),
                        b'r' => Some(13),
                        b't' => Some(9),
                        b'u' => None,
                        _ => return Err(ParseError::Syntax),
                    };
                    if let Some(cp) = simple {
                        out.push(cp);
                        continue;
                    }
                    let hi = self.hex4(self.pos).ok_or(ParseError::Syntax)?;
                    self.pos += 4;
                    let mut cp = hi;
                    if (0xD800..0xDC00).contains(&hi)
                        && self.b[self.pos..].starts_with(b"\\u")
                        && let Some(lo) = self.hex4(self.pos + 2)
                        && (0xDC00..0xE000).contains(&lo)
                    {
                        cp = 0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00);
                        self.pos += 6;
                    }
                    out.push(cp);
                }
                0..=0x1f => return Err(ParseError::Syntax),
                _ => {
                    // Copy one whole UTF-8 character (the input is valid UTF-8).
                    let ch = self.text[self.pos..]
                        .chars()
                        .next()
                        .ok_or(ParseError::Syntax)?;
                    out.push(ch as u32);
                    self.pos += ch.len_utf8();
                }
            }
        }
    }

    /// Reads a number: `-?(0|[1-9]\d*)(\.\d+)?([eE][-+]?\d+)?`, stopping where CPython's scanner stops.
    fn number(&mut self) -> Result<Value, ParseError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let digits_start = self.pos;
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(ParseError::Syntax),
        }
        let int_end = self.pos;
        let mut is_float = false;
        if self.peek() == Some(b'.') && matches!(self.b.get(self.pos + 1), Some(b'0'..=b'9')) {
            is_float = true;
            self.pos += 1;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            let mut at = self.pos + 1;
            if matches!(self.b.get(at), Some(b'+' | b'-')) {
                at += 1;
            }
            if matches!(self.b.get(at), Some(b'0'..=b'9')) {
                is_float = true;
                self.pos = at;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
        }
        let literal = &self.text[start..self.pos];
        if is_float {
            let f = literal.parse::<f64>().map_err(|_| ParseError::Syntax)?;
            return Ok(Value::Float(f));
        }
        if int_end - digits_start > MAX_INT_DIGITS {
            return Err(ParseError::IntTooLong);
        }
        Ok(Value::Int(match literal.parse::<i64>() {
            Ok(n) => PyInt::Small(n),
            Err(_) => PyInt::Big,
        }))
    }

    /// Reads a scalar (string, number or literal).
    fn scalar(&mut self) -> Result<Value, ParseError> {
        match self.peek().ok_or(ParseError::Syntax)? {
            b'"' => Ok(Value::Str(self.string()?)),
            b'-' => {
                if self.literal("-Infinity") {
                    Ok(Value::Float(f64::NEG_INFINITY))
                } else {
                    self.number()
                }
            }
            b'0'..=b'9' => self.number(),
            b'n' if self.literal("null") => Ok(Value::Null),
            b't' if self.literal("true") => Ok(Value::Bool(true)),
            b'f' if self.literal("false") => Ok(Value::Bool(false)),
            b'N' if self.literal("NaN") => Ok(Value::Float(f64::NAN)),
            b'I' if self.literal("Infinity") => Ok(Value::Float(f64::INFINITY)),
            _ => Err(ParseError::Syntax),
        }
    }
}

fn insert(items: &mut Vec<(PyStr, Value)>, key: PyStr, value: Value) {
    match items.iter_mut().find(|(k, _)| *k == key) {
        Some(slot) => slot.1 = value, // guard:last_key_wins
        None => items.push((key, value)),
    }
}

/// Parses `text` as `json.loads` would, without recursion.
pub fn loads(text: &str) -> Result<Value, ParseError> {
    let mut r = Reader {
        b: text.as_bytes(),
        text,
        pos: 0,
    };
    let mut stack: Vec<Frame> = Vec::new();
    loop {
        // Read the start of a value; containers are pushed, scalars and empty containers complete.
        r.skip_ws();
        let mut done: Option<Value> = None;
        match r.peek().ok_or(ParseError::Syntax)? {
            b'[' => {
                if stack.len() >= DEPTH_CAP {
                    return Err(ParseError::DepthCap);
                }
                r.pos += 1;
                r.skip_ws();
                if r.peek() == Some(b']') {
                    r.pos += 1;
                    done = Some(Value::Array(Vec::new()));
                } else {
                    stack.push(Frame::Array(Vec::new()));
                }
            }
            b'{' => {
                if stack.len() >= DEPTH_CAP {
                    return Err(ParseError::DepthCap);
                }
                r.pos += 1;
                r.skip_ws();
                if r.peek() == Some(b'}') {
                    r.pos += 1;
                    done = Some(Value::Object(Vec::new()));
                } else {
                    let key = r.string()?;
                    r.skip_ws();
                    r.expect(b':')?;
                    stack.push(Frame::Object {
                        items: Vec::new(),
                        key,
                    });
                }
            }
            _ => done = Some(r.scalar()?),
        }
        let Some(mut value) = done else { continue };
        // Attach the completed value to its parent, closing containers as far as they end.
        loop {
            match stack.last_mut() {
                None => {
                    r.skip_ws();
                    return if r.pos == r.b.len() {
                        Ok(value)
                    } else {
                        Err(ParseError::Syntax)
                    };
                }
                Some(Frame::Array(items)) => {
                    items.push(value);
                    r.skip_ws();
                    match r.peek() {
                        Some(b',') => {
                            r.pos += 1;
                            break;
                        }
                        Some(b']') => {
                            r.pos += 1;
                            let Some(Frame::Array(items)) = stack.pop() else {
                                unreachable!()
                            };
                            value = Value::Array(items);
                        }
                        _ => return Err(ParseError::Syntax),
                    }
                }
                Some(Frame::Object { items, key }) => {
                    insert(items, std::mem::replace(key, PyStr(Vec::new())), value);
                    r.skip_ws();
                    match r.peek() {
                        Some(b',') => {
                            r.pos += 1;
                            r.skip_ws();
                            *key = r.string()?;
                            r.skip_ws();
                            r.expect(b':')?;
                            break;
                        }
                        Some(b'}') => {
                            r.pos += 1;
                            let Some(Frame::Object { items, .. }) = stack.pop() else {
                                unreachable!()
                            };
                            value = Value::Object(items);
                        }
                        _ => return Err(ParseError::Syntax),
                    }
                }
            }
        }
    }
}
