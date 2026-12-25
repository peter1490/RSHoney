//! Binary forms of `tsvector` and `tsquery`, from their text output.
//!
//! The values are checked against pairs captured from a reference server
//! (`tests/fixtures/captured-postgres-18.7/binary-types.json`).

/// Most lexemes, positions or query nodes in one value (bounds work on recorded values).
const MAX_ITEMS: usize = 1 << 16;

/// The largest position a `tsvector` stores.
const MAX_POSITION: u16 = 16383;

const OP_NOT: u8 = 1;
const OP_AND: u8 = 2;
const OP_OR: u8 = 3;
const OP_PHRASE: u8 = 4;

/// A quoted lexeme at the start of `s` (quotes and backslashes are doubled in the output):
/// its bytes and the rest.
fn lexeme(s: &str) -> Option<(String, &str)> {
    let body = s.strip_prefix('\'')?;
    let mut out = String::new();
    let mut chars = body.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        match c {
            '\\' => out.push(chars.next()?.1),
            '\'' if chars.peek().is_some_and(|(_, n)| *n == '\'') => {
                chars.next();
                out.push('\'');
            }
            '\'' => return Some((out, body.get(i + 1..)?)),
            _ => out.push(c),
        }
    }
    None
}

/// `tsvector`: the number of lexemes; per lexeme the string, then its positions, each with
/// the weight in the top two bits.
pub(crate) fn vector(s: &str) -> Option<Vec<u8>> {
    let mut rest = s.trim_start();
    let mut count = 0usize;
    let mut body = Vec::new();
    while !rest.is_empty() {
        let (word, after) = lexeme(rest)?;
        if word.is_empty() || word.contains('\0') {
            return None;
        }
        body.extend_from_slice(word.as_bytes());
        body.push(0);
        let mut positions: Vec<u16> = Vec::new();
        rest = after;
        if let Some(mut list) = after.strip_prefix(':') {
            loop {
                let digits = list
                    .find(|c: char| !c.is_ascii_digit())
                    .unwrap_or(list.len());
                let position: u16 = list.get(..digits)?.parse().ok()?;
                if position > MAX_POSITION || positions.len() >= MAX_ITEMS {
                    return None;
                }
                list = list.get(digits..)?;
                let weight: u16 = match list.chars().next() {
                    Some('A') => 3,
                    Some('B') => 2,
                    Some('C') => 1,
                    _ => 0,
                };
                if matches!(list.chars().next(), Some('A'..='D')) {
                    list = list.get(1..)?;
                }
                positions.push(weight << 14 | position);
                match list.strip_prefix(',') {
                    Some(next) => list = next,
                    None => break,
                }
            }
            rest = list;
        }
        if !rest.is_empty() && !rest.starts_with(' ') {
            return None;
        }
        rest = rest.trim_start();
        body.extend_from_slice(&u16::try_from(positions.len()).ok()?.to_be_bytes());
        for p in positions {
            body.extend_from_slice(&p.to_be_bytes());
        }
        count += 1;
        if count > MAX_ITEMS {
            return None;
        }
    }
    let mut out = i32::try_from(count).ok()?.to_be_bytes().to_vec();
    out.append(&mut body);
    Some(out)
}

enum Node {
    Value {
        word: String,
        weight: u8,
        prefix: u8,
    },
    Not(usize),
    Binary {
        op: u8,
        distance: u16,
        left: usize,
        right: usize,
    },
}

#[derive(Clone, Copy)]
enum Pending {
    Paren,
    Not,
    Binary { op: u8, distance: u16 },
}

impl Pending {
    /// Binding strength: `|` < `&` < `<->` < `!`.
    fn strength(self) -> u8 {
        match self {
            Pending::Paren => 0,
            Pending::Binary { op: OP_OR, .. } => 1,
            Pending::Binary { op: OP_AND, .. } => 2,
            Pending::Binary { .. } => 3,
            Pending::Not => 4,
        }
    }
}

/// Builds the node of the operator on top of the stack.
fn reduce(op: Pending, nodes: &mut Vec<Node>, operands: &mut Vec<usize>) -> Option<()> {
    let node = match op {
        Pending::Paren => return None,
        Pending::Not => Node::Not(operands.pop()?),
        Pending::Binary { op, distance } => {
            let right = operands.pop()?;
            let left = operands.pop()?;
            Node::Binary {
                op,
                distance,
                left,
                right,
            }
        }
    };
    operands.push(nodes.len());
    nodes.push(node);
    Some(())
}

/// The tree of a query's text form: the nodes and the root (`None`: an empty query).
fn parse(s: &str) -> Option<(Vec<Node>, Option<usize>)> {
    let mut nodes: Vec<Node> = Vec::new();
    let mut operands: Vec<usize> = Vec::new();
    let mut operators: Vec<Pending> = Vec::new();
    let mut rest = s.trim_start();
    // Whether an operand comes next (else a binary operator or `)`).
    let mut operand = true;
    while !rest.is_empty() {
        if nodes.len() >= MAX_ITEMS || operators.len() >= MAX_ITEMS {
            return None;
        }
        if operand {
            if let Some(after) = rest.strip_prefix('!') {
                operators.push(Pending::Not);
                rest = after;
            } else if let Some(after) = rest.strip_prefix('(') {
                operators.push(Pending::Paren);
                rest = after;
            } else {
                let (word, mut after) = lexeme(rest)?;
                if word.is_empty() || word.contains('\0') {
                    return None;
                }
                let (mut weight, mut prefix) = (0u8, 0u8);
                if let Some(mut flags) = after.strip_prefix(':') {
                    loop {
                        match flags.chars().next() {
                            Some('*') => prefix = 1,
                            Some('A') => weight |= 8,
                            Some('B') => weight |= 4,
                            Some('C') => weight |= 2,
                            Some('D') => weight |= 1,
                            _ => break,
                        }
                        flags = flags.get(1..)?;
                    }
                    after = flags;
                }
                operands.push(nodes.len());
                nodes.push(Node::Value {
                    word,
                    weight,
                    prefix,
                });
                rest = after;
                operand = false;
            }
        } else if let Some(after) = rest.strip_prefix(')') {
            loop {
                match operators.pop()? {
                    Pending::Paren => break,
                    op => reduce(op, &mut nodes, &mut operands)?,
                }
            }
            rest = after;
        } else {
            let (op, distance, after) = match rest.chars().next()? {
                '&' => (OP_AND, 0, rest.get(1..)?),
                '|' => (OP_OR, 0, rest.get(1..)?),
                '<' => {
                    let (inside, after) = rest.get(1..)?.split_once('>')?;
                    let distance = if inside == "-" {
                        1
                    } else {
                        inside.parse::<u16>().ok()?
                    };
                    (OP_PHRASE, distance, after)
                }
                _ => return None,
            };
            let next = Pending::Binary { op, distance };
            // Binary operators associate to the left.
            while operators
                .last()
                .is_some_and(|top| top.strength() >= next.strength())
            {
                reduce(operators.pop()?, &mut nodes, &mut operands)?;
            }
            operators.push(next);
            rest = after;
            operand = true;
        }
        rest = rest.trim_start();
    }
    if nodes.is_empty() && operators.is_empty() {
        return Some((nodes, None));
    }
    if operand {
        return None;
    }
    while let Some(op) = operators.pop() {
        reduce(op, &mut nodes, &mut operands)?;
    }
    let root = operands.pop()?;
    operands.is_empty().then_some((nodes, Some(root)))
}

/// `tsquery`: the number of items, then the items in prefix order, an operator's right
/// operand before its left one.
pub(crate) fn query(s: &str) -> Option<Vec<u8>> {
    let (nodes, root) = parse(s)?;
    let mut body = Vec::new();
    let mut count = 0i32;
    // An explicit stack: a long chain of operators makes a deep tree.
    let mut todo: Vec<usize> = root.into_iter().collect();
    while let Some(i) = todo.pop() {
        count = count.checked_add(1)?;
        match nodes.get(i)? {
            Node::Value {
                word,
                weight,
                prefix,
            } => {
                body.extend_from_slice(&[1, *weight, *prefix]);
                body.extend_from_slice(word.as_bytes());
                body.push(0);
            }
            Node::Not(child) => {
                body.extend_from_slice(&[2, OP_NOT]);
                todo.push(*child);
            }
            Node::Binary {
                op,
                distance,
                left,
                right,
            } => {
                body.extend_from_slice(&[2, *op]);
                if *op == OP_PHRASE {
                    body.extend_from_slice(&distance.to_be_bytes());
                }
                todo.push(*left);
                todo.push(*right);
            }
        }
    }
    let mut out = count.to_be_bytes().to_vec();
    out.append(&mut body);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_text_has_no_binary_form() {
        for s in [
            "a",
            "'a",
            "'a':",
            "'a':x",
            "'a':16384",
            "'a':1,",
            "'a''",
            "'a'b",
        ] {
            assert_eq!(vector(s), None, "{s}");
        }
        for s in [
            "a",
            "'a' &",
            "& 'a'",
            "( 'a'",
            "'a' )",
            "!",
            "'a' 'b'",
            "'a' <x> 'b'",
        ] {
            assert_eq!(query(s), None, "{s}");
        }
    }

    #[test]
    fn deep_queries_stay_within_the_stack() {
        let chain = vec!["'a'"; 30_000].join(" & ");
        assert!(query(&chain).is_some());
        assert!(query(&format!("{}'a'", "!".repeat(40_000))).is_some());
        let nested = format!("{}'a'{}", "( ".repeat(40_000), " )".repeat(40_000));
        assert!(query(&nested).is_some());
        assert_eq!(query(&"!".repeat(100_000)), None);
    }
}
