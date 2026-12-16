//! Thompson construction for the regular subset of ECMAScript patterns used by
//! the schemas. The active set visits each state at most once per input position.
use crate::Result;
use std::iter::Peekable;
use std::str::Chars;

const MAX_STATES: usize = 4096;

enum Expr {
    Sequence(Vec<Expr>),
    Choice(Vec<Expr>),
    Repeat(Box<Expr>, usize, Option<usize>),
    Start,
    End,
    Consume(Class),
}

#[derive(Clone)]
struct Class {
    negated: bool,
    ranges: Vec<(char, char)>,
}

impl Class {
    fn accepts(&self, c: char) -> bool {
        self.negated != self.ranges.iter().any(|&(lo, hi)| (lo..=hi).contains(&c))
    }
}

struct Parser<'a>(Peekable<Chars<'a>>);

impl Parser<'_> {
    fn parse(&mut self, depth: usize) -> Result<Expr> {
        if depth > 64 {
            return Err("pattern nesting limit".into());
        }
        let mut choices = Vec::new();
        loop {
            let mut sequence = Vec::new();
            while !matches!(self.0.peek(), None | Some('|' | ')')) {
                let atom = match self.0.next().ok_or("missing atom")? {
                    '(' => {
                        if self.take('?') && !self.take(':') {
                            return Err("unsupported group".into());
                        }
                        let expr = self.parse(depth + 1)?;
                        if !self.take(')') {
                            return Err("unclosed group".into());
                        }
                        expr
                    }
                    '[' => Expr::Consume(self.class()?),
                    '.' => Expr::Consume(Class {
                        negated: true,
                        ranges: vec![('\r', '\r'), ('\n', '\n'), ('\u{2028}', '\u{2029}')],
                    }),
                    '^' => Expr::Start,
                    '$' => Expr::End,
                    '*' | '+' | '?' | '{' | '}' | ']' => {
                        return Err("unexpected pattern operator".into());
                    }
                    '\\' if matches!(self.0.peek(), Some('d' | 'D' | 'w' | 'W')) => {
                        let code = self.0.next().ok_or("missing character escape")?;
                        let mut ranges = vec![('0', '9')];
                        if matches!(code, 'w' | 'W') {
                            ranges.extend([('A', 'Z'), ('a', 'z'), ('_', '_')]);
                        }
                        Expr::Consume(Class {
                            negated: code.is_uppercase(),
                            ranges,
                        })
                    }
                    ch => {
                        let c = self.literal(ch)?;
                        Expr::Consume(Class {
                            negated: false,
                            ranges: vec![(c, c)],
                        })
                    }
                };
                let repetition = if self.take('*') {
                    Some((0, None))
                } else if self.take('+') {
                    Some((1, None))
                } else if self.take('?') {
                    Some((0, Some(1)))
                } else if self.take('{') {
                    let min = self.count()?;
                    let max = if self.take(',') {
                        if self.0.peek() == Some(&'}') {
                            None
                        } else {
                            Some(self.count()?)
                        }
                    } else {
                        Some(min)
                    };
                    if !self.take('}') || max.is_some_and(|n| n < min) {
                        return Err("invalid repetition".into());
                    }
                    Some((min, max))
                } else {
                    None
                };
                if let Some((min, max)) = repetition {
                    if matches!(atom, Expr::Start | Expr::End) {
                        return Err("repeated anchor".into());
                    }
                    sequence.push(Expr::Repeat(Box::new(atom), min, max));
                } else {
                    sequence.push(atom);
                }
            }
            choices.push(Expr::Sequence(sequence));
            if !self.take('|') {
                break;
            }
        }
        Ok(Expr::Choice(choices))
    }

    fn count(&mut self) -> Result<usize> {
        let mut n = String::new();
        while let Some(c) = self.0.next_if(char::is_ascii_digit) {
            n.push(c);
        }
        let count = n.parse::<usize>()?;
        if count > MAX_STATES {
            return Err("repetition too large".into());
        }
        Ok(count)
    }

    fn take(&mut self, c: char) -> bool {
        self.0.next_if_eq(&c).is_some()
    }

    fn literal(&mut self, c: char) -> Result<char> {
        if c != '\\' {
            return Ok(c);
        }
        let escaped = self.0.next().ok_or("incomplete escape")?;
        Ok(match escaped {
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            'f' => '\x0c',
            'v' => '\x0b',
            'x' | 'u' => {
                let mut n = 0;
                for _ in 0..if escaped == 'x' { 2 } else { 4 } {
                    n = n * 16
                        + self
                            .0
                            .next()
                            .and_then(|c| c.to_digit(16))
                            .ok_or("invalid hex escape")?;
                }
                char::from_u32(n).ok_or("invalid character")?
            }
            c if c.is_ascii_punctuation() => c,
            _ => return Err("unsupported pattern escape".into()),
        })
    }

    fn class(&mut self) -> Result<Class> {
        let negated = self.take('^');
        let mut ranges = Vec::new();
        while !self.take(']') {
            let ch = self.0.next().ok_or("unclosed character class")?;
            let start = self.literal(ch)?;
            let end = if self.0.peek() == Some(&'-') && self.0.clone().nth(1) != Some(']') {
                self.0.next();
                let ch = self.0.next().ok_or("incomplete range")?;
                self.literal(ch)?
            } else {
                start
            };
            if end < start {
                return Err("reversed range".into());
            }
            ranges.push((start, end));
        }
        Ok(Class { negated, ranges })
    }
}

enum State {
    Accept,
    Split(usize, usize),
    Start(usize),
    End(usize),
    Consume(Class, usize),
}

pub(crate) struct Pattern {
    states: Vec<State>,
    start: usize,
}

impl Pattern {
    pub(crate) fn new(text: &str) -> Result<Self> {
        if text.len() > MAX_STATES {
            return Err("pattern too long".into());
        }
        let mut parser = Parser(text.chars().peekable());
        let expr = parser.parse(0)?;
        if parser.0.next().is_some() {
            return Err("unexpected closing parenthesis".into());
        }
        let mut machine = Self {
            states: vec![State::Accept],
            start: 0,
        };
        let mut budget = MAX_STATES * 4;
        machine.start = machine.compile(&expr, 0, &mut budget)?;
        Ok(machine)
    }

    fn push(&mut self, state: State) -> Result<usize> {
        if self.states.len() >= MAX_STATES {
            return Err("pattern has too many states".into());
        }
        self.states.push(state);
        Ok(self.states.len() - 1)
    }

    fn compile(&mut self, expr: &Expr, mut next: usize, budget: &mut usize) -> Result<usize> {
        *budget = budget.checked_sub(1).ok_or("pattern expansion limit")?;
        match expr {
            Expr::Start => self.push(State::Start(next)),
            Expr::End => self.push(State::End(next)),
            Expr::Consume(class) => self.push(State::Consume(class.clone(), next)),
            Expr::Sequence(terms) => {
                for term in terms.iter().rev() {
                    next = self.compile(term, next, budget)?;
                }
                Ok(next)
            }
            Expr::Choice(arms) => {
                let mut branches = arms.iter();
                let mut start =
                    self.compile(branches.next().ok_or("empty choice")?, next, budget)?;
                for branch in branches {
                    let alternative = self.compile(branch, next, budget)?;
                    start = self.push(State::Split(start, alternative))?;
                }
                Ok(start)
            }
            Expr::Repeat(body, min, max) => {
                if let Some(max) = max {
                    for _ in *min..*max {
                        let start = self.compile(body, next, budget)?;
                        next = self.push(State::Split(start, next))?;
                    }
                } else {
                    let fork = self.push(State::Accept)?;
                    let start = self.compile(body, fork, budget)?;
                    self.states[fork] = State::Split(start, next);
                    next = fork;
                }
                for _ in 0..*min {
                    next = self.compile(body, next, budget)?;
                }
                Ok(next)
            }
        }
    }

    pub(crate) fn matches(&self, text: &str) -> bool {
        let mut seen = vec![usize::MAX; self.states.len()];
        let mut active = Vec::new();
        let mut next = Vec::new();
        for (pos, c) in text.chars().map(Some).chain([None]).enumerate() {
            // JSON Schema patterns are searches unless explicitly anchored.
            active.push(self.start);
            while let Some(i) = active.pop() {
                if seen[i] == pos {
                    continue;
                }
                seen[i] = pos;
                match &self.states[i] {
                    State::Accept => return true,
                    State::Split(a, b) => active.extend([*a, *b]),
                    State::Start(target) => {
                        if pos == 0 {
                            active.push(*target);
                        }
                    }
                    State::End(target) => {
                        if c.is_none() {
                            active.push(*target);
                        }
                    }
                    State::Consume(class, target) => {
                        if c.is_some_and(|ch| class.accepts(ch)) {
                            next.push(*target);
                        }
                    }
                }
            }
            std::mem::swap(&mut active, &mut next);
        }
        false
    }
}

// Reflection needs a matching string even when a schema author changes a
// range or length. Walk the compiled graph once to find an accepting path.
#[cfg(test)]
impl Pattern {
    pub(crate) fn example(&self) -> Result<String> {
        let mut pending = std::collections::VecDeque::from([(self.start, String::new())]);
        let mut seen = vec![false; self.states.len()];
        while let Some((i, mut prefix)) = pending.pop_front() {
            if std::mem::replace(&mut seen[i], true) {
                continue;
            }
            match &self.states[i] {
                State::Accept => {
                    if self.matches(&prefix) {
                        return Ok(prefix);
                    }
                }
                State::Start(next) | State::End(next) => pending.push_back((*next, prefix)),
                State::Split(a, b) => {
                    pending.push_back((*a, prefix.clone()));
                    pending.push_back((*b, prefix));
                }
                State::Consume(class, next) => {
                    if let Some(ch) = (' '..='~')
                        .chain(class.ranges.iter().map(|r| r.0))
                        .find(|&c| class.accepts(c))
                    {
                        prefix.push(ch);
                        pending.push_back((*next, prefix));
                    }
                }
            }
        }
        Err("no matching sample for schema pattern".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn search_anchors_cycles_and_limits() -> Result {
        assert!(Pattern::new(r"(foo|b[ar]+)\d{2,3}")?.matches("🥝bar33!"));
        assert!(!Pattern::new(r"^/[^\x00-\x1f]*$")?.matches("/x\n"));
        assert!(Pattern::new(r"^(a?)*$")?.matches("aaaa"));
        assert!(!Pattern::new(r"^(a|aa)+$")?.matches(&format!("{}!", "a".repeat(100_000))));
        for bad in [
            r"(x)\1",
            "(?=x)",
            "[",
            "(a",
            "[z-a]",
            "a{2,1}",
            "(a{1024}){1024}",
            "((){4096}){4096}",
        ] {
            assert!(Pattern::new(bad).is_err(), "{bad}");
        }
        Ok(())
    }
}
