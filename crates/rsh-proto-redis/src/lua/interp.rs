//! The evaluator: a walk of the tree with a budget of steps and of memory.
//!
//! A step is a statement or an expression. Work whose size the script chooses is charged in
//! steps too: one for [`STEP_BYTES`] bytes hashed, compared or copied, and one for
//! [`STEP_ENTRIES`] entries walked, so that the budget bounds the time of a run and not only
//! the number of things evaluated. The clock of [`Limits`] is the backstop.

use std::cell::{Cell as Counter, RefCell};
use std::rc::Rc;

use super::parse::{Binary, Block, Body, Expr, Field, Name, Node, Numeric, Stat, Unary};
use super::value::{Cell, Closure, Table, Val, format_g};
use super::{Host, Limits, fill};
use crate::data_types::LuaSpec;

/// How a call names its function: a variable, a field of constant name, or a method.
pub(super) struct Site {
    /// `None`: the call has no name the reference knows.
    pub name: Option<Name>,
    pub method: bool,
}

impl Site {
    fn of(callee: &Node) -> Self {
        let name = match &callee.e {
            Expr::Name(name) => Some(Rc::clone(name)),
            Expr::Index(_, key) => match &key.e {
                Expr::Str(s) => Some(Rc::clone(s)),
                _ => None,
            },
            _ => None,
        };
        Site {
            name,
            method: false,
        }
    }
}

/// Deepest nesting of blocks, expressions and calls that is walked. Every recursive path of
/// the walk counts one, a call of a library function [`BUILTIN_DEPTH`], and an unoptimised
/// build takes up to 7 KiB of the script thread's 8 MiB stack for each one counted.
const MAX_DEPTH: u32 = 600;
/// What a call of a library function counts: one that calls back into the script (`pcall`,
/// `tostring` with `__tostring`, `table.sort`) takes up to 18 KiB of stack.
const BUILTIN_DEPTH: u32 = 3;
/// Deepest nesting of calls of the script's own functions.
const MAX_CALLS: u32 = 200;
/// What one table, closure or table entry is counted as against the memory budget.
const OVERHEAD: usize = 48;
/// Bytes hashed, compared or copied that count as one step.
pub(super) const STEP_BYTES: usize = 64;
/// Entries of a list walked that count as one step.
pub(super) const STEP_ENTRIES: usize = 16;
/// Steps between two looks at the clock.
const CLOCK_EVERY: u64 = 256;
/// `LFIELDS_PER_FLUSH`: the items of a constructor stored together.
const ITEMS_PER_FLUSH: usize = 50;

/// The size a constructor asks for: rounded up to what one byte of the instruction can say
/// (`luaO_fb2int(luaO_int2fb(n))`).
fn size_hint(n: usize) -> usize {
    let (mut x, mut e) = (n, 0u32);
    while x >= 16 {
        x = (x + 1) >> 1;
        e += 1;
    }
    x << e.min(31)
}

/// Why a script stops.
pub(super) enum Fail {
    /// A Lua error raised at `line`.
    Raise { value: Val, line: u32 },
    /// Something the reference would do that is not reproduced.
    Unsupported,
    /// The steps or the memory are used up.
    Budget,
}

pub(super) type Run<T> = Result<T, Fail>;

enum Flow {
    Normal,
    Break,
    Return(Vec<Val>),
}

#[derive(Default)]
pub(super) struct Frame {
    locals: Vec<(Name, Cell)>,
    upvalues: Rc<Vec<(Name, Cell)>>,
    varargs: Vec<Val>,
    /// Line this function was called at by another of the script; 0: it was not.
    pub call_line: u32,
}

/// Where a name is bound.
enum Binding {
    Local(Cell),
    Upvalue(Cell),
    Global,
}

pub(super) struct Interp<'a> {
    pub spec: &'a LuaSpec,
    pub host: &'a mut dyn Host,
    /// `user_script` or `user_function`.
    pub chunk: &'a str,
    pub tables: Vec<Table>,
    pub funcs: Vec<Closure>,
    pub globals: usize,
    /// The table whose fields strings have as methods.
    pub string_lib: Option<usize>,
    /// The metatable of strings, made when a script asks for it.
    pub string_meta: Option<usize>,
    pub frame: Frame,
    /// Line of what is being evaluated.
    pub line: u32,
    steps: Counter<u64>,
    /// Steps at which the clock is looked at again.
    clock_at: Counter<u64>,
    memory: Counter<usize>,
    limits: Limits<'a>,
    depth: u32,
    calls: u32,
    /// The builtin that runs was not called by a line of the script, so its errors carry no
    /// position.
    pub from_c: bool,
    /// How the script names the function it is about to call, for the errors of a builtin.
    pub site: Option<Site>,
    /// `redis.setresp(3)` was called.
    pub resp3: bool,
    /// The functions a library that loads has registered.
    pub registered: Vec<(super::Registration, Val)>,
}

impl<'a> Interp<'a> {
    pub(super) fn new(
        spec: &'a LuaSpec,
        host: &'a mut dyn Host,
        chunk: &'a str,
        limits: Limits<'a>,
    ) -> Self {
        Interp {
            spec,
            host,
            chunk,
            tables: vec![Table::default()],
            funcs: Vec::new(),
            globals: 0,
            string_lib: None,
            string_meta: None,
            frame: Frame::default(),
            line: 1,
            steps: Counter::new(0),
            clock_at: Counter::new(CLOCK_EVERY),
            memory: Counter::new(0),
            limits,
            depth: 0,
            calls: 0,
            from_c: false,
            site: None,
            resp3: false,
            registered: Vec::new(),
        }
    }

    /// How deep the walk is, for `pcall` to restore.
    pub(super) fn depths(&self) -> (u32, u32) {
        (self.depth, self.calls)
    }

    pub(super) fn restore(&mut self, (depth, calls): (u32, u32)) {
        self.depth = depth;
        self.calls = calls;
    }

    // Budgets -----------------------------------------------------------------------------

    pub(super) fn step(&self, n: usize) -> Run<()> {
        let steps = self
            .steps
            .get()
            .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        self.steps.set(steps);
        if steps > self.limits.steps {
            return Err(Fail::Budget);
        }
        if steps >= self.clock_at.get() {
            self.clock_at.set(steps.saturating_add(CLOCK_EVERY));
            self.check_time()?;
        }
        Ok(())
    }

    /// The wall-clock backstop: what is asked before something that takes its time.
    pub(super) fn check_time(&self) -> Run<()> {
        match self.limits.clock {
            Some(clock) if clock.expired() => Err(Fail::Budget),
            _ => Ok(()),
        }
    }

    /// Charges `bytes` hashed, compared or copied.
    pub(super) fn scan(&self, bytes: usize) -> Run<()> {
        self.step(bytes / STEP_BYTES)
    }

    /// Charges the hashing of a key that is a string.
    pub(super) fn scan_key(&self, key: &Val) -> Run<()> {
        match key {
            Val::Str(s) => self.scan(s.len()),
            _ => Ok(()),
        }
    }

    /// The number a value is or reads as; reading a string is charged.
    pub(super) fn number_of(&self, v: &Val) -> Run<Option<f64>> {
        self.scan_key(v)?;
        Ok(Self::coerce(v))
    }

    pub(super) fn charge(&self, bytes: usize) -> Run<()> {
        let memory = self.memory.get().saturating_add(bytes);
        self.memory.set(memory);
        if memory > self.limits.memory {
            return Err(Fail::Budget);
        }
        Ok(())
    }

    /// Room left in the memory budget.
    pub(super) fn room(&self) -> usize {
        self.limits.memory.saturating_sub(self.memory.get())
    }

    pub(super) fn string(&mut self, s: &[u8]) -> Run<Val> {
        self.charge(s.len().saturating_add(OVERHEAD))?;
        Ok(Val::Str(Rc::from(s)))
    }

    pub(super) fn table(&mut self, t: Table) -> Run<usize> {
        let entries = t
            .array
            .len()
            .saturating_add(t.hash_size())
            .saturating_add(1);
        self.charge(entries.saturating_mul(OVERHEAD))?;
        self.tables.push(t);
        Ok(self.tables.len() - 1)
    }

    pub(super) fn list(&mut self, items: Vec<Val>) -> Run<Val> {
        Ok(Val::Table(self.table(Table::of_items(items))?))
    }

    pub(super) fn get_table(&self, i: usize) -> Run<&Table> {
        self.tables.get(i).ok_or(Fail::Unsupported)
    }

    pub(super) fn set_raw(&mut self, table: usize, key: &Val, value: Val) -> Run<()> {
        self.charge(OVERHEAD)?;
        self.scan_key(key)?;
        let t = self.tables.get_mut(table).ok_or(Fail::Unsupported)?;
        let kept = t.set(key, value);
        let work = t.take_work();
        self.step(work / STEP_ENTRIES)?;
        if kept {
            Ok(())
        } else {
            let m = if matches!(key, Val::Nil) {
                &self.spec.runtime.nil_index
            } else {
                &self.spec.runtime.nan_index
            };
            let m = m.clone().into_bytes();
            Err(self.raise(&m))
        }
    }

    // Errors ------------------------------------------------------------------------------

    /// The message with the position the interpreter puts before it.
    pub(super) fn positioned(&self, line: u32, message: &[u8]) -> Val {
        Val::str(fill(
            &self.spec.position,
            &[
                ("chunk", self.chunk.as_bytes()),
                ("line", line.to_string().as_bytes()),
                ("message", message),
            ],
        ))
    }

    /// An error of the interpreter itself.
    pub(super) fn raise(&self, message: &[u8]) -> Fail {
        // A message can carry a name as long as the script makes it.
        if self.charge(message.len()).is_err() {
            return Fail::Budget;
        }
        let value = if self.from_c {
            Val::str(message)
        } else {
            self.positioned(self.line, message)
        };
        Fail::Raise {
            value,
            line: self.line,
        }
    }

    /// An error the reference raises inside a library, which it never positions.
    pub(super) fn raise_bare(&self, message: &[u8]) -> Fail {
        if self.charge(message.len()).is_err() {
            return Fail::Budget;
        }
        Fail::Raise {
            value: Val::str(message),
            line: self.line,
        }
    }

    /// An error of a function of the server: a table with the whole reply text.
    pub(super) fn raise_reply(&mut self, text: &str) -> Fail {
        match self.error_table(text.as_bytes()) {
            Ok(value) => Fail::Raise {
                value,
                line: self.line,
            },
            Err(f) => f,
        }
    }

    pub(super) fn error_table(&mut self, text: &[u8]) -> Run<Val> {
        self.field_table("err", text)
    }

    pub(super) fn field_table(&mut self, field: &str, text: &[u8]) -> Run<Val> {
        let mut t = Table::default();
        let v = self.string(text)?;
        t.set(&Val::str(field), v);
        Ok(Val::Table(self.table(t)?))
    }

    /// `local 'x' (a nil value)` for the operand `node` holding `value`.
    fn describe(&self, node: Option<&Node>, value: &Val) -> Vec<u8> {
        let ty = value.type_name();
        let named = node.and_then(|n| match &n.e {
            Expr::Name(name) => Some((
                match self.binding(name).0 {
                    Binding::Local(_) => "local",
                    Binding::Upvalue(_) => "upvalue",
                    Binding::Global => "global",
                },
                name.to_vec(),
            )),
            Expr::Index(_, key) => Some((
                "field",
                match &key.e {
                    Expr::Str(s) => s.to_vec(),
                    _ => b"?".to_vec(),
                },
            )),
            _ => None,
        });
        match named {
            Some((kind, name)) => self.named(kind, &name, ty),
            None => fill(&self.spec.runtime.value, &[("type", ty.as_bytes())]),
        }
    }

    fn named(&self, kind: &str, name: &[u8], ty: &str) -> Vec<u8> {
        fill(
            &self.spec.runtime.named_value,
            &[
                ("kind", kind.as_bytes()),
                ("name", name),
                ("type", ty.as_bytes()),
            ],
        )
    }

    fn operand_error(&self, template: &str, what: &[u8]) -> Fail {
        self.raise(&fill(template, &[("what", what)]))
    }

    // Names -------------------------------------------------------------------------------

    /// Where `name` is bound, and how many entries were walked to find it. The compiler
    /// gives every occurrence of a name the same allocation, so that one is compared.
    fn binding(&self, name: &Name) -> (Binding, usize) {
        let (locals, upvalues) = (&self.frame.locals, self.frame.upvalues.as_ref());
        if let Some((walked, (_, c))) = locals
            .iter()
            .rev()
            .enumerate()
            .find(|(_, (n, _))| Rc::ptr_eq(n, name))
        {
            return (Binding::Local(Rc::clone(c)), walked);
        }
        if let Some((walked, (_, c))) = upvalues
            .iter()
            .rev()
            .enumerate()
            .find(|(_, (n, _))| Rc::ptr_eq(n, name))
        {
            let walked = walked.saturating_add(locals.len());
            return (Binding::Upvalue(Rc::clone(c)), walked);
        }
        (Binding::Global, locals.len().saturating_add(upvalues.len()))
    }

    fn bound(&self, name: &Name) -> Run<Binding> {
        let (binding, walked) = self.binding(name);
        self.step(walked / STEP_ENTRIES)?;
        Ok(binding)
    }

    fn read_name(&mut self, name: &Name) -> Run<Val> {
        match self.bound(name)? {
            Binding::Local(c) | Binding::Upvalue(c) => Ok(c.borrow().clone()),
            Binding::Global => {
                let key = Val::Str(Rc::clone(name));
                self.strict_read(self.globals, &key)
            }
        }
    }

    fn strict_read(&mut self, table: usize, key: &Val) -> Run<Val> {
        self.scan_key(key)?;
        let t = self.get_table(table)?;
        let v = t.get(key);
        if t.strict && matches!(v, Val::Nil) {
            let name = match key {
                Val::Str(s) => s.to_vec(),
                Val::Num(n) => format_g(*n, 14).into_bytes(),
                _ => return Err(Fail::Unsupported),
            };
            let m = fill(&self.spec.runtime.nonexistent_global, &[("name", &name)]);
            return Err(self.raise(&m));
        }
        Ok(v)
    }

    fn define(&mut self, name: &Name, value: Val) -> Run<()> {
        self.charge(OVERHEAD)?;
        self.frame
            .locals
            .push((Rc::clone(name), Rc::new(RefCell::new(value))));
        Ok(())
    }

    // Statements --------------------------------------------------------------------------

    fn enter(&mut self) -> Run<()> {
        self.descend(1)
    }

    fn leave(&mut self) {
        self.ascend(1);
    }

    fn descend(&mut self, levels: u32) -> Run<()> {
        self.depth = self.depth.saturating_add(levels);
        if self.depth > MAX_DEPTH {
            return Err(Fail::Unsupported);
        }
        Ok(())
    }

    fn ascend(&mut self, levels: u32) {
        self.depth = self.depth.saturating_sub(levels);
    }

    /// Runs the statements of `block` in the current scope.
    fn statements(&mut self, block: &Block) -> Run<Flow> {
        self.enter()?;
        let mut flow = Flow::Normal;
        for (line, s) in &block.0 {
            self.line = *line;
            self.step(1)?;
            flow = self.statement(s)?;
            if !matches!(flow, Flow::Normal) {
                break;
            }
        }
        self.leave();
        Ok(flow)
    }

    fn block(&mut self, block: &Block) -> Run<Flow> {
        let mark = self.frame.locals.len();
        let flow = self.statements(block);
        self.frame.locals.truncate(mark);
        flow
    }

    fn statement(&mut self, s: &Stat) -> Run<Flow> {
        match s {
            Stat::Local(names, values) => {
                let mut values = self.explist(values)?.into_iter();
                for n in names {
                    let v = values.next().unwrap_or(Val::Nil);
                    self.define(n, v)?;
                }
            }
            Stat::Assign(targets, values) => self.assign(targets, values)?,
            Stat::Call(call) => {
                self.eval_multi(call)?;
            }
            Stat::Do(body) => return self.block(body),
            Stat::While(cond, body) => loop {
                if !self.eval(cond)?.truthy() {
                    break;
                }
                match self.block(body)? {
                    Flow::Normal => {}
                    Flow::Break => break,
                    r @ Flow::Return(_) => return Ok(r),
                }
            },
            Stat::Repeat(body, cond) => loop {
                let mark = self.frame.locals.len();
                let flow = self.statements(body)?;
                let done = match flow {
                    Flow::Normal => self.eval(cond)?.truthy(),
                    Flow::Break => true,
                    r @ Flow::Return(_) => return Ok(r),
                };
                self.frame.locals.truncate(mark);
                if done {
                    break;
                }
            },
            Stat::If(arms, otherwise) => {
                for (cond, body) in arms {
                    if self.eval(cond)?.truthy() {
                        return self.block(body);
                    }
                }
                if let Some(body) = otherwise {
                    return self.block(body);
                }
            }
            Stat::Numeric(for_) => return self.numeric(for_),
            Stat::Generic(for_) => return self.generic(&for_.vars, &for_.exprs, &for_.body),
            Stat::LocalFunction(name, f) => {
                // The function sees its own name.
                self.define(name, Val::Nil)?;
                let f = self.closure(f)?;
                if let Some((_, c)) = self.frame.locals.last() {
                    *c.borrow_mut() = f;
                }
            }
            Stat::Function(target, f) => {
                let f = self.closure(f)?;
                self.store(target, f)?;
            }
            Stat::Return(values) => return Ok(Flow::Return(self.explist(values)?)),
            Stat::Break => return Ok(Flow::Break),
        }
        Ok(Flow::Normal)
    }

    fn numeric(&mut self, for_: &Numeric) -> Run<Flow> {
        let Numeric {
            var,
            start,
            stop,
            step,
            body,
        } = for_;
        let line = self.line;
        let mut at = self.eval(start)?;
        let limit = self.eval(stop)?;
        let by = match step {
            Some(e) => self.eval(e)?,
            None => Val::Num(1.0),
        };
        self.line = line;
        for v in [&at, &limit, &by] {
            self.scan_key(v)?;
        }
        let number = |v: &Val, m: &str| Self::coerce(v).ok_or_else(|| m.to_owned());
        let r = &self.spec.runtime;
        let parts = number(&at, &r.for_initial)
            .and_then(|a| Ok((a, number(&limit, &r.for_limit)?, number(&by, &r.for_step)?)));
        let (mut i, limit, by) = match parts {
            Ok(p) => p,
            Err(m) => return Err(self.raise(m.as_bytes())),
        };
        while (by > 0.0 && i <= limit) || (by <= 0.0 && i >= limit) {
            self.step(1)?;
            at = Val::Num(i);
            let mark = self.frame.locals.len();
            self.define(var, at.clone())?;
            let flow = self.block(body);
            self.frame.locals.truncate(mark);
            match flow? {
                Flow::Normal => {}
                Flow::Break => break,
                r @ Flow::Return(_) => return Ok(r),
            }
            i += by;
        }
        Ok(Flow::Normal)
    }

    fn generic(&mut self, vars: &[Name], exprs: &[Node], body: &Block) -> Run<Flow> {
        let line = self.line;
        let mut parts = self.explist(exprs)?.into_iter();
        let f = parts.next().unwrap_or(Val::Nil);
        let state = parts.next().unwrap_or(Val::Nil);
        let mut control = parts.next().unwrap_or(Val::Nil);
        loop {
            self.step(1)?;
            self.line = line;
            if !matches!(f, Val::Function(_) | Val::Builtin(_)) {
                let what = self.describe(None, &f);
                return Err(self.operand_error(&self.spec.runtime.call, &what));
            }
            let mut got = self
                .call(&f, vec![state.clone(), control.clone()], true)?
                .into_iter();
            let first = got.next().unwrap_or(Val::Nil);
            if matches!(first, Val::Nil) {
                return Ok(Flow::Normal);
            }
            control = first.clone();
            let mark = self.frame.locals.len();
            let mut got = std::iter::once(first).chain(got);
            for v in vars {
                let value = got.next().unwrap_or(Val::Nil);
                self.define(v, value)?;
            }
            let flow = self.block(body);
            self.frame.locals.truncate(mark);
            match flow? {
                Flow::Normal => {}
                Flow::Break => return Ok(Flow::Normal),
                r @ Flow::Return(_) => return Ok(r),
            }
        }
    }

    fn assign(&mut self, targets: &[Node], values: &[Node]) -> Run<()> {
        // The tables and keys are evaluated before anything is stored.
        let mut places = Vec::with_capacity(targets.len());
        for t in targets {
            places.push(match &t.e {
                Expr::Index(obj, key) => Some((self.eval(obj)?, self.eval(key)?)),
                _ => None,
            });
        }
        let mut values = self.explist(values)?.into_iter();
        for (target, place) in targets.iter().zip(places) {
            let v = values.next().unwrap_or(Val::Nil);
            self.line = target.line;
            match (&target.e, place) {
                (Expr::Name(n), _) => self.write_name(n, v)?,
                (Expr::Index(obj, _), Some((o, k))) => self.set_index(obj, &o, &k, v)?,
                _ => return Err(Fail::Unsupported),
            }
        }
        Ok(())
    }

    fn write_name(&mut self, name: &Name, v: Val) -> Run<()> {
        match self.bound(name)? {
            Binding::Local(c) | Binding::Upvalue(c) => {
                *c.borrow_mut() = v;
                Ok(())
            }
            Binding::Global => {
                let m = self.spec.runtime.readonly.clone();
                Err(self.raise(m.as_bytes()))
            }
        }
    }

    /// `function a.b()`.
    fn store(&mut self, target: &Node, v: Val) -> Run<()> {
        match &target.e {
            Expr::Name(n) => self.write_name(n, v),
            Expr::Index(obj, key) => {
                let o = self.eval(obj)?;
                let k = self.eval(key)?;
                self.line = target.line;
                self.set_index(obj, &o, &k, v)
            }
            _ => Err(Fail::Unsupported),
        }
    }

    fn set_index(&mut self, obj: &Node, o: &Val, k: &Val, v: Val) -> Run<()> {
        let Val::Table(t) = o else {
            let what = self.describe(Some(obj), o);
            return Err(self.operand_error(&self.spec.runtime.index, &what));
        };
        let mut at = *t;
        for _ in 0..100 {
            let table = self.get_table(at)?;
            if table.readonly {
                let m = self.spec.runtime.readonly.clone();
                return Err(self.raise(m.as_bytes()));
            }
            if table.meta.is_none() || !matches!(table.get(k), Val::Nil) {
                return self.set_raw(at, k, v);
            }
            match self.metamethod(at, "__newindex")? {
                Val::Nil => return self.set_raw(at, k, v),
                Val::Table(next) => at = next,
                f @ (Val::Function(_) | Val::Builtin(_)) => {
                    // The reference makes the key's place before it looks for the method.
                    if !matches!(k, Val::Nil) && !matches!(k, Val::Num(n) if n.is_nan()) {
                        self.set_raw(at, k, Val::Nil)?;
                    }
                    self.call(&f, vec![Val::Table(at), k.clone(), v], false)?;
                    return Ok(());
                }
                other => {
                    let what = self.describe(None, &other);
                    return Err(self.operand_error(&self.spec.runtime.index, &what));
                }
            }
            self.step(1)?;
        }
        Err(Fail::Unsupported)
    }

    // Expressions -------------------------------------------------------------------------

    fn closure(&mut self, body: &Rc<Body>) -> Run<Val> {
        let mut upvalues: Vec<(Name, Cell)> = self.frame.upvalues.as_ref().clone();
        upvalues.extend(self.frame.locals.iter().cloned());
        self.charge(upvalues.len().saturating_add(1).saturating_mul(OVERHEAD))?;
        self.step(upvalues.len())?;
        self.funcs.push(Closure {
            body: Rc::clone(body),
            upvalues: Rc::new(upvalues),
        });
        Ok(Val::Function(self.funcs.len() - 1))
    }

    pub(super) fn explist(&mut self, nodes: &[Node]) -> Run<Vec<Val>> {
        let mut out = Vec::new();
        for (i, n) in nodes.iter().enumerate() {
            if i + 1 == nodes.len() {
                out.extend(self.eval_multi(n)?);
            } else {
                out.push(self.eval(n)?);
            }
        }
        Ok(out)
    }

    /// The values of an expression that can have several.
    fn eval_multi(&mut self, node: &Node) -> Run<Vec<Val>> {
        match &node.e {
            Expr::Call(f, args) => {
                self.enter()?;
                self.step(1)?;
                let function = self.eval(f)?;
                let args = self.explist(args)?;
                self.line = node.line;
                if !self.callable(&function) {
                    let what = self.describe(Some(f), &function);
                    return Err(self.operand_error(&self.spec.runtime.call, &what));
                }
                self.site = Some(Site::of(f));
                let r = self.call(&function, args, true);
                self.line = node.line;
                self.leave();
                r
            }
            Expr::Method(obj, name, args) => {
                self.enter()?;
                self.step(1)?;
                let object = self.eval(obj)?;
                self.line = node.line;
                let key = Val::Str(Rc::clone(name));
                let function = self.index(Some(obj), &object, &key)?;
                let mut all = vec![object];
                all.extend(self.explist(args)?);
                self.line = node.line;
                if !self.callable(&function) {
                    let what = self.named("method", name, function.type_name());
                    return Err(self.operand_error(&self.spec.runtime.call, &what));
                }
                self.site = Some(Site {
                    name: Some(Rc::clone(name)),
                    method: true,
                });
                let r = self.call(&function, all, true);
                self.line = node.line;
                self.leave();
                r
            }
            Expr::Vararg => {
                self.step(self.frame.varargs.len() / STEP_ENTRIES)?;
                Ok(self.frame.varargs.clone())
            }
            _ => Ok(vec![self.eval(node)?]),
        }
    }

    fn eval(&mut self, node: &Node) -> Run<Val> {
        self.step(1)?;
        Ok(match &node.e {
            Expr::Nil => Val::Nil,
            Expr::True => Val::Bool(true),
            Expr::False => Val::Bool(false),
            Expr::Num(n) => Val::Num(*n),
            Expr::Str(s) => Val::Str(Rc::clone(s)),
            Expr::Name(n) => {
                self.line = node.line;
                self.read_name(n)?
            }
            Expr::Call(..) | Expr::Method(..) | Expr::Vararg => self
                .eval_multi(node)?
                .into_iter()
                .next()
                .unwrap_or(Val::Nil),
            Expr::Paren(inner) => {
                self.enter()?;
                let v = self.eval(inner)?;
                self.leave();
                v
            }
            Expr::Function(body) => self.closure(body)?,
            Expr::Index(obj, key) => {
                self.enter()?;
                let o = self.eval(obj)?;
                let k = self.eval(key)?;
                self.line = node.line;
                let v = self.index(Some(obj), &o, &k)?;
                self.leave();
                v
            }
            Expr::Table(fields) => {
                self.enter()?;
                let v = self.constructor(fields)?;
                self.leave();
                v
            }
            Expr::Unary(op, inner) => {
                self.enter()?;
                let v = self.eval(inner)?;
                self.line = node.line;
                let v = self.unary(*op, inner, &v)?;
                self.leave();
                v
            }
            Expr::Binary(op, left, right) => {
                self.enter()?;
                let a = self.eval(left)?;
                let v = match op {
                    Binary::And if !a.truthy() => a,
                    Binary::Or if a.truthy() => a,
                    Binary::And | Binary::Or => self.eval(right)?,
                    _ => {
                        let b = self.eval(right)?;
                        self.line = node.line;
                        self.binary(*op, (left, &a), (right, &b))?
                    }
                };
                self.leave();
                v
            }
        })
    }

    /// A table constructor: its sizes are those of its items and keys as written (`OP_NEWTABLE`),
    /// a key is set where it stands and the items fifty at a time (`OP_SETLIST`).
    fn constructor(&mut self, fields: &[Field]) -> Run<Val> {
        let many = matches!(
            fields.last(),
            Some(Field::Item(e))
                if matches!(e.e, Expr::Call(..) | Expr::Method(..) | Expr::Vararg)
        );
        let items = fields
            .iter()
            .filter(|f| matches!(f, Field::Item(_)))
            .count();
        let keyed = fields.len().saturating_sub(items);
        let items = items.saturating_sub(usize::from(many));
        let id = self.table(Table::with_sizes(size_hint(items), size_hint(keyed)))?;
        let mut pending = Vec::new();
        let mut stored = 0usize;
        for (i, f) in fields.iter().enumerate() {
            match f {
                Field::Keyed(k, v) => {
                    let k = self.eval(k)?;
                    let v = self.eval(v)?;
                    self.set_raw(id, &k, v)?;
                }
                Field::Item(e) => {
                    let values = if i + 1 == fields.len() {
                        self.eval_multi(e)?
                    } else {
                        vec![self.eval(e)?]
                    };
                    for v in values {
                        self.charge(OVERHEAD)?;
                        self.step(1)?;
                        pending.push(v);
                    }
                    if pending.len() >= ITEMS_PER_FLUSH {
                        stored = self.store_items(id, stored, &mut pending)?;
                    }
                }
            }
        }
        self.store_items(id, stored, &mut pending)?;
        Ok(Val::Table(id))
    }

    /// Puts the pending items of a constructor after the `stored` ones.
    fn store_items(&mut self, id: usize, stored: usize, pending: &mut Vec<Val>) -> Run<usize> {
        let last = stored.saturating_add(pending.len());
        let t = self.tables.get_mut(id).ok_or(Fail::Unsupported)?;
        if last > t.array.len() {
            let hash = t.hash_size();
            t.resize(last, hash);
        }
        for (slot, v) in t.array.iter_mut().skip(stored).zip(pending.drain(..)) {
            *slot = v;
        }
        let work = t.take_work();
        self.step(work / STEP_ENTRIES)?;
        Ok(last)
    }

    pub(super) fn index(&mut self, obj: Option<&Node>, o: &Val, k: &Val) -> Run<Val> {
        match o {
            Val::Table(t) => self.table_index(*t, k),
            Val::Str(_) if self.string_lib.is_some() => {
                let lib = self.string_lib.unwrap_or_default();
                self.scan_key(k)?;
                Ok(self.get_table(lib)?.get(k))
            }
            _ => {
                let what = self.describe(obj, o);
                Err(self.operand_error(&self.spec.runtime.index, &what))
            }
        }
    }

    /// `t[k]` as a script reads it: what the table holds, else what its `__index` says.
    fn table_index(&mut self, table: usize, key: &Val) -> Run<Val> {
        let mut at = table;
        // As many tables as the reference follows (`MAXTAGLOOP`).
        for _ in 0..100 {
            let v = self.strict_read(at, key)?;
            if !matches!(v, Val::Nil) {
                return Ok(v);
            }
            match self.metamethod(at, "__index")? {
                Val::Nil => return Ok(Val::Nil),
                Val::Table(next) => at = next,
                f @ (Val::Function(_) | Val::Builtin(_)) => {
                    let out = self.call(&f, vec![Val::Table(at), key.clone()], false)?;
                    return Ok(out.into_iter().next().unwrap_or(Val::Nil));
                }
                other => return self.index(None, &other, key),
            }
            self.step(1)?;
        }
        Err(Fail::Unsupported)
    }

    /// The metamethod `name` of a table, `nil` without one.
    pub(super) fn metamethod(&self, table: usize, name: &str) -> Run<Val> {
        match self.get_table(table)?.meta {
            Some(m) => Ok(self.get_table(m)?.field(name)),
            None => Ok(Val::Nil),
        }
    }

    /// Whether one of the two values has a metamethod for an operator, none of which is
    /// run.
    fn has_event(&self, values: [&Val; 2], event: &str) -> bool {
        values.iter().any(
            |v| matches!(v, Val::Table(t) if !matches!(self.metamethod(*t, event), Ok(Val::Nil))),
        )
    }

    pub(super) fn callable(&self, f: &Val) -> bool {
        match f {
            Val::Function(_) | Val::Builtin(_) => true,
            Val::Table(t) => matches!(
                self.metamethod(*t, "__call"),
                Ok(Val::Function(_) | Val::Builtin(_))
            ),
            _ => false,
        }
    }

    /// The number a value is or reads as.
    pub(super) fn coerce(v: &Val) -> Option<f64> {
        match v {
            Val::Num(n) => Some(*n),
            Val::Str(s) => super::lex::str2number(s),
            _ => None,
        }
    }

    fn unary(&mut self, op: Unary, node: &Node, v: &Val) -> Run<Val> {
        match op {
            Unary::Not => Ok(Val::Bool(!v.truthy())),
            Unary::Neg => match self.number_of(v)? {
                Some(n) => Ok(Val::Num(-n)),
                None if self.has_event([v, v], "__unm") => Err(Fail::Unsupported),
                None => {
                    let what = self.describe(Some(node), v);
                    Err(self.operand_error(&self.spec.runtime.arithmetic, &what))
                }
            },
            Unary::Len => match v {
                #[allow(clippy::cast_precision_loss)]
                Val::Str(s) => Ok(Val::Num(s.len() as f64)),
                #[allow(clippy::cast_precision_loss)]
                Val::Table(t) => Ok(Val::Num(self.get_table(*t)?.len() as f64)),
                _ => {
                    let what = self.describe(Some(node), v);
                    Err(self.operand_error(&self.spec.runtime.length, &what))
                }
            },
        }
    }

    fn binary(&mut self, op: Binary, a: (&Node, &Val), b: (&Node, &Val)) -> Run<Val> {
        match op {
            Binary::Eq | Binary::Ne => {
                // Strings of the same length are compared to the end.
                if let (Val::Str(x), Val::Str(y)) = (a.1, b.1)
                    && x.len() == y.len()
                {
                    self.scan(x.len())?;
                }
                let same = a.1.same(b.1);
                if let (false, Val::Table(x), Val::Table(y)) = (same, a.1, b.1)
                    && [*x, *y]
                        .iter()
                        .any(|&t| !matches!(self.metamethod(t, "__eq"), Ok(Val::Nil)))
                {
                    return Err(Fail::Unsupported);
                }
                Ok(Val::Bool(same == (op == Binary::Eq)))
            }
            Binary::Lt => Ok(Val::Bool(self.less(a.1, b.1, false)?)),
            Binary::Le => Ok(Val::Bool(self.less(a.1, b.1, true)?)),
            // `a > b` is `b < a`.
            Binary::Gt => Ok(Val::Bool(self.less(b.1, a.1, false)?)),
            Binary::Ge => Ok(Val::Bool(self.less(b.1, a.1, true)?)),
            Binary::Concat => {
                let mut parts = Vec::new();
                for (node, v) in [a, b] {
                    match v {
                        Val::Str(s) => parts.push(Rc::clone(s)),
                        Val::Num(n) => {
                            if n.is_nan() {
                                return Err(Fail::Unsupported);
                            }
                            parts.push(Rc::from(format_g(*n, 14).as_bytes()));
                        }
                        _ if self.has_event([a.1, b.1], "__concat") => {
                            return Err(Fail::Unsupported);
                        }
                        _ => {
                            let what = self.describe(Some(node), v);
                            return Err(self.operand_error(&self.spec.runtime.concatenate, &what));
                        }
                    }
                }
                let len = parts.iter().map(|p| p.len()).sum::<usize>();
                if len > self.room() {
                    return Err(Fail::Budget);
                }
                let joined = parts.concat();
                self.string(&joined)
            }
            Binary::Add | Binary::Sub | Binary::Mul | Binary::Div | Binary::Mod | Binary::Pow => {
                let (x, y) = (self.number_of(a.1)?, self.number_of(b.1)?);
                let (Some(x), Some(y)) = (x, y) else {
                    let event = match op {
                        Binary::Add => "__add",
                        Binary::Sub => "__sub",
                        Binary::Mul => "__mul",
                        Binary::Div => "__div",
                        Binary::Mod => "__mod",
                        _ => "__pow",
                    };
                    if self.has_event([a.1, b.1], event) {
                        return Err(Fail::Unsupported);
                    }
                    let (node, v) = if x.is_none() { a } else { b };
                    let what = self.describe(Some(node), v);
                    return Err(self.operand_error(&self.spec.runtime.arithmetic, &what));
                };
                Ok(Val::Num(match op {
                    Binary::Add => x + y,
                    Binary::Sub => x - y,
                    Binary::Mul => x * y,
                    Binary::Div => x / y,
                    Binary::Mod => x - (x / y).floor() * y,
                    _ => x.powf(y),
                }))
            }
            Binary::And | Binary::Or => Err(Fail::Unsupported),
        }
    }

    /// `a < b`, or `a <= b`.
    pub(super) fn less(&mut self, a: &Val, b: &Val, or_equal: bool) -> Run<bool> {
        match (a, b) {
            (Val::Num(x), Val::Num(y)) => Ok(if or_equal { x <= y } else { x < y }),
            (Val::Str(x), Val::Str(y)) => {
                self.scan(x.len().min(y.len()))?;
                Ok(if or_equal { x <= y } else { x < y })
            }
            _ if self.has_event([a, b], "__lt") || self.has_event([a, b], "__le") => {
                Err(Fail::Unsupported)
            }
            _ => {
                let (x, y) = (a.type_name(), b.type_name());
                let r = &self.spec.runtime;
                let m = if x == y {
                    fill(&r.compare_same, &[("type", x.as_bytes())])
                } else {
                    fill(
                        &r.compare_mixed,
                        &[("type", x.as_bytes()), ("other", y.as_bytes())],
                    )
                };
                Err(self.raise(&m))
            }
        }
    }

    // Calls -------------------------------------------------------------------------------

    /// Calls a function; `from_lua`: the call is one the script wrote.
    pub(super) fn call(&mut self, f: &Val, args: Vec<Val>, from_lua: bool) -> Run<Vec<Val>> {
        // Every recursion through a call is counted here, whatever is called: a library
        // function can reach itself again through a metamethod.
        let levels = match f {
            Val::Builtin(_) => BUILTIN_DEPTH,
            _ => 1,
        };
        self.descend(levels)?;
        let out = self.call_nested(f, args, from_lua)?;
        self.ascend(levels);
        Ok(out)
    }

    fn call_nested(&mut self, f: &Val, args: Vec<Val>, from_lua: bool) -> Run<Vec<Val>> {
        match f {
            Val::Builtin(name) => {
                let name = Rc::clone(name);
                super::stdlib::call(self, &name, args, from_lua)
            }
            Val::Function(i) => {
                let c = self.funcs.get(*i).ok_or(Fail::Unsupported)?;
                let (body, upvalues) = (Rc::clone(&c.body), Rc::clone(&c.upvalues));
                self.calls = self.calls.saturating_add(1);
                if self.calls > MAX_CALLS {
                    return Err(Fail::Unsupported);
                }
                let mut args = args.into_iter();
                let mut locals = Vec::with_capacity(body.params.len());
                for p in &body.params {
                    let v = args.next().unwrap_or(Val::Nil);
                    self.charge(OVERHEAD)?;
                    locals.push((Rc::clone(p), Rc::new(RefCell::new(v))));
                }
                let frame = Frame {
                    locals,
                    upvalues,
                    varargs: if body.vararg {
                        args.collect()
                    } else {
                        Vec::new()
                    },
                    call_line: if from_lua { self.line } else { 0 },
                };
                let outer = std::mem::replace(&mut self.frame, frame);
                let line = self.line;
                let from_c = std::mem::replace(&mut self.from_c, false);
                let flow = self.statements(&body.block);
                self.from_c = from_c;
                self.frame = outer;
                self.calls -= 1;
                let flow = flow?;
                self.line = line;
                Ok(match flow {
                    Flow::Return(v) => v,
                    _ => Vec::new(),
                })
            }
            Val::Table(t) if self.callable(f) => {
                let method = self.metamethod(*t, "__call")?;
                if matches!(method, Val::Table(_)) {
                    return Err(Fail::Unsupported);
                }
                let mut all = vec![f.clone()];
                all.extend(args);
                self.call(&method, all, from_lua)
            }
            _ => {
                let what = self.describe(None, f);
                Err(self.operand_error(&self.spec.runtime.call, &what))
            }
        }
    }

    /// Runs the script; what it returns.
    pub(super) fn run(&mut self, block: &Block) -> Run<Vec<Val>> {
        Ok(match self.statements(block)? {
            Flow::Return(v) => v,
            _ => Vec::new(),
        })
    }
}
