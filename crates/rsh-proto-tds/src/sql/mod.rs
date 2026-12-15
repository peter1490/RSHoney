//! SQL text handling: a tolerant tokenizer, normalisation for matching, recognition of the
//! session-state statements, and heuristic classification. Nothing here executes anything.

pub mod classify;
pub mod lexer;
pub mod statements;
