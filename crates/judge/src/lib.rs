//! What the approver (ADR-0016) and the hub (ADR-0013) share about the judge: the one-line answer the judge prints
//! ([`wire`]), the parsing of the model client's event stream into it ([`stream`]), the text sent to the model
//! ([`input`]) and the list of protected subjects that are never auto-approved ([`rules`]). No model code, no I/O.

#![forbid(unsafe_code)]

pub mod input;
pub mod rules;
pub mod stream;
pub mod wire;

pub use input::{JudgeInput, MAX_INPUT, TooLarge, input, root_equivalent, sudo_input, sudo_redacted, sudo_unshowable};
pub use rules::{protected_in_args, protected_in_file};
pub use stream::{READ_TOOL, StreamError, parse_stream};
pub use wire::{FileRead, Judgement, LineError, MAX_LINE, Risk, Unread, UnreadWhy, encode_line, parse_line};
