use crate::json::{set, Reader, Writer, R};
use crate::rt;
use alloc::string::String;

pub fn args<T>(f: impl FnOnce(&mut Reader) -> R<T>) -> T {
    let input = rt::input_bytes();
    let mut r = Reader::new(&input);
    f(&mut r).and_then(|v| r.end().map(|_| v)).unwrap_or_else(|_| rt::bad_args())
}

pub fn one<T>(field: &str, f: impl Fn(&mut Reader) -> R<T>) -> T {
    args(|r| {
        let mut v = None;
        r.object(|r, k| if k == field { set(&mut v, f(r)) } else { Ok(false) })?;
        v.ok_or(())
    })
}

pub fn object(f: impl FnOnce(&mut Writer)) -> String {
    let mut w = Writer::new();
    w.raw("{");
    f(&mut w);
    w.raw("}");
    w.into_string()
}
