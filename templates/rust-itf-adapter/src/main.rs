use rust_itf_adapter::{bigint, State, Step, Trace};
use serde_json::json;
use std::{env, fs, process::ExitCode};
struct Counter {
    increment: bool,
    expected: i64,
    actual: Option<i64>,
}
impl Step for Counter {
    fn apply(&mut self, state: &State) -> Result<(), String> {
        let v = state.get("count").ok_or("missing count")?;
        // Accept plain JSON integers as well as ITF #bigint values.
        self.expected = v
            .as_i64()
            .or_else(|| bigint(v)?.parse().ok())
            .ok_or("invalid count")?;
        self.actual = self.expected.checked_add(i64::from(self.increment));
        Ok(())
    }
    fn invariant(&self) -> Result<(), &'static str> {
        if self.actual == Some(self.expected) {
            Ok(())
        } else {
            Err("CountMatches")
        }
    }
}
fn main() -> ExitCode {
    let trace = env::args_os()
        .nth(1)
        .and_then(|s| s.into_string().ok())
        .unwrap_or_default();
    let mutant = match env::var("REPLAY_MUTANT") {
        Ok(s) => s,
        Err(env::VarError::NotPresent) => "baseline".into(),
        Err(_) => "<invalid>".into(),
    };
    let mut step = 0;
    let result = (|| -> Result<Option<&str>, String> {
        if trace.is_empty() {
            return Err("missing or invalid trace path".into());
        }
        let increment = match mutant.as_str() {
            "baseline" => false,
            "increment" => true,
            _ => return Err("unknown mutant".into()),
        };
        let input = Trace::load(&fs::read(&trace).map_err(|e| e.to_string())?)?;
        let mut model = Counter {
            increment,
            actual: None,
            expected: 0,
        };
        for (i, state) in input.states.iter().enumerate() {
            step = i;
            model.apply(state)?;
            if let Err(name) = model.invariant() {
                return Ok(Some(name));
            }
        }
        Ok(None)
    })();
    let (rc, phase, killer, reason) = match result {
        Ok(None) => (0, "verdict", None, None),
        Ok(Some(k)) => (1, "verdict", Some(k), None),
        Err(e) => (127, "setup", None, Some(e)),
    };
    println!(
        "{}",
        json!({"ss_verdict":1,"phase":phase,"trace":trace,"mutant":mutant,"step":step,"timed_out":false,"killed_by":killer,"reason":reason})
    );
    ExitCode::from(rc)
}
