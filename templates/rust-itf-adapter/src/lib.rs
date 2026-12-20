use serde::Deserialize;
use serde_json::{Map, Value};

#[derive(Default)]
pub struct State(pub Map<String, Value>);
impl std::ops::Deref for State {
    type Target = Map<String, Value>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl<'de> Deserialize<'de> for State {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Unique;
        impl<'de> serde::de::Visitor<'de> for Unique {
            type Value = State;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("unique state fields")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut input: A,
            ) -> Result<State, A::Error> {
                let mut fields = Map::new();
                while let Some((key, value)) = input.next_entry()? {
                    if fields.insert(key, value).is_some() {
                        return Err(serde::de::Error::custom("duplicate state key"));
                    }
                }
                Ok(State(fields))
            }
        }
        d.deserialize_map(Unique)
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Trace {
    #[serde(default, rename = "#meta")]
    pub meta: State,
    pub states: Vec<State>,
}
impl Trace {
    pub fn load(input: &[u8]) -> Result<Self, String> {
        let trace: Self = serde_json::from_slice(input).map_err(|e| e.to_string())?;
        if trace.states.is_empty() {
            return Err("empty trace".into());
        }
        Ok(trace)
    }
}
// Keep big integers decimal and maps as pairs (ITF keys need not be strings).
pub fn bigint(v: &Value) -> Option<&str> {
    let s = v
        .as_object()
        .filter(|o| o.len() == 1)?
        .get("#bigint")?
        .as_str()?;
    let digits = s.strip_prefix('-').unwrap_or(s);
    (!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())).then_some(s)
}
pub fn set(v: &Value) -> Option<&[Value]> {
    Some(
        v.as_object()
            .filter(|o| o.len() == 1)?
            .get("#set")?
            .as_array()?,
    )
}
pub fn tuple(v: &Value) -> Option<&[Value]> {
    Some(
        v.as_object()
            .filter(|o| o.len() == 1)?
            .get("#tup")?
            .as_array()?,
    )
}
pub fn map(v: &Value) -> Option<Vec<(&Value, &Value)>> {
    v.as_object()
        .filter(|o| o.len() == 1)?
        .get("#map")?
        .as_array()?
        .iter()
        .map(|pair| match pair.as_array()?.as_slice() {
            [k, val] => Some((k, val)),
            _ => None,
        })
        .collect()
}

pub trait Step {
    fn apply(&mut self, state: &State) -> Result<(), String>;
    fn invariant(&self) -> Result<(), &'static str>;
}
#[test]
fn tagged() {
    let v = serde_json::json!({"#map":[[1,{"#bigint":"-33"}]]});
    assert_eq!(bigint(map(&v).unwrap()[0].1), Some("-33"));
}
