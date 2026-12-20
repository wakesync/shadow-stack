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
pub struct UniqueValue(pub Value);
impl<'de> Deserialize<'de> for UniqueValue {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Json;
        impl<'de> serde::de::Visitor<'de> for Json {
            type Value = UniqueValue;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("JSON with unique keys")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                input: A,
            ) -> Result<UniqueValue, A::Error> {
                let state =
                    State::deserialize(serde::de::value::MapAccessDeserializer::new(input))?;
                Ok(UniqueValue(Value::Object(state.0)))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut input: A,
            ) -> Result<UniqueValue, A::Error> {
                let mut items = Vec::new();
                while let Some(UniqueValue(item)) = input.next_element()? {
                    items.push(item);
                }
                Ok(UniqueValue(Value::Array(items)))
            }
            fn visit_unit<E>(self) -> Result<UniqueValue, E> {
                Ok(UniqueValue(Value::Null))
            }
            fn visit_str<E>(self, x: &str) -> Result<UniqueValue, E> {
                Ok(UniqueValue(x.into()))
            }
            fn visit_i64<E>(self, x: i64) -> Result<UniqueValue, E> {
                Ok(UniqueValue(x.into()))
            }
            fn visit_u64<E>(self, x: u64) -> Result<UniqueValue, E> {
                Ok(UniqueValue(x.into()))
            }
            fn visit_f64<E>(self, x: f64) -> Result<UniqueValue, E> {
                Ok(UniqueValue(x.into()))
            }
            fn visit_bool<E>(self, x: bool) -> Result<UniqueValue, E> {
                Ok(UniqueValue(x.into()))
            }
        }
        d.deserialize_any(Json)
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
                while let Some((key, UniqueValue(value))) = input.next_entry()? {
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
    #[serde(default)]
    pub vars: Vec<String>,
    #[serde(default)]
    pub params: Option<UniqueValue>,
    #[serde(default, rename = "loop")]
    pub loop_index: Option<usize>,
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
