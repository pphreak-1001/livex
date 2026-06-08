use serde_json;
use crate::types::HostResult;
use anyhow::Result;


pub fn to_json(result: &HostResult) -> Result<String> {
    Ok(serde_json::to_string_pretty(result)?)
}


pub fn to_jsonl(result: &HostResult) -> Result<String> {
    Ok(serde_json::to_string(result)?)
}


pub fn to_json_array(results: &[HostResult]) -> Result<String> {
    Ok(serde_json::to_string_pretty(results)?)
}
