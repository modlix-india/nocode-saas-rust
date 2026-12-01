//! `CoreServices.Privacy.*` (Rust only, LZT-2828).
//!
//! - `EvictUnmask()`: drops the kept answers of the privacy fields' unmask functions
//!   ([`crate::storage::privacy`]) for the request's app and client, on every instance, so a
//!   saved setting that such a function reads takes effect at once rather than within a minute.

use async_trait::async_trait;
use kirun::json::schema::Schema;
use kirun::model::{Event, FunctionOutput, FunctionSignature};
use kirun::{Map, Value};
use platform::cache::CacheService;

use super::{output, Core, CoreFunction};
use crate::context;
use crate::error::CoreError;

const NAMESPACE: &str = "CoreServices.Privacy";

pub fn all(cache: &CacheService) -> Vec<std::sync::Arc<dyn kirun::function::Function>> {
    vec![std::sync::Arc::new(Core(EvictUnmask::new(cache.clone())))]
}

pub struct EvictUnmask {
    signature: FunctionSignature,
    cache: CacheService,
}

impl EvictUnmask {
    pub fn new(cache: CacheService) -> Self {
        Self {
            signature: FunctionSignature::new("EvictUnmask")
                .set_namespace(NAMESPACE)
                .set_parameters(Map::new())
                .set_events(Map::from([Event::output_event_map_entry(Map::from([("evicted".to_string(), Schema::of_boolean("evicted"))]))])),
            cache,
        }
    }
}

#[async_trait]
impl CoreFunction for EvictUnmask {
    fn signature(&self) -> &FunctionSignature {
        &self.signature
    }

    /// `evicted`: false outside a request (no app or client to evict for).
    async fn internal_execute(&self, _args: &Map<Value>) -> Result<FunctionOutput, CoreError> {
        let codes = context::request().and_then(|r| Some((r.app_code.clone().filter(|a| !a.is_empty())?, r.client_code.clone().filter(|c| !c.is_empty())?)));
        let Some((app, client)) = codes else {
            return Ok(output("evicted", Value::Bool(false)));
        };
        crate::storage::privacy::evict(&self.cache, &app, &client).await;
        Ok(output("evicted", Value::Bool(true)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn evicts_the_requests_app_and_client_only_inside_a_request() {
        let cache = CacheService::new("cmn", "evictionChannel", None).unwrap();
        let f = EvictUnmask::new(cache);
        let evicted = |mut out: FunctionOutput| out.next().unwrap().get_result().get("evicted").cloned();
        assert_eq!(evicted(f.internal_execute(&Map::new()).await.unwrap()), Some(Value::Bool(false)));
        let ctx = std::sync::Arc::new(context::RequestContext { app_code: Some("lz".into()), client_code: Some("FIN".into()), ..Default::default() });
        let out = context::with_request(ctx, f.internal_execute(&Map::new())).await.unwrap();
        assert_eq!(evicted(out), Some(Value::Bool(true)));
    }
}
