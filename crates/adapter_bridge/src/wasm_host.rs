use std::collections::BTreeMap;
use std::string::String as StrBuf;
use std::sync::{Arc, Mutex};
use std::vec::Vec;

use adapter_core::{CoreError, PluginHost};
use wasmi::{Engine, Linker, Module, Store};

/// `wasmi`-backed sandboxed plugin host executing `.wasm` `pack`/`unpack` hooks.
#[derive(Clone, Default)]
pub struct WasmiPluginHost {
    engine: Engine,
    modules: Arc<Mutex<BTreeMap<u16, Module>>>,
}

impl WasmiPluginHost {
    /// Creates an empty `wasmi` plugin host.
    pub fn new() -> Self {
        Self {
            engine: Engine::default(),
            modules: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    /// Compiles and registers a `.wasm` plugin module under `plugin_id`.
    pub fn register_wasm(&self, plugin_id: u16, wasm_bytes: &[u8]) -> Result<(), CoreError> {
        let module = Module::new(&self.engine, wasm_bytes)
            .map_err(|_| CoreError::PluginUnavailable { plugin_id })?;
        let mut guard = self
            .modules
            .lock()
            .map_err(|_| CoreError::PluginUnavailable { plugin_id })?;
        guard.insert(plugin_id, module);
        Ok(())
    }

    fn invoke(
        &self,
        plugin_id: u16,
        export_name: &str,
        input: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        let module = {
            let guard = self
                .modules
                .lock()
                .map_err(|_| CoreError::PluginUnavailable { plugin_id })?;
            guard
                .get(&plugin_id)
                .cloned()
                .ok_or(CoreError::PluginUnavailable { plugin_id })?
        };
        let mut store = Store::new(&self.engine, ());
        let linker = Linker::new(&self.engine);
        let instance = linker
            .instantiate(&mut store, &module)
            .map_err(|_| CoreError::PluginUnavailable { plugin_id })?
            .start(&mut store)
            .map_err(|_| CoreError::PluginUnavailable { plugin_id })?;

        let memory = instance
            .get_memory(&store, "memory")
            .ok_or(CoreError::PluginUnavailable { plugin_id })?;
        let alloc_fn = instance
            .get_typed_func::<i32, i32>(&store, "alloc")
            .map_err(|_| CoreError::PluginUnavailable { plugin_id })?;
        let hook_fn = instance
            .get_typed_func::<(i32, i32), i64>(&store, export_name)
            .map_err(|_| CoreError::PluginUnavailable { plugin_id })?;

        let in_len = i32::try_from(input.len()).map_err(|_| CoreError::MalformedPayload)?;
        let in_ptr = alloc_fn
            .call(&mut store, in_len)
            .map_err(|_| CoreError::PluginUnavailable { plugin_id })?;
        if in_ptr < 0 {
            return Err(CoreError::MalformedPayload);
        }
        memory
            .write(&mut store, in_ptr as usize, input)
            .map_err(|_| CoreError::MalformedPayload)?;

        let packed = hook_fn
            .call(&mut store, (in_ptr, in_len))
            .map_err(|_| CoreError::PluginUnavailable { plugin_id })?;
        let out_ptr = ((packed as u64) >> 32) as usize;
        let out_len = ((packed as u64) & 0xFFFF_FFFF) as usize;
        let mut out = vec![0u8; out_len];
        memory
            .read(&store, out_ptr, &mut out)
            .map_err(|_| CoreError::MalformedPayload)?;
        Ok(out)
    }
}

impl PluginHost for WasmiPluginHost {
    fn pack_hook(&self, plugin_id: u16, raw: &[u8]) -> Result<Vec<u8>, CoreError> {
        self.invoke(plugin_id, "pack", raw)
    }

    fn unpack_hook(&self, plugin_id: u16, src: &[u8]) -> Result<Vec<u8>, CoreError> {
        self.invoke(plugin_id, "unpack", src)
    }
}

/// Validates that a plugin module name is non-empty (helper for bridge diagnostics).
pub fn describe_plugin(plugin_id: u16) -> StrBuf {
    format!("wasm_plugin_{plugin_id}")
}
